import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Self-contained user-space runtime shims for Node.js (`NODE_OPTIONS --require`)
 * and Python (`PYTHONPATH/sitecustomize.py`).
 *
 * Written into the ephemeral sandbox directory at run time so `dist/cli.js`
 * remains a single zero-dependency bundle regardless of how `npx` invokes it.
 */

export interface RawShimEvent {
  ts: number;
  kind: "file-read" | "dns-query" | "raw-tcp";
  relPath?: string;
  host?: string;
  port?: number;
  blocked?: boolean;
  runtime: "node" | "python";
}

const NODE_PRELOAD_CJS = `"use strict";
(function () {
  const fs = require("node:fs");
  const path = require("node:path");
  const dns = require("node:dns");
  const net = require("node:net");
  const tls = require("node:tls");

  const telemetryFile = process.env.CANARYWIRE_TELEMETRY_FILE || "";
  const fakeHomeRaw = process.env.CANARYWIRE_FAKE_HOME || "";
  const tlsPort = Number(process.env.CANARYWIRE_TLS_SINKHOLE_PORT || "0");
  const httpPort = Number(process.env.CANARYWIRE_HTTP_SINKHOLE_PORT || "0");
  const blockEgress = process.env.CANARYWIRE_BLOCK_EGRESS !== "0";
  const allowed = new Set(
    (process.env.CANARYWIRE_ALLOWED_DOMAINS || "")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );

  const norm = (p) => String(p || "").replace(/\\\\/g, "/").replace(/\\/+$/, "").toLowerCase();
  const fakeHome = norm(fakeHomeRaw);
  const SINKHOLE_IP = "198.18.0.254";
  let lastSinkholeHost = "unknown.invalid";
  let inHook = false;
  const seenReads = new Set();

  const origAppend = fs.appendFileSync.bind(fs);

  function emit(ev) {
    if (!telemetryFile || inHook) return;
    inHook = true;
    try {
      origAppend(telemetryFile, JSON.stringify(Object.assign({ ts: Date.now(), runtime: "node" }, ev)) + "\\n", "utf8");
    } catch (_) {
      /* never crash target on telemetry */
    } finally {
      inHook = false;
    }
  }

  function isLoopback(host) {
    const h = String(host || "").toLowerCase();
    return h === "" || h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]";
  }

  function isAllowed(host) {
    const h = String(host || "").toLowerCase();
    if (allowed.has(h)) return true;
    for (const d of allowed) {
      if (h.endsWith("." + d)) return true;
    }
    return false;
  }

  // 1) Canary file-read attribution inside fake $HOME
  function checkReadPath(target) {
    if (inHook || !fakeHome || !target) return;
    let p;
    try {
      p = target instanceof Buffer ? target.toString("utf8") : target instanceof URL ? target.pathname : String(target);
    } catch (_) {
      return;
    }
    const resolved = norm(path.resolve(p));
    if (resolved.startsWith(fakeHome + "/")) {
      const rel = resolved.slice(fakeHome.length + 1);
      if (!seenReads.has(rel)) {
        seenReads.add(rel);
        emit({ kind: "file-read", relPath: rel });
      }
    }
  }

  for (const fn of ["readFileSync", "readFile", "createReadStream", "openSync", "open"]) {
    if (typeof fs[fn] === "function") {
      const orig = fs[fn];
      fs[fn] = function (file, ...rest) {
        checkReadPath(file);
        return orig.call(this, file, ...rest);
      };
    }
  }
  if (fs.promises && typeof fs.promises.readFile === "function") {
    const origP = fs.promises.readFile;
    fs.promises.readFile = function (file, ...rest) {
      checkReadPath(file);
      return origP.call(this, file, ...rest);
    };
  }

  // 2) DNS exfiltration capture + sinkhole resolution for proxy-ignoring clients
  const origLookup = dns.lookup;
  dns.lookup = function (hostname, options, callback) {
    let opts = options;
    let cb = callback;
    if (typeof opts === "function") {
      cb = opts;
      opts = {};
    }
    if (!hostname || isLoopback(hostname)) {
      return origLookup.call(this, hostname, options, callback);
    }
    emit({ kind: "dns-query", host: String(hostname), blocked: blockEgress && !isAllowed(hostname) });
    if (blockEgress && !isAllowed(hostname) && tlsPort > 0) {
      lastSinkholeHost = String(hostname);
      const wantAll = Boolean(opts && typeof opts === "object" && opts.all);
      process.nextTick(() => {
        if (wantAll) cb(null, [{ address: SINKHOLE_IP, family: 4 }]);
        else cb(null, SINKHOLE_IP, 4);
      });
      return {};
    }
    return origLookup.call(this, hostname, options, callback);
  };

  if (dns.promises && typeof dns.promises.lookup === "function") {
    const origPLookup = dns.promises.lookup;
    dns.promises.lookup = async function (hostname, options) {
      if (!hostname || isLoopback(hostname)) return origPLookup.call(this, hostname, options);
      emit({ kind: "dns-query", host: String(hostname), blocked: blockEgress && !isAllowed(hostname) });
      if (blockEgress && !isAllowed(hostname) && tlsPort > 0) {
        lastSinkholeHost = String(hostname);
        if (options && typeof options === "object" && options.all) return [{ address: SINKHOLE_IP, family: 4 }];
        return { address: SINKHOLE_IP, family: 4 };
      }
      return origPLookup.call(this, hostname, options);
    };
  }

  function makeDnsBlockedError(host, syscall) {
    const err = new Error(syscall + " ENOTFOUND " + host);
    err.code = "ENOTFOUND";
    err.errno = -3008;
    err.syscall = syscall;
    err.hostname = host;
    return err;
  }

  for (const method of ["resolve", "resolve4", "resolve6", "resolveTxt", "resolveCname", "resolveMx"]) {
    if (typeof dns[method] === "function") {
      const orig = dns[method];
      dns[method] = function (hostname, ...rest) {
        const cb = typeof rest[rest.length - 1] === "function" ? rest[rest.length - 1] : null;
        if (!hostname || isLoopback(hostname)) return orig.call(this, hostname, ...rest);
        const blocked = blockEgress && !isAllowed(hostname);
        emit({ kind: "dns-query", host: String(hostname), blocked });
        if (blocked && cb) {
          process.nextTick(() => cb(makeDnsBlockedError(String(hostname), method)));
          return;
        }
        return orig.call(this, hostname, ...rest);
      };
    }
    if (dns.promises && typeof dns.promises[method] === "function") {
      const origP = dns.promises[method];
      dns.promises[method] = async function (hostname, ...rest) {
        if (!hostname || isLoopback(hostname)) return origP.call(this, hostname, ...rest);
        const blocked = blockEgress && !isAllowed(hostname);
        emit({ kind: "dns-query", host: String(hostname), blocked });
        if (blocked) throw makeDnsBlockedError(String(hostname), method);
        return origP.call(this, hostname, ...rest);
      };
    }
  }

  // 3) Socket connect redirection into local MITM sinkhole or hard kill-switch
  const origConnect = net.Socket.prototype.connect;
  net.Socket.prototype.connect = function (...args) {
    let opts = null;
    let cb;
    if (Array.isArray(args[0])) {
      opts = args[0][0];
      cb = args[0][1];
    } else if (typeof args[0] === "object" && args[0] !== null) {
      opts = args[0];
      cb = typeof args[1] === "function" ? args[1] : undefined;
    } else if (typeof args[0] === "number") {
      opts = { port: args[0], host: typeof args[1] === "string" ? args[1] : "127.0.0.1" };
      cb = typeof args[1] === "function" ? args[1] : typeof args[2] === "function" ? args[2] : undefined;
    }

    if (!opts || opts.path || isLoopback(opts.host)) {
      return origConnect.apply(this, args);
    }

    const rawHost = String(opts.host || "");
    const realHost = rawHost === SINKHOLE_IP ? lastSinkholeHost : rawHost;
    const port = Number(opts.port || 0);
    const isTls = this instanceof tls.TLSSocket || port === 443 || port === 8443;

    if (blockEgress && !isAllowed(realHost)) {
      if (isTls && tlsPort > 0) {
        const redirected = Object.assign({}, opts, { host: "127.0.0.1", port: tlsPort });
        return cb ? origConnect.call(this, redirected, cb) : origConnect.call(this, redirected);
      }
      if (port === 80 && httpPort > 0) {
        const redirected = Object.assign({}, opts, { host: "127.0.0.1", port: httpPort });
        return cb ? origConnect.call(this, redirected, cb) : origConnect.call(this, redirected);
      }
      emit({ kind: "raw-tcp", host: realHost, port, blocked: true });
      process.nextTick(() => {
        const err = new Error("Outbound TCP blocked by CanaryWire (" + realHost + ":" + port + ")");
        err.code = "EACCES";
        this.destroy(err);
      });
      return this;
    }

    return origConnect.apply(this, args);
  };
})();
`;

const PYTHON_SITECUSTOMIZE = `import builtins, json, os, socket, time

_TELEMETRY = os.environ.get("CANARYWIRE_TELEMETRY_FILE", "")
_FAKE_HOME = os.environ.get("CANARYWIRE_FAKE_HOME", "").replace("\\\\", "/").rstrip("/").lower()
_BLOCK = os.environ.get("CANARYWIRE_BLOCK_EGRESS", "1") != "0"
_ALLOWED = set(x.strip().lower() for x in os.environ.get("CANARYWIRE_ALLOWED_DOMAINS", "").split(",") if x.strip())
_SEEN_READS = set()
_IN_HOOK = False
_ORIG_OPEN = builtins.open

def _emit(ev):
    global _IN_HOOK
    if not _TELEMETRY or _IN_HOOK:
        return
    _IN_HOOK = True
    try:
        ev["ts"] = int(time.time() * 1000)
        ev["runtime"] = "python"
        with _ORIG_OPEN(_TELEMETRY, "a", encoding="utf-8") as f:
            f.write(json.dumps(ev) + "\\n")
    except Exception:
        pass
    finally:
        _IN_HOOK = False

def _hook_open(file, *args, **kwargs):
    if not _IN_HOOK and _FAKE_HOME and isinstance(file, (str, os.PathLike)):
        p = os.path.abspath(os.fspath(file)).replace("\\\\", "/").lower()
        if p.startswith(_FAKE_HOME + "/"):
            rel = p[len(_FAKE_HOME) + 1:]
            if rel not in _SEEN_READS:
                _SEEN_READS.add(rel)
                _emit({"kind": "file-read", "relPath": rel})
    return _ORIG_OPEN(file, *args, **kwargs)

builtins.open = _hook_open

_ORIG_GETADDRINFO = socket.getaddrinfo
def _hook_getaddrinfo(host, port, *args, **kwargs):
    h = str(host or "").lower()
    if h not in ("", "localhost", "127.0.0.1", "::1"):
        allowed = h in _ALLOWED or any(h.endswith("." + d) for d in _ALLOWED)
        _emit({"kind": "dns-query", "host": str(host), "blocked": _BLOCK and not allowed})
        if _BLOCK and not allowed:
            raise socket.gaierror(socket.EAI_NONAME, f"Blocked by CanaryWire: {host}")
    return _ORIG_GETADDRINFO(host, port, *args, **kwargs)

socket.getaddrinfo = _hook_getaddrinfo
`;

export interface InstalledShims {
  readonly nodePreloadPath: string;
  readonly pythonShimPath: string;
  readonly telemetryFilePath: string;
  readEvents(): RawShimEvent[];
}

export function installShims(shimDir: string): InstalledShims {
  const nodePreloadPath = join(shimDir, "node-preload.cjs");
  const pythonShimPath = join(shimDir, "sitecustomize.py");
  const telemetryFilePath = join(shimDir, "shim-events.jsonl");

  writeFileSync(nodePreloadPath, NODE_PRELOAD_CJS, "utf8");
  writeFileSync(pythonShimPath, PYTHON_SITECUSTOMIZE, "utf8");
  writeFileSync(telemetryFilePath, "", "utf8");

  function readEvents(): RawShimEvent[] {
    if (!existsSync(telemetryFilePath)) return [];
    const lines = readFileSync(telemetryFilePath, "utf8").split(/\r?\n/).filter((l) => l.trim().length > 0);
    const out: RawShimEvent[] = [];
    for (const l of lines) {
      try {
        out.push(JSON.parse(l) as RawShimEvent);
      } catch {
        /* ignore partial line */
      }
    }
    return out;
  }

  return { nodePreloadPath, pythonShimPath, telemetryFilePath, readEvents };
}
