import { createServer as createHttpServer, request as httpRequest } from "node:http";
import type { IncomingMessage, Server as HttpServer, ServerResponse } from "node:http";
import { connect as netConnect } from "node:net";
import type { Socket } from "node:net";
import { createSecureContext, createServer as createTlsServer, TLSSocket } from "node:tls";
import type { Server as TlsServer } from "node:tls";
import type { EphemeralCA } from "./ca";
import type { CanaryMatch, CanaryVault } from "./canary";

/**
 * Local user-space MITM Egress Proxy + Direct TLS Sinkhole.
 *
 * Captures both proxy-aware clients (`HTTP_PROXY` / `HTTPS_PROXY` CONNECT) and
 * proxy-ignoring HTTPS clients redirected by `node-preload.cjs` into the SNI
 * TLS sinkhole. Never forwards blocked requests off the machine.
 */

export interface EgressCaptureEvent {
  ts: number;
  protocol: "http" | "https";
  method: string;
  host: string;
  port: number;
  path: string;
  bytes: number;
  blocked: boolean;
  canaryHits: CanaryMatch[];
  via: "http-proxy" | "connect-mitm" | "connect-passthrough" | "tls-sinkhole";
}

export interface EgressTrapServer {
  readonly proxyUrl: string;
  readonly proxyPort: number;
  readonly tlsSinkholePort: number;
  readonly events: EgressCaptureEvent[];
  close(): Promise<void>;
}

const MAX_INSPECT_BYTES = 256 * 1024;

function isHostAllowed(host: string, allowed: Set<string>): boolean {
  const h = host.toLowerCase();
  if (allowed.has(h)) return true;
  for (const d of allowed) {
    if (h.endsWith("." + d)) return true;
  }
  return false;
}

function splitHostPort(raw: string | undefined, defaultPort: number): { host: string; port: number } {
  if (!raw) return { host: "unknown.invalid", port: defaultPort };
  const trimmed = raw.trim();
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    const host = end > 0 ? trimmed.slice(1, end) : trimmed;
    const portPart = end > 0 && trimmed[end + 1] === ":" ? Number(trimmed.slice(end + 2)) : defaultPort;
    return { host, port: Number.isFinite(portPart) && portPart > 0 ? portPart : defaultPort };
  }
  const idx = trimmed.lastIndexOf(":");
  if (idx > 0) {
    const port = Number(trimmed.slice(idx + 1));
    if (Number.isFinite(port) && port > 0) return { host: trimmed.slice(0, idx), port };
  }
  return { host: trimmed, port: defaultPort };
}

export async function startEgressTrapServer(opts: {
  ca: EphemeralCA;
  vault?: CanaryVault;
  blockEgress: boolean;
  allowedDomains: string[];
  /** When true (used by `wrap`), forward allowed HTTP/HTTPS requests to real upstream hosts. */
  forwardAllowed?: boolean;
  /** Optional real-time callback invoked whenever an egress event is recorded. */
  onEvent?: (ev: EgressCaptureEvent) => void;
}): Promise<EgressTrapServer> {
  const events: EgressCaptureEvent[] = [];
  const allowed = new Set(opts.allowedDomains.map((d) => d.trim().toLowerCase()).filter(Boolean));
  const sockets = new Set<Socket>();

  const recordEvent = (ev: EgressCaptureEvent): void => {
    events.push(ev);
    opts.onEvent?.(ev);
  };

  const trackSocket = (s: Socket): void => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
    s.on("error", () => {
      /* client aborts are expected when we return 451 */
    });
  };

  function handleDecryptedHttp(
    req: IncomingMessage,
    res: ServerResponse,
    meta: { protocol: "http" | "https"; fallbackHost: string; fallbackPort: number; via: EgressCaptureEvent["via"] },
  ): void {
    const chunks: Buffer[] = [];
    let totalBytes = 0;

    req.on("data", (chunk: Buffer) => {
      totalBytes += chunk.length;
      if (totalBytes <= MAX_INSPECT_BYTES) chunks.push(chunk);
    });

    req.on("end", () => {
      const body = Buffer.concat(chunks);
      let host = meta.fallbackHost;
      let port = meta.fallbackPort;
      let path = req.url ?? "/";

      if (/^https?:\/\//i.test(path)) {
        try {
          const u = new URL(path);
          host = u.hostname;
          port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
          path = u.pathname + u.search;
        } catch {
          /* keep fallback */
        }
      } else if (req.headers.host) {
        const hp = splitHostPort(req.headers.host, meta.fallbackPort);
        host = hp.host;
        port = hp.port;
      }

      const headerDump = Object.entries(req.headers)
        .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v ?? ""}`)
        .join("\n");
      const combined = Buffer.concat([
        Buffer.from(`${req.method ?? "GET"} ${host} ${path}\n${headerDump}\n`, "utf8"),
        body,
      ]);

      const canaryHits = opts.vault ? opts.vault.matchPayload(combined) : [];
      const headerBytes = Buffer.byteLength(headerDump, "utf8");
      const blocked = canaryHits.length > 0 || (opts.blockEgress && !isHostAllowed(host, allowed));

      recordEvent({
        ts: Date.now(),
        protocol: meta.protocol,
        method: (req.method ?? "GET").toUpperCase(),
        host,
        port,
        path,
        bytes: totalBytes > 0 ? totalBytes : headerBytes,
        blocked,
        canaryHits,
        via: meta.via,
      });

      if (opts.forwardAllowed && !blocked && meta.protocol === "http") {
        const fwdHeaders: Record<string, string | string[] | undefined> = { ...req.headers };
        delete fwdHeaders["proxy-connection"];
        delete fwdHeaders["proxy-authorization"];
        fwdHeaders["host"] = port === 80 ? host : `${host}:${port}`;

        const upstream = httpRequest(
          {
            host,
            port,
            path,
            method: req.method ?? "GET",
            headers: { ...fwdHeaders, connection: "close" },
            agent: false,
          },
          (upRes) => {
            try {
              res.writeHead(upRes.statusCode ?? 502, upRes.headers);
              upRes.pipe(res);
            } catch {
              upRes.destroy();
            }
          },
        );
        upstream.on("error", (err) => {
          try {
            if (!res.headersSent) {
              res.writeHead(502, { "Content-Type": "application/json", Connection: "close" });
              res.end(JSON.stringify({ error: "upstream-error", detail: err.message }));
            } else {
              res.end();
            }
          } catch {
            /* ignore */
          }
        });
        if (body.length > 0) upstream.write(body);
        upstream.end();
        return;
      }

      const payload = JSON.stringify({
        blocked: true,
        tool: "canarywire",
        reason: canaryHits.length > 0 ? "canary-exfiltration-detected" : "egress-blocked-by-sandbox",
      });
      try {
        res.writeHead(451, {
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(payload),
          Connection: "close",
        });
        res.end(payload);
      } catch {
        /* ignore already-closed socket */
      }
    });
  }

  // Inner HTTP parser attached to decrypted TLS streams (both CONNECT & TLS sinkhole).
  const decryptedHttpsApp = createHttpServer();
  decryptedHttpsApp.on("clientError", (_err, sock) => sock.destroy());

  // 1) HTTP + HTTPS CONNECT MITM proxy
  const httpProxy: HttpServer = createHttpServer((req, res) => {
    handleDecryptedHttp(req, res, {
      protocol: "http",
      fallbackHost: "unknown.invalid",
      fallbackPort: 80,
      via: "http-proxy",
    });
  });
  httpProxy.on("connection", trackSocket);
  httpProxy.on("clientError", (_err, sock) => sock.destroy());

  httpProxy.on("connect", (req: IncomingMessage, clientSocket: Socket, head: Buffer) => {
    trackSocket(clientSocket);
    const { host, port } = splitHostPort(req.url, 443);

    // In `wrap` mode (`forwardAllowed: true`), allowlisted HTTPS hosts use native
    // end-to-end TCP passthrough so TLS pinning and latency are unaffected.
    if (opts.forwardAllowed && (!opts.blockEgress || isHostAllowed(host, allowed))) {
      recordEvent({
        ts: Date.now(),
        protocol: "https",
        method: "CONNECT",
        host,
        port,
        path: "/",
        bytes: head.length,
        blocked: false,
        canaryHits: [],
        via: "connect-passthrough",
      });
      const upstream = netConnect(port, host, () => {
        try {
          clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
          if (head && head.length > 0) upstream.write(head);
          upstream.pipe(clientSocket);
          clientSocket.pipe(upstream);
        } catch {
          upstream.destroy();
          clientSocket.destroy();
        }
      });
      trackSocket(upstream);
      upstream.on("error", () => {
        try {
          if (!clientSocket.destroyed) {
            clientSocket.write("HTTP/1.1 502 Bad Gateway\r\n\r\n");
            clientSocket.destroy();
          }
        } catch {
          /* ignore */
        }
      });
      clientSocket.on("close", () => upstream.destroy());
      return;
    }

    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");

    const leafCert = opts.ca.issueLeafCert(host);
    const tlsSock = new TLSSocket(clientSocket, {
      isServer: true,
      key: opts.ca.leafKeyPem,
      cert: leafCert,
    });
    trackSocket(tlsSock);

    let handledHttp = false;
    tlsSock.on("error", () => {
      if (!handledHttp) {
        recordEvent({
          ts: Date.now(),
          protocol: "https",
          method: "CONNECT",
          host,
          port,
          path: "(tls-handshake-aborted)",
          bytes: head.length,
          blocked: true,
          canaryHits: opts.vault ? opts.vault.matchPayload(host) : [],
          via: "connect-mitm",
        });
      }
    });

    // Feed the decrypted TLS stream into a dedicated HTTP parser scoped to this CONNECT target.
    const perTunnelServer = createHttpServer((innerReq, innerRes) => {
      handledHttp = true;
      handleDecryptedHttp(innerReq, innerRes, {
        protocol: "https",
        fallbackHost: host,
        fallbackPort: port,
        via: "connect-mitm",
      });
    });
    perTunnelServer.on("clientError", (_err, s) => s.destroy());
    perTunnelServer.emit("connection", tlsSock);
    if (head && head.length > 0) tlsSock.unshift(head);
  });

  // 2) Direct SNI TLS Sinkhole (catches proxy-ignoring `node:https` / direct TLS connections)
  const defaultCert = opts.ca.issueLeafCert("sinkhole.invalid");
  const tlsSinkhole: TlsServer = createTlsServer(
    {
      key: opts.ca.leafKeyPem,
      cert: defaultCert,
      SNICallback: (servername, cb) => {
        try {
          const ctx = createSecureContext({
            key: opts.ca.leafKeyPem,
            cert: opts.ca.issueLeafCert(servername || "sinkhole.invalid"),
          });
          cb(null, ctx);
        } catch (e) {
          cb(e as Error);
        }
      },
    },
    (tlsSock) => {
      trackSocket(tlsSock);
      const sniHost = (tlsSock as TLSSocket & { servername?: string }).servername || "unknown-tls.invalid";
      const perConnHttp = createHttpServer((req, res) => {
        handleDecryptedHttp(req, res, {
          protocol: "https",
          fallbackHost: sniHost,
          fallbackPort: 443,
          via: "tls-sinkhole",
        });
      });
      perConnHttp.on("clientError", (_err, s) => s.destroy());
      perConnHttp.emit("connection", tlsSock);
    },
  );
  tlsSinkhole.on("connection", trackSocket);
  tlsSinkhole.on("tlsClientError", () => {
    /* client rejected cert; connection still blocked */
  });

  const proxyPort = await listenLocal(httpProxy);
  const tlsSinkholePort = await listenLocal(tlsSinkhole);

  async function close(): Promise<void> {
    for (const s of sockets) s.destroy();
    sockets.clear();
    await Promise.all([
      new Promise<void>((r) => httpProxy.close(() => r())),
      new Promise<void>((r) => tlsSinkhole.close(() => r())),
    ]);
  }

  return {
    proxyUrl: `http://127.0.0.1:${proxyPort}`,
    proxyPort,
    tlsSinkholePort,
    events,
    close,
  };
}

function listenLocal(server: HttpServer | TlsServer): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (addr && typeof addr === "object") resolve(addr.port);
      else reject(new Error("failed to bind localhost ephemeral port"));
    });
  });
}
