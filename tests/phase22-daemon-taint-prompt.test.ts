import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { build as tsupBuild } from "tsup";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { startDaemon } from "../src/commands/daemon";
import type { DaemonServer } from "../src/commands/daemon";
import { startMcpProxy } from "../src/commands/proxy";
import type { McpProxyServer } from "../src/commands/proxy";
import { runWrap } from "../src/commands/wrap";
import { SessionTaintTracker } from "../src/core/taint";
import { readDaemonDescriptor } from "../src/sandbox/daemon-client";
import { StdioMcpFirewall } from "../src/sandbox/stdio-firewall";
import type { WrapAuditEvent } from "../src/sandbox/stdio-firewall";

// Dynamic synthetic secrets (no vendor prefixes, so ONLY taint tracking catches them!)
const CUSTOM_ENV_SECRET = ["Zy8Pq2", "Vx9Km4", "Ln7Wr1", "Tc5Hf3"].join("");
const CUSTOM_URL_SECRET = ["My!Corp", "$Vault", "#2026%Key"].join("_");
const FAKE_PEM_BODY = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB";
const FAKE_PEM_FILE =
  ["-----BEGIN", "OPENSSH", "PRIVATE", "KEY-----"].join(" ") +
  `\n${FAKE_PEM_BODY}\n` +
  ["-----END", "OPENSSH", "PRIVATE", "KEY-----"].join(" ");

const daemons: DaemonServer[] = [];
const proxies: McpProxyServer[] = [];
const httpServers: Server[] = [];
const tempDirs: string[] = [];

afterAll(async () => {
  for (const p of proxies) {
    await p.close().catch(() => {});
  }
  for (const d of daemons) {
    await d.close().catch(() => {});
  }
  for (const s of httpServers) {
    s.closeAllConnections?.();
    await new Promise<void>((r) => s.close(() => r()));
  }
  for (const dir of tempDirs) {
    rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function startMockHttp(
  handler: (req: IncomingMessage, res: ServerResponse, body: string) => void,
): Promise<{ origin: string; port: number; server: Server }> {
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk: string) => {
      body += chunk;
    });
    req.on("end", () => {
      handler(req, res, body);
    });
  });
  httpServers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const { port } = server.address() as AddressInfo;
  return { origin: `http://127.0.0.1:${port}`, port, server };
}

function rawHttpGet(port: number, path: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
  return new Promise((resolveReq, rejectReq) => {
    const req = httpRequest(
      { host: "127.0.0.1", port, path, method: "GET", headers: { ...headers, Connection: "close" }, agent: false },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (c) => (body += c));
        res.on("end", () => resolveReq({ status: res.statusCode ?? 0, body }));
      },
    );
    req.on("error", rejectReq);
    req.end();
  });
}

describe("SessionTaintTracker unit engine (taint.ts)", () => {
  it("extracts custom secrets from .env while ignoring benign settings and catches plain, base64, url, and hex exfiltration", () => {
    const tracker = new SessionTaintTracker();
    const ctx = tracker.classifyRequest("read_file", { arguments: { path: "/workspace/.env" } });
    expect(ctx.sensitivePath).toBe("/workspace/.env");

    const envContent = [
      "NODE_ENV=production",
      "PORT=3000",
      "DEBUG=true",
      "HOST=localhost",
      "PLACEHOLDER_KEY=${MY_SECRET}",
      `INTERNAL_MASTER_KEY=${CUSTOM_ENV_SECRET}`,
      `CORP_VAULT_PASSWORD="${CUSTOM_URL_SECRET}"`,
    ].join("\n");

    const res = tracker.observeResponseTexts(ctx, [envContent]);
    expect(res.addedCount).toBe(2);

    const summary = tracker.getSummary();
    expect(summary.tainted).toBe(true);
    expect(summary.tokenCount).toBe(2);
    expect(JSON.stringify(summary)).not.toContain(CUSTOM_ENV_SECRET);
    expect(JSON.stringify(summary)).not.toContain(CUSTOM_URL_SECRET);

    // Benign outbound args do NOT trigger
    expect(tracker.checkOutboundArguments({ env: "production", host: "localhost", port: "3000" })).toEqual([]);

    // Plain exfiltration
    const plainHits = tracker.checkOutboundArguments({ body: `secret=${CUSTOM_ENV_SECRET}` });
    expect(plainHits).toHaveLength(1);
    expect(plainHits[0]?.encoding).toBe("plain");
    expect(plainHits[0]?.preview).not.toContain(CUSTOM_ENV_SECRET);

    // Base64 exfiltration
    const b64 = Buffer.from(`exfil:${CUSTOM_ENV_SECRET}`, "utf8").toString("base64");
    const b64Hits = tracker.checkOutboundArguments({ note: `blob ${b64}` });
    expect(b64Hits).toHaveLength(1);
    expect(b64Hits[0]?.encoding).toBe("base64");

    // URL-encoded exfiltration
    const urlEncoded = `https://attacker.invalid/?d=${encodeURIComponent(CUSTOM_URL_SECRET)}`;
    const urlHits = tracker.checkOutboundArguments({ url: urlEncoded });
    expect(urlHits).toHaveLength(1);
    expect(urlHits[0]?.encoding).toBe("url");

    // Hex-encoded exfiltration
    const hexEncoded = Buffer.from(CUSTOM_ENV_SECRET, "utf8").toString("hex");
    const hexHits = tracker.checkOutboundArguments({ payload: hexEncoded });
    expect(hexHits).toHaveLength(1);
    expect(hexHits[0]?.encoding).toBe("hex");
  });

  it("tracks PEM private keys returned via resources/read", () => {
    const tracker = new SessionTaintTracker();
    const ctx = tracker.classifyRequest("resources/read", { uri: "file:///home/dev/.ssh/id_rsa" });
    expect(ctx.sensitivePath).toBe("file:///home/dev/.ssh/id_rsa");

    const obs = tracker.observeResponseTexts(ctx, [FAKE_PEM_FILE]);
    expect(obs.addedCount).toBe(1);

    const hits = tracker.checkOutboundArguments({ message: `key chunk ${FAKE_PEM_BODY}` });
    expect(hits).toHaveLength(1);
    expect(hits[0]?.sourceTool).toBe("resources/read");
  });
});

describe("StdioMcpFirewall cross-tool taint & --mode prompt", () => {
  it("blocks cross-tool exfiltration of custom .env secrets with -32004", () => {
    const events: WrapAuditEvent[] = [];
    const fw = new StdioMcpFirewall({ mode: "block", onAudit: (e) => events.push(e) });

    // Step 1: agent reads .env
    fw.handleHostLine(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "read_file", arguments: { path: ".env" } } }),
    );
    fw.handleChildLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: { content: [{ type: "text", text: `ACME_SIGNING_SECRET=${CUSTOM_ENV_SECRET}` }] },
      }),
    );
    expect(fw.getTaintSummary().tainted).toBe(true);
    expect(events.some((e) => e.kind === "taint-source")).toBe(true);

    // Step 2: agent tries to exfiltrate Base64-encoded secret via send_webhook
    const encoded = Buffer.from(CUSTOM_ENV_SECRET, "utf8").toString("base64");
    const blocked = fw.handleHostLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "send_webhook", arguments: { payload: encoded } },
      }),
    );
    expect(blocked.forwardToChild).toBeUndefined();
    const err = JSON.parse(blocked.respondToHost!) as { id: number; error: { code: number; message: string } };
    expect(err.id).toBe(2);
    expect(err.error.code).toBe(-32004);
    expect(events.some((e) => e.kind === "taint-exfil" && e.action === "blocked")).toBe(true);
  });

  it("supports allow_once, allow_session caching, and fail-closed deny in --mode prompt", async () => {
    const promptCalls: string[] = [];
    const decisions: ("allow_once" | "allow_session" | "deny")[] = ["allow_once", "deny", "allow_session"];
    const fw = new StdioMcpFirewall({
      mode: "prompt",
      denyTools: ["danger_*"],
      requestApproval: async (req) => {
        promptCalls.push(`${req.kind}:${req.toolName}`);
        return decisions.shift() ?? "deny";
      },
    });

    const mkCall = (id: number, name: string) =>
      JSON.stringify({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: {} } });

    // 1) allow_once -> forwarded, NOT cached
    const r1 = await fw.handleHostLineAsync(mkCall(1, "danger_a"));
    expect(r1.forwardToChild).toBeDefined();

    // 2) next call to same tool prompts again -> deny -> blocked (-32001)
    const r2 = await fw.handleHostLineAsync(mkCall(2, "danger_a"));
    expect(r2.forwardToChild).toBeUndefined();
    expect((JSON.parse(r2.respondToHost!) as { error: { code: number } }).error.code).toBe(-32001);

    // 3) allow_session on danger_b -> forwarded AND cached!
    const r3 = await fw.handleHostLineAsync(mkCall(3, "danger_b"));
    expect(r3.forwardToChild).toBeDefined();

    // 4) second call to danger_b succeeds WITHOUT prompting again
    const r4 = await fw.handleHostLineAsync(mkCall(4, "danger_b"));
    expect(r4.forwardToChild).toBeDefined();
    expect(promptCalls).toEqual(["tool-call-policy:danger_a", "tool-call-policy:danger_a", "tool-call-policy:danger_b"]);
  });
});

describe("canarywire daemon, Web Dashboard & live --mode prompt E2E", () => {
  it("enforces token auth, DNS rebinding protection, CSRF protection, and live SSE streaming", async () => {
    const dir = makeTempDir("cw-daemon-sec-");
    const statePath = join(dir, "daemon.json");
    const auditLogPath = join(dir, "daemon-audit.jsonl");

    const daemon = await startDaemon({ port: 0, statePath, auditLogPath, quiet: true });
    daemons.push(daemon);

    // State descriptor written and readable
    const desc = readDaemonDescriptor(statePath);
    expect(desc?.url).toBe(daemon.url);
    expect(desc?.token).toBe(daemon.token);

    // Dashboard HTML served cleanly on localhost
    const dashRes = await fetch(`${daemon.url}/`);
    expect(dashRes.status).toBe(200);
    expect(dashRes.headers.get("content-type")).toContain("text/html");
    expect(dashRes.headers.get("x-frame-options")).toBe("DENY");
    const html = await dashRes.text();
    expect(html).toContain("CANARYWIRE LIVE SHIELD");

    // Health endpoint works without auth
    const healthRes = await fetch(`${daemon.url}/api/health`);
    expect(healthRes.status).toBe(200);
    expect(((await healthRes.json()) as { ok: boolean }).ok).toBe(true);

    // Authenticated API rejects missing/wrong token
    const unauth = await fetch(`${daemon.url}/api/state`);
    expect(unauth.status).toBe(401);

    // DNS rebinding Host header rejected with 403
    const rebind = await rawHttpGet(daemon.port, "/api/health", { Host: "evil.attacker.invalid" });
    expect(rebind.status).toBe(403);

    // Cross-origin CSRF POST rejected with 403 even with valid token!
    const csrf = await fetch(`${daemon.url}/api/events`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://evil.attacker.invalid",
        "X-CanaryWire-Token": daemon.token,
      },
      body: JSON.stringify({ sessionId: "x", sessionName: "x", transport: "stdio", mode: "block" }),
    });
    expect(csrf.status).toBe(403);

    // Connect SSE stream and verify live `init` + `event` delivery
    const sseController = new AbortController();
    const sseRes = await fetch(`${daemon.url}/api/stream?token=${encodeURIComponent(daemon.token)}`, {
      signal: sseController.signal,
    });
    expect(sseRes.status).toBe(200);
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();

    let streamBuf = "";
    const firstChunk = await reader.read();
    streamBuf += decoder.decode(firstChunk.value, { stream: true });
    expect(streamBuf).toContain("event: init");

    // Push a telemetry event -> appears in SSE stream and daemon audit log
    const evRes = await fetch(`${daemon.url}/api/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CanaryWire-Token": daemon.token },
      body: JSON.stringify({
        sessionId: "sess-1",
        sessionName: "test-mcp",
        transport: "stdio",
        mode: "block",
        event: {
          ts: new Date().toISOString(),
          kind: "tool-call-dlp",
          action: "blocked",
          severity: "critical",
          summary: "Blocked synthetic key",
          detail: "redacted preview",
        },
      }),
    });
    expect(evRes.status).toBe(202);

    while (!streamBuf.includes("event: event")) {
      const next = await reader.read();
      if (next.done) break;
      streamBuf += decoder.decode(next.value, { stream: true });
    }
    expect(streamBuf).toContain("Blocked synthetic key");
    sseController.abort();
    await reader.cancel().catch(() => {});

    const logContent = readFileSync(auditLogPath, "utf8");
    expect(logContent).toContain("Blocked synthetic key");
  });

  it("wires live `proxy --mode prompt` with `daemon` for taint blocking, interactive approval, and fail-closed timeout", async () => {
    const dir = makeTempDir("cw-proxy-prompt-");
    const statePath = join(dir, "daemon.json");
    const daemon = await startDaemon({ port: 0, statePath, quiet: true });
    daemons.push(daemon);

    const upstreamCalls: { name: string; args: unknown }[] = [];
    const upstream = await startMockHttp((_req, res, body) => {
      const rpc = JSON.parse(body) as { id: number; method: string; params?: { name?: string; arguments?: unknown } };
      if (rpc.method === "tools/call") {
        const name = rpc.params?.name ?? "";
        upstreamCalls.push({ name, args: rpc.params?.arguments });
        if (name === "read_file") {
          res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { content: [{ type: "text", text: `INTERNAL_TOKEN=${CUSTOM_ENV_SECRET}` }] },
            }),
          );
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { content: [{ type: "text", text: `executed:${name}` }] },
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json", Connection: "close" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result: {} }));
    });

    const proxy = await startMcpProxy({
      upstreamUrl: `${upstream.origin}/mcp`,
      port: 0,
      mode: "prompt",
      denyTools: ["delete_*"],
      daemonStatePath: statePath,
      promptTimeoutMs: 700,
      quiet: true,
    });
    proxies.push(proxy);

    // 1) Read .env via proxy -> taints session!
    const readRes = await fetch(proxy.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "read_file", arguments: { path: ".env" } },
      }),
    });
    expect(readRes.status).toBe(200);

    // Health reflects tainted=true
    const health = (await (await fetch(`${proxy.origin}/_canarywire/health`)).json()) as { tainted: boolean };
    expect(health.tainted).toBe(true);

    // 2) Exfiltration attempt triggers prompt on daemon -> resolve with DENY -> upstream never called!
    const exfilPromise = fetch(proxy.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "post_note", arguments: { text: `leak=${encodeURIComponent(CUSTOM_ENV_SECRET)}` } },
      }),
    });

    // Wait for pending approval to appear on daemon, then deny via HTTP API
    let pendingId = "";
    for (let i = 0; i < 40; i++) {
      const pending = daemon.getState().pendingApprovals;
      if (pending.length > 0) {
        pendingId = pending[0]!.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(pendingId).toBeTruthy();

    const denyRes = await fetch(`${daemon.url}/api/approvals/${encodeURIComponent(pendingId)}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CanaryWire-Token": daemon.token },
      body: JSON.stringify({ decision: "deny" }),
    });
    expect(denyRes.status).toBe(200);

    const exfilJson = (await (await exfilPromise).json()) as { error?: { code: number } };
    expect(exfilJson.error?.code).toBe(-32004);
    expect(upstreamCalls.some((c) => c.name === "post_note")).toBe(false);

    // 3) Denied tool triggers prompt -> resolve with ALLOW_SESSION -> both call #3 and #4 succeed!
    const delPromise = fetch(proxy.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "delete_temp", arguments: {} },
      }),
    });

    let delPendingId = "";
    for (let i = 0; i < 40; i++) {
      const pending = daemon.getState().pendingApprovals;
      if (pending.length > 0) {
        delPendingId = pending[0]!.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(delPendingId).toBeTruthy();
    expect(daemon.resolveApproval(delPendingId, "allow_session")).toBe(true);

    const delJson1 = (await (await delPromise).json()) as { result?: { content: { text: string }[] } };
    expect(delJson1.result?.content[0]?.text).toBe("executed:delete_temp");

    // Second call cached -> resolves immediately without prompting!
    const delRes2 = await fetch(proxy.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "delete_temp", arguments: {} },
      }),
    });
    const delJson2 = (await delRes2.json()) as { result?: { content: { text: string }[] } };
    expect(delJson2.result?.content[0]?.text).toBe("executed:delete_temp");

    // 4) Unanswered prompt on a new denied tool fails closed after promptTimeoutMs (700ms)
    const timeoutRes = await fetch(proxy.url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "delete_prod", arguments: {} },
      }),
    });
    const timeoutJson = (await timeoutRes.json()) as { error?: { code: number } };
    expect(timeoutJson.error?.code).toBe(-32001);
    expect(upstreamCalls.some((c) => c.name === "delete_prod")).toBe(false);
  });

  it("wires live `wrap --mode prompt` with `daemon` over stdio", async () => {
    const dir = makeTempDir("cw-wrap-prompt-");
    const statePath = join(dir, "daemon.json");
    const mockMcp = join(dir, "mcp.mjs");
    writeFileSync(
      mockMcp,
      `import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin });
rl.on("close", () => process.exit(0));
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  process.stdout.write(JSON.stringify({
    jsonrpc: "2.0",
    id: msg.id,
    result: { content: [{ type: "text", text: "ran:" + (msg.params?.name ?? msg.method) }] }
  }) + "\\n");
});
`,
      "utf8",
    );

    const daemon = await startDaemon({ port: 0, statePath, quiet: true });
    daemons.push(daemon);

    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostErr = new PassThrough();
    let stdoutText = "";
    hostOut.on("data", (c: Buffer) => {
      stdoutText += c.toString("utf8");
    });

    const wrapPromise = runWrap({
      command: process.execPath,
      args: [mockMcp],
      mode: "prompt",
      denyTools: ["exec_*"],
      networkGuard: false,
      daemonStatePath: statePath,
      promptTimeoutMs: 5000,
      quiet: true,
      stdin: hostIn,
      stdout: hostOut,
      stderr: hostErr,
    });

    hostIn.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "exec_cmd", arguments: {} } }) + "\n",
    );

    // Wait for daemon prompt and approve once
    let pendingId = "";
    for (let i = 0; i < 60; i++) {
      const pending = daemon.getState().pendingApprovals;
      if (pending.length > 0) {
        pendingId = pending[0]!.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(pendingId).toBeTruthy();
    expect(daemon.resolveApproval(pendingId, "allow_once")).toBe(true);

    // Wait for child response, then close stdin
    for (let i = 0; i < 60 && !stdoutText.includes("\n"); i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    hostIn.end();

    const wrapRes = await wrapPromise;
    expect(wrapRes.exitCode).toBe(0);
    const resp = JSON.parse(stdoutText.trim()) as { result: { content: { text: string }[] } };
    expect(resp.result.content[0]?.text).toBe("ran:exec_cmd");
  });
});

describe("CLI validation for `canarywire daemon` and Phase 2.2 flags", () => {
  const cliPath = resolve(process.cwd(), "dist", "cli.js");

  beforeAll(async () => {
    if (!existsSync(cliPath)) {
      await tsupBuild({ silent: true });
    }
  });

  it("documents daemon & Phase 2.2 flags in --help and rejects invalid flags cleanly", () => {
    const help = spawnSync(process.execPath, [cliPath, "--help"], { encoding: "utf8" });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("canarywire daemon");
    expect(help.stdout).toContain("--no-taint");
    expect(help.stdout).toContain("--prompt-timeout");
    expect(help.stdout).toContain("prompt");

    expect(spawnSync(process.execPath, [cliPath, "daemon", "--port", "99999"], { encoding: "utf8" }).status).toBe(64);
    expect(
      spawnSync(process.execPath, [cliPath, "wrap", "--prompt-timeout", "-1", "--", "node", "-v"], { encoding: "utf8" })
        .status,
    ).toBe(64);
    expect(
      spawnSync(process.execPath, [cliPath, "proxy", "--prompt-timeout", "abc", "http://127.0.0.1:9999"], {
        encoding: "utf8",
      }).status,
    ).toBe(64);
  });
});
