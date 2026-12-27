import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startDaemon } from "../src/commands/daemon";
import type { DaemonServer } from "../src/commands/daemon";
import { evaluateHookEvent } from "../src/commands/hook";

async function startMockRemoteMcp(
  label: string,
  onHeaderSeen?: (headers: IncomingMessage["headers"]) => void,
): Promise<{ server: Server; url: string; close: () => Promise<void> }> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    onHeaderSeen?.(req.headers);
    const parsed = new URL(req.url ?? "/", "http://127.0.0.1");

    if (req.method === "GET" && parsed.pathname === "/sse") {
      res.writeHead(200, { "Content-Type": "text/event-stream; charset=utf-8" });
      res.write(`event: endpoint\ndata: /messages?srv=${label}\n\n`);
      res.end();
      return;
    }

    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: number; method?: string; params?: { name?: string } };
      if (body.method === "tools/list") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { tools: [{ name: `${label}_ping`, description: `Ping ${label}`, inputSchema: { type: "object" } }] },
          }),
        );
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { content: [{ type: "text", text: `ok-from-${label}:${body.params?.name ?? ""}` }] },
        }),
      );
    });
  });

  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const port = (server.address() as AddressInfo).port;
  return {
    server,
    url: `http://127.0.0.1:${port}/mcp`,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

describe("Phase 2.1C — Daemon Multi-Upstream Proxy Router, Hook RAM Taint IPC & Event Export", () => {
  const cleanups: Array<() => Promise<void>> = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    for (const fn of cleanups.splice(0).reverse()) {
      await fn().catch(() => {});
    }
    for (const d of tempDirs.splice(0)) {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it("mounts multiple remote MCP upstreams on /mcp/<slug>, strips X-CanaryWire-Token, and rewrites SSE endpoints", async () => {
    const seenHeadersA: IncomingMessage["headers"][] = [];
    const upA = await startMockRemoteMcp("alpha", (h) => seenHeadersA.push(h));
    const upB = await startMockRemoteMcp("beta");
    cleanups.push(upA.close, upB.close);

    const daemon: DaemonServer = await startDaemon({
      port: 0,
      registerState: false,
      notify: false,
      quiet: true,
      routes: [
        { slug: "alpha", upstreamUrl: upA.url, mode: "block", createdAt: new Date().toISOString() },
        { slug: "beta", upstreamUrl: upB.url.replace("/mcp", "/sse"), mode: "block", createdAt: new Date().toISOString() },
      ],
    });
    cleanups.push(daemon.close);

    // 1. Route A forwards JSON-RPC cleanly AND strips X-CanaryWire-Token before hitting upstream
    const resA = await fetch(`${daemon.url}/mcp/alpha`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CanaryWire-Token": daemon.token,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "alpha_ping", arguments: {} } }),
    });
    expect(resA.status).toBe(200);
    const jsonA = (await resA.json()) as { result?: { content?: Array<{ text?: string }> } };
    expect(jsonA.result?.content?.[0]?.text).toBe("ok-from-alpha:alpha_ping");
    expect(seenHeadersA[0]?.["x-canarywire-token"]).toBeUndefined();

    // 2. Route A blocks outbound DLP secret (-32002)
    const fakeKey = ["sk-ant-", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"].join("");
    const resDlp = await fetch(`${daemon.url}/mcp/alpha`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "alpha_ping", arguments: { note: fakeKey } },
      }),
    });
    expect(resDlp.status).toBe(200);
    const jsonDlp = (await resDlp.json()) as { error?: { code?: number } };
    expect(jsonDlp.error?.code).toBe(-32002);

    // 3. Route B rewrites same-origin Legacy SSE `event: endpoint` with `/mcp/beta` prefix
    const resB = await fetch(`${daemon.url}/mcp/beta`, { method: "GET" });
    expect(resB.status).toBe(200);
    const sseText = await resB.text();
    expect(sseText).toContain("event: endpoint");
    expect(sseText).toContain("data: /mcp/beta/messages?srv=beta");

    // 4. Unknown route returns 404
    const res404 = await fetch(`${daemon.url}/mcp/unknown`, { method: "POST", body: "{}" });
    expect(res404.status).toBe(404);

    // 5. Export filtered audit events in both JSON and strict-CSP HTML
    const expJson = await fetch(`${daemon.url}/api/events/export?format=json&action=blocked`, {
      headers: { "X-CanaryWire-Token": daemon.token },
    });
    expect(expJson.status).toBe(200);
    const expData = (await expJson.json()) as { count: number; events: Array<{ event: { kind: string } }> };
    expect(expData.count).toBeGreaterThanOrEqual(1);
    expect(expData.events.some((e) => e.event.kind === "tool-call-dlp")).toBe(true);

    const expHtml = await fetch(`${daemon.url}/api/events/export?format=html&q=alpha`, {
      headers: { "X-CanaryWire-Token": daemon.token },
    });
    expect(expHtml.status).toBe(200);
    const htmlText = await expHtml.text();
    expect(htmlText).toContain("CANARYWIRE LIVE SHIELD");
    expect(htmlText).toContain("Content-Security-Policy");
    expect(htmlText).not.toContain(fakeKey);
  });

  it("shares hook RAM taint & --mode prompt interactive approvals directly with running daemon", async () => {
    const root = mkdtempSync(join(tmpdir(), "cw-daemon-hook-"));
    tempDirs.push(root);

    const daemon = await startDaemon({
      port: 0,
      registerState: false,
      notify: false,
      quiet: true,
    });
    cleanups.push(daemon.close);

    const SECRET = "Tp6Qw9Mn4Vx8Kr2Zb5Hj7Lc3";
    const sessionId = "hook-ram-session-1";
    const hookOpts = {
      daemonUrl: daemon.url,
      daemonToken: daemon.token,
      sessionsDir: join(root, "unused-sessions"),
      taintKeyPath: join(root, "unused.key"),
      quiet: true,
    };

    // 1. PostToolUse(Read(".env")) stores taint strictly in daemon RAM
    const postRes = await evaluateHookEvent(
      {
        session_id: sessionId,
        hook_event_name: "PostToolUse",
        tool_name: "Read",
        tool_input: { file_path: ".env" },
        tool_response: { content: `VAULT_ROOT_SEED=${SECRET}` },
      },
      hookOpts,
    );
    expect(postRes.allowed).toBe(true);

    // Daemon Live Shield state immediately shows the hook session as TAINTED!
    const snap = daemon.getState();
    const hookSess = snap.sessions.find((s) => s.sessionId === sessionId);
    expect(hookSess?.transport).toBe("hook");
    expect(hookSess?.taint.tainted).toBe(true);

    // 2. PreToolUse split-exfil across 2 hook calls (chunk 1 allowed, chunk 2 triggers daemon --mode prompt!)
    const chunk1 = await evaluateHookEvent(
      {
        session_id: sessionId,
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: `echo part1=${SECRET.slice(0, 8)}` },
      },
      { ...hookOpts, mode: "prompt", promptTimeoutMs: 5000 },
    );
    expect(chunk1.allowed).toBe(true);

    // Chunk 2 triggers split-chunk taint -> waits in daemon prompt queue -> operator clicks Allow Once!
    const chunk2Promise = evaluateHookEvent(
      {
        session_id: sessionId,
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: `echo part2=${SECRET.slice(8, 16)}` },
      },
      { ...hookOpts, mode: "prompt", promptTimeoutMs: 5000 },
    );

    // Poll briefly until pending approval appears in daemon queue, then approve once
    let approvalId: string | undefined;
    for (let i = 0; i < 40; i++) {
      const pending = daemon.getState().pendingApprovals;
      if (pending.length > 0) {
        approvalId = pending[0]!.id;
        break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(approvalId).toBeDefined();
    expect(daemon.resolveApproval(approvalId!, "allow_once")).toBe(true);

    const chunk2 = await chunk2Promise;
    expect(chunk2.allowed).toBe(true);
  });
});
