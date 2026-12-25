import { randomBytes, timingSafeEqual } from "node:crypto";
import { appendFileSync, mkdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import type { TaintSummary } from "../core/taint";
import {
  defaultDaemonStatePath,
  removeDaemonDescriptor,
  writeDaemonDescriptor,
} from "../sandbox/daemon-client";
import type {
  ApprovalDecision,
  ApprovalRequestInput,
  ApprovalRequestRecord,
  DaemonTelemetryPayload,
} from "../sandbox/daemon-client";
import type { WrapAuditEvent, WrapMode } from "../sandbox/stdio-firewall";
import { packageVersion } from "./scan";

/**
 * Local Control Plane Daemon & Live Web Dashboard (`canarywire daemon`).
 *
 * Aggregates real-time events, cross-tool taint status, and `--mode prompt`
 * interactive approvals across all local `canarywire wrap` and `canarywire proxy`
 * instances.
 *
 * Security invariants:
 * - Strictly localhost-only by default (`127.0.0.1:8788`), zero external assets/telemetry.
 * - Authenticated with an ephemeral 256-bit random token written to `~/.canarywire/daemon.json`
 *   (owner-only permissions) and compared in constant time.
 * - Host-header & Origin validation prevents DNS Rebinding and cross-site CSRF from
 *   resolving pending approvals.
 * - Fail-closed approval queue: timeouts or daemon shutdown always resolve to `"deny"`.
 */

export interface DaemonOptions {
  host?: string;
  port?: number;
  token?: string;
  statePath?: string;
  registerState?: boolean;
  auditLogPath?: string;
  quiet?: boolean;
  stderr?: NodeJS.WritableStream;
  maxEvents?: number;
}

export interface DaemonSessionRecord {
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy";
  mode: WrapMode;
  firstSeenAt: string;
  lastSeenAt: string;
  eventCount: number;
  blockedCount: number;
  taint: TaintSummary;
}

export interface DaemonEventEnvelope {
  id: string;
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy";
  event: WrapAuditEvent;
}

export interface DaemonStateSnapshot {
  version: string;
  startedAt: string;
  sessions: DaemonSessionRecord[];
  events: DaemonEventEnvelope[];
  pendingApprovals: ApprovalRequestRecord[];
}

export interface DaemonServer {
  host: string;
  port: number;
  url: string;
  token: string;
  statePath: string;
  getState: () => DaemonStateSnapshot;
  resolveApproval: (id: string, decision: ApprovalDecision) => boolean;
  close: () => Promise<void>;
}

interface PendingApprovalEntry {
  record: ApprovalRequestRecord;
  timer: NodeJS.Timeout;
  resolve: (decision: ApprovalDecision) => void;
}

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 8788;
const DEFAULT_MAX_EVENTS = 500;
const MAX_BODY_BYTES = 1024 * 1024;
const ALLOWED_DECISIONS = new Set<ApprovalDecision>(["allow_once", "allow_session", "deny"]);

function formatHost(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function safeTokenEquals(provided: string | undefined, expected: string): boolean {
  if (!provided) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.byteLength !== b.byteLength) return false;
  return timingSafeEqual(a, b);
}

function isAllowedHostHeader(hostHeader: string | undefined, boundHost: string): boolean {
  if (!hostHeader) return true;
  const hostname = hostHeader.startsWith("[")
    ? hostHeader.slice(0, hostHeader.indexOf("]") + 1).toLowerCase()
    : hostHeader.split(":")[0]?.toLowerCase() ?? "";
  return (
    hostname === "127.0.0.1" ||
    hostname === "localhost" ||
    hostname === "[::1]" ||
    hostname === boundHost.toLowerCase() ||
    hostname === formatHost(boundHost).toLowerCase()
  );
}

function isAllowedOriginHeader(originHeader: string | undefined, boundHost: string, boundPort: number): boolean {
  if (!originHeader) return true;
  try {
    const parsed = new URL(originHeader);
    if (parsed.protocol !== "http:") return false;
    const h = parsed.hostname.toLowerCase();
    const portOk = Number(parsed.port || "80") === boundPort;
    return portOk && (h === "127.0.0.1" || h === "localhost" || h === "::1" || h === boundHost.toLowerCase());
  } catch {
    return false;
  }
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(Buffer.byteLength(body, "utf8")),
    "Cache-Control": "no-store",
    Connection: "close",
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise<unknown>((resolveBody, rejectBody) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        rejectBody(new Error("Payload too large"));
        req.resume();
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) {
        resolveBody({});
        return;
      }
      try {
        resolveBody(JSON.parse(text));
      } catch {
        rejectBody(new Error("Invalid JSON body"));
      }
    });
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      rejectBody(err);
    });
  });
}

function renderDashboardHtml(token: string, version: string): string {
  const safeTokenJson = JSON.stringify(token);
  const safeVersion = version.replace(/[<>&"']/g, "");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CanaryWire Live Shield · v${safeVersion}</title>
<style>
  :root {
    --bg: #0b0f17;
    --panel: #111827;
    --panel-alt: #162033;
    --border: #243047;
    --text: #e5edf8;
    --muted: #8a9bb5;
    --gold: #f5b942;
    --red: #f87171;
    --amber: #fbbf24;
    --green: #34d399;
    --cyan: #38bdf8;
    --purple: #c084fc;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(circle at top right, #172136 0%, var(--bg) 55%);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    min-height: 100vh;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 16px 24px;
    border-bottom: 1px solid var(--border);
    background: rgba(11, 15, 23, 0.9);
    position: sticky;
    top: 0;
    z-index: 10;
    backdrop-filter: blur(8px);
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand h1 { margin: 0; font-size: 18px; letter-spacing: 0.04em; color: var(--gold); }
  .brand span { font-size: 12px; color: var(--muted); }
  .status-pill {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
    background: rgba(52, 211, 153, 0.14); color: var(--green); border: 1px solid rgba(52, 211, 153, 0.35);
  }
  .status-pill.offline { background: rgba(248, 113, 113, 0.14); color: var(--red); border-color: rgba(248, 113, 113, 0.35); }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
  main { max-width: 1260px; margin: 0 auto; padding: 20px 24px 48px; display: grid; gap: 20px; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; }
  .stat {
    background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px;
  }
  .stat .label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
  .stat .value { font-size: 26px; font-weight: 700; margin-top: 6px; font-variant-numeric: tabular-nums; }
  .panel {
    background: var(--panel); border: 1px solid var(--border); border-radius: 14px; overflow: hidden;
  }
  .panel-header {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
    padding: 14px 18px; border-bottom: 1px solid var(--border); background: var(--panel-alt);
  }
  .panel-header h2 { margin: 0; font-size: 14px; letter-spacing: 0.05em; text-transform: uppercase; }
  .panel-body { padding: 14px 18px; }
  .empty { color: var(--muted); font-size: 13px; padding: 12px 0; }
  .approval-card {
    border: 1px solid rgba(251, 191, 36, 0.55);
    background: rgba(251, 191, 36, 0.07);
    border-radius: 12px; padding: 14px 16px; margin-bottom: 12px;
  }
  .approval-card.critical { border-color: rgba(248, 113, 113, 0.7); background: rgba(248, 113, 113, 0.09); }
  .approval-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .approval-title { font-weight: 700; font-size: 14px; }
  .approval-detail { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--muted); margin: 8px 0 12px; word-break: break-word; }
  .btn-row { display: flex; gap: 8px; flex-wrap: wrap; }
  button {
    cursor: pointer; border: 1px solid var(--border); border-radius: 8px; padding: 7px 13px;
    font-size: 12px; font-weight: 600; background: #1c2740; color: var(--text);
  }
  button:hover { filter: brightness(1.15); }
  button.btn-allow { background: rgba(52, 211, 153, 0.18); border-color: rgba(52, 211, 153, 0.5); color: var(--green); }
  button.btn-session { background: rgba(56, 189, 248, 0.18); border-color: rgba(56, 189, 248, 0.5); color: var(--cyan); }
  button.btn-deny { background: rgba(248, 113, 113, 0.18); border-color: rgba(248, 113, 113, 0.5); color: var(--red); }
  .grid-2 { display: grid; grid-template-columns: 360px 1fr; gap: 20px; align-items: start; }
  @media (max-width: 920px) { .grid-2 { grid-template-columns: 1fr; } }
  .session-item {
    border: 1px solid var(--border); border-radius: 10px; padding: 12px; margin-bottom: 10px; background: rgba(255,255,255,0.02);
  }
  .session-item.tainted { border-color: rgba(248, 113, 113, 0.55); background: rgba(248, 113, 113, 0.06); }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700; text-transform: uppercase;
  }
  .b-critical, .b-blocked, .b-tainted { background: rgba(248, 113, 113, 0.2); color: var(--red); }
  .b-high, .b-sanitized { background: rgba(251, 191, 36, 0.2); color: var(--amber); }
  .b-medium, .b-audited { background: rgba(56, 189, 248, 0.2); color: var(--cyan); }
  .b-allowed, .b-clean { background: rgba(52, 211, 153, 0.18); color: var(--green); }
  .b-kind { background: rgba(192, 132, 252, 0.18); color: var(--purple); }
  .filters { display: flex; gap: 6px; flex-wrap: wrap; }
  .filters button.active { background: var(--gold); color: #0b0f17; border-color: var(--gold); }
  .event-row {
    display: grid; grid-template-columns: 80px 92px 1fr; gap: 10px; align-items: start;
    padding: 10px 0; border-bottom: 1px solid rgba(36, 48, 71, 0.65); font-size: 13px;
  }
  .event-row:last-child { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .muted { color: var(--muted); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>CANARYWIRE LIVE SHIELD</h1>
    <span>v${safeVersion} · 100% Local · Zero Telemetry</span>
  </div>
  <div id="connPill" class="status-pill"><span class="dot"></span><span id="connText">Connecting…</span></div>
</header>
<main>
  <section class="stats">
    <div class="stat"><div class="label">Active Sessions</div><div class="value" id="stSessions">0</div></div>
    <div class="stat"><div class="label">Pending Prompts</div><div class="value" id="stPending" style="color:var(--amber)">0</div></div>
    <div class="stat"><div class="label">Tainted Sessions</div><div class="value" id="stTainted" style="color:var(--red)">0</div></div>
    <div class="stat"><div class="label">Blocked Actions</div><div class="value" id="stBlocked" style="color:var(--red)">0</div></div>
    <div class="stat"><div class="label">Total Events</div><div class="value" id="stEvents">0</div></div>
  </section>

  <section class="panel" id="approvalsPanel">
    <div class="panel-header">
      <h2>Interactive Approvals Queue (--mode prompt)</h2>
      <span class="muted mono" style="font-size:11px">Fail-closed on timeout</span>
    </div>
    <div class="panel-body" id="approvalsBody"><div class="empty">No pending approval prompts.</div></div>
  </section>

  <div class="grid-2">
    <section class="panel">
      <div class="panel-header"><h2>Sessions &amp; Taint Radar</h2></div>
      <div class="panel-body" id="sessionsBody"><div class="empty">No wrapped MCP sessions connected yet.</div></div>
    </section>

    <section class="panel">
      <div class="panel-header">
        <h2>Live Security Event Stream</h2>
        <div class="filters" id="filterBar">
          <button data-filter="all" class="active">All</button>
          <button data-filter="blocked">Blocked</button>
          <button data-filter="taint">Taint</button>
          <button data-filter="dlp">DLP</button>
          <button data-filter="rugpull">Rug-Pull</button>
          <button data-filter="ssrf">SSRF</button>
        </div>
      </div>
      <div class="panel-body" id="eventsBody"><div class="empty">Waiting for live events…</div></div>
    </section>
  </div>
</main>
<script>
const TOKEN = ${safeTokenJson};
const state = { sessions: [], events: [], pendingApprovals: [], filter: "all" };

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
}

function fmtTime(ts) {
  try { return new Date(ts).toLocaleTimeString(); } catch { return ""; }
}

async function resolveApproval(id, decision) {
  await fetch("/api/approvals/" + encodeURIComponent(id) + "/resolve", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CanaryWire-Token": TOKEN },
    body: JSON.stringify({ decision })
  });
}

function render() {
  const blockedCount = state.events.filter((e) => e.event.action === "blocked").length;
  const taintedCount = state.sessions.filter((s) => s.taint && s.taint.tainted).length;
  document.getElementById("stSessions").textContent = String(state.sessions.length);
  document.getElementById("stPending").textContent = String(state.pendingApprovals.length);
  document.getElementById("stTainted").textContent = String(taintedCount);
  document.getElementById("stBlocked").textContent = String(blockedCount);
  document.getElementById("stEvents").textContent = String(state.events.length);

  const ab = document.getElementById("approvalsBody");
  if (state.pendingApprovals.length === 0) {
    ab.innerHTML = '<div class="empty">No pending approval prompts.</div>';
  } else {
    ab.innerHTML = state.pendingApprovals.map((a) => {
      const rem = Math.max(0, Math.ceil((Date.parse(a.expiresAt) - Date.now()) / 1000));
      return '<div class="approval-card ' + (a.severity === "critical" ? "critical" : "") + '">' +
        '<div class="approval-top">' +
          '<div class="approval-title">' +
            '<span class="badge b-' + esc(a.severity) + '">' + esc(a.severity) + '</span> ' +
            '<span class="badge b-kind">' + esc(a.kind) + '</span> ' +
            esc(a.summary) +
          '</div>' +
          '<span class="mono muted">' + esc(a.sessionName) + ' · ' + rem + 's left</span>' +
        '</div>' +
        '<div class="approval-detail">' + esc(a.detail) + '</div>' +
        '<div class="btn-row">' +
          '<button class="btn-allow" onclick="resolveApproval(' + JSON.stringify(a.id) + ',\\'allow_once\\')">Allow Once</button>' +
          '<button class="btn-session" onclick="resolveApproval(' + JSON.stringify(a.id) + ',\\'allow_session\\')">Allow Tool (Session)</button>' +
          '<button class="btn-deny" onclick="resolveApproval(' + JSON.stringify(a.id) + ',\\'deny\\')">Deny</button>' +
        '</div>' +
      '</div>';
    }).join("");
  }

  const sb = document.getElementById("sessionsBody");
  if (state.sessions.length === 0) {
    sb.innerHTML = '<div class="empty">No wrapped MCP sessions connected yet.</div>';
  } else {
    sb.innerHTML = state.sessions.map((s) => {
      const tainted = s.taint && s.taint.tainted;
      const srcHtml = tainted && s.taint.sources.length
        ? '<div class="mono muted" style="margin-top:6px">Sources: ' + s.taint.sources.map((x) => esc(x.label) + ' (' + x.tokenCount + ')').join(", ") + '</div>'
        : '';
      return '<div class="session-item ' + (tainted ? 'tainted' : '') + '">' +
        '<div style="display:flex;justify-content:space-between;gap:8px;align-items:center">' +
          '<strong>' + esc(s.sessionName) + '</strong>' +
          '<span class="badge ' + (tainted ? 'b-tainted' : 'b-clean') + '">' + (tainted ? 'TAINTED (' + s.taint.tokenCount + ')' : 'CLEAN') + '</span>' +
        '</div>' +
        '<div class="mono muted" style="margin-top:4px">' + esc(s.transport) + ' · mode=' + esc(s.mode) + ' · events=' + s.eventCount + ' · blocked=' + s.blockedCount + '</div>' +
        srcHtml +
      '</div>';
    }).join("");
  }

  const filtered = state.events.filter((item) => {
    const ev = item.event;
    if (state.filter === "blocked") return ev.action === "blocked";
    if (state.filter === "taint") return ev.kind === "taint-exfil" || ev.kind === "taint-source";
    if (state.filter === "dlp") return ev.kind === "tool-call-dlp";
    if (state.filter === "rugpull") return ev.kind === "tools-list-rugpull" || ev.kind === "tools-list-poison";
    if (state.filter === "ssrf") return ev.kind === "ssrf-blocked" || ev.kind === "egress";
    return true;
  }).slice(-150).reverse();

  const eb = document.getElementById("eventsBody");
  if (filtered.length === 0) {
    eb.innerHTML = '<div class="empty">No matching events yet.</div>';
  } else {
    eb.innerHTML = filtered.map((item) => {
      const ev = item.event;
      return '<div class="event-row">' +
        '<div class="mono muted">' + esc(fmtTime(ev.ts)) + '</div>' +
        '<div><span class="badge b-' + esc(ev.action) + '">' + esc(ev.action) + '</span></div>' +
        '<div>' +
          '<div><span class="badge b-kind">' + esc(ev.kind) + '</span> <strong>' + esc(ev.summary) + '</strong></div>' +
          '<div class="mono muted" style="margin-top:3px">' + esc(item.sessionName) + ' · ' + esc(ev.detail) + '</div>' +
        '</div>' +
      '</div>';
    }).join("");
  }
}

document.getElementById("filterBar").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-filter]");
  if (!btn) return;
  state.filter = btn.getAttribute("data-filter");
  document.querySelectorAll("#filterBar button").forEach((b) => b.classList.toggle("active", b === btn));
  render();
});

setInterval(() => { if (state.pendingApprovals.length > 0) render(); }, 1000);

function connect() {
  const es = new EventSource("/api/stream?token=" + encodeURIComponent(TOKEN));
  const pill = document.getElementById("connPill");
  const txt = document.getElementById("connText");
  es.onopen = () => { pill.classList.remove("offline"); txt.textContent = "Live Connected"; };
  es.onerror = () => { pill.classList.add("offline"); txt.textContent = "Reconnecting…"; };
  es.addEventListener("init", (m) => {
    const d = JSON.parse(m.data);
    state.sessions = d.sessions || [];
    state.events = d.events || [];
    state.pendingApprovals = d.pendingApprovals || [];
    render();
  });
  es.addEventListener("event", (m) => {
    state.events.push(JSON.parse(m.data));
    if (state.events.length > 500) state.events.shift();
    render();
  });
  es.addEventListener("session-update", (m) => {
    const s = JSON.parse(m.data);
    const idx = state.sessions.findIndex((x) => x.sessionId === s.sessionId);
    if (idx >= 0) state.sessions[idx] = s;
    else state.sessions.unshift(s);
    render();
  });
  es.addEventListener("approval-request", (m) => {
    state.pendingApprovals.unshift(JSON.parse(m.data));
    render();
  });
  es.addEventListener("approval-resolved", (m) => {
    const r = JSON.parse(m.data);
    state.pendingApprovals = state.pendingApprovals.filter((a) => a.id !== r.id);
    render();
  });
}
connect();
</script>
</body>
</html>`;
}

export async function startDaemon(opts: DaemonOptions = {}): Promise<DaemonServer> {
  const host = opts.host ?? DEFAULT_HOST;
  const requestedPort = opts.port ?? DEFAULT_PORT;
  const token = opts.token ?? randomBytes(32).toString("hex");
  const statePath = opts.statePath ?? defaultDaemonStatePath();
  const maxEvents = opts.maxEvents ?? DEFAULT_MAX_EVENTS;
  const stderr = opts.stderr ?? process.stderr;
  const version = packageVersion();
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();

  const auditLogPath = opts.auditLogPath ? resolve(opts.auditLogPath) : undefined;
  if (auditLogPath) {
    mkdirSync(dirname(auditLogPath), { recursive: true });
  }

  const sessions = new Map<string, DaemonSessionRecord>();
  const events: DaemonEventEnvelope[] = [];
  const pendingApprovals = new Map<string, PendingApprovalEntry>();
  const sseClients = new Set<ServerResponse>();
  let eventSeq = 1;
  let approvalSeq = 1;
  let boundPort = requestedPort;

  const broadcast = (eventName: string, data: unknown): void => {
    const frame = `event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of sseClients) {
      if (client.writableEnded) {
        sseClients.delete(client);
        continue;
      }
      try {
        client.write(frame);
      } catch {
        sseClients.delete(client);
      }
    }
  };

  const getState = (): DaemonStateSnapshot => ({
    version,
    startedAt,
    sessions: [...sessions.values()],
    events: [...events],
    pendingApprovals: [...pendingApprovals.values()].map((p) => p.record),
  });

  const resolveApproval = (id: string, decision: ApprovalDecision, expired = false): boolean => {
    const entry = pendingApprovals.get(id);
    if (!entry) return false;
    clearTimeout(entry.timer);
    pendingApprovals.delete(id);
    entry.record.status = expired ? "expired" : "resolved";
    entry.record.decision = decision;
    entry.record.resolvedAt = new Date().toISOString();
    broadcast("approval-resolved", entry.record);
    entry.resolve(decision);
    return true;
  };

  const keepAliveInterval = setInterval(() => {
    for (const client of sseClients) {
      if (client.writableEnded) {
        sseClients.delete(client);
        continue;
      }
      try {
        client.write(": ping\n\n");
      } catch {
        sseClients.delete(client);
      }
    }
  }, 15_000);
  keepAliveInterval.unref?.();

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    if (!isAllowedHostHeader(req.headers["host"], host)) {
      sendJson(res, 403, { error: "Forbidden Host header (DNS rebinding protection)" });
      return;
    }

    const method = (req.method ?? "GET").toUpperCase();
    const parsedUrl = new URL(req.url ?? "/", `http://${formatHost(host)}:${boundPort}`);
    const pathname = parsedUrl.pathname;

    // Dashboard HTML (localhost only)
    if (method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      const html = renderDashboardHtml(token, version);
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": String(Buffer.byteLength(html, "utf8")),
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
        Connection: "close",
      });
      res.end(html);
      return;
    }

    // Unauthenticated minimal health probe
    if (method === "GET" && (pathname === "/api/health" || pathname === "/healthz")) {
      sendJson(res, 200, {
        ok: true,
        service: "canarywire-daemon",
        version,
        uptimeMs: Date.now() - startedMs,
        sessionsCount: sessions.size,
        pendingApprovalsCount: pendingApprovals.size,
        eventsCount: events.length,
      });
      return;
    }

    // CSRF protection for mutating API endpoints
    if (method === "POST" && !isAllowedOriginHeader(req.headers["origin"], host, boundPort)) {
      sendJson(res, 403, { error: "Cross-origin POST rejected by CanaryWire daemon" });
      return;
    }

    // All remaining /api/* endpoints require authentication
    const headerToken =
      typeof req.headers["x-canarywire-token"] === "string" ? req.headers["x-canarywire-token"] : undefined;
    const queryToken = pathname === "/api/stream" ? parsedUrl.searchParams.get("token") ?? undefined : undefined;
    if (!safeTokenEquals(headerToken ?? queryToken, token)) {
      sendJson(res, 401, { error: "Unauthorized: invalid or missing X-CanaryWire-Token" });
      return;
    }

    if (method === "GET" && pathname === "/api/state") {
      sendJson(res, 200, getState());
      return;
    }

    if (method === "GET" && pathname === "/api/stream") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        Connection: "keep-alive",
      });
      res.flushHeaders();
      sseClients.add(res);
      res.write(`event: init\ndata: ${JSON.stringify(getState())}\n\n`);
      req.once("close", () => {
        sseClients.delete(res);
      });
      return;
    }

    if (method === "POST" && pathname === "/api/events") {
      let body: DaemonTelemetryPayload;
      try {
        body = (await readJsonBody(req)) as DaemonTelemetryPayload;
      } catch (e) {
        sendJson(res, 400, { error: (e as Error).message });
        return;
      }

      if (!body || typeof body.sessionId !== "string" || !body.sessionId) {
        sendJson(res, 400, { error: "Missing sessionId" });
        return;
      }

      const now = new Date().toISOString();
      const existing = sessions.get(body.sessionId);
      const sessionRec: DaemonSessionRecord = existing ?? {
        sessionId: body.sessionId,
        sessionName: body.sessionName || body.sessionId,
        transport: body.transport === "http-proxy" ? "http-proxy" : "stdio",
        mode: body.mode || "block",
        firstSeenAt: now,
        lastSeenAt: now,
        eventCount: 0,
        blockedCount: 0,
        taint: { tainted: false, tokenCount: 0, sources: [] },
      };

      sessionRec.lastSeenAt = now;
      if (body.sessionName) sessionRec.sessionName = body.sessionName;
      if (body.mode) sessionRec.mode = body.mode;
      if (body.taint) sessionRec.taint = body.taint;

      if (body.event) {
        sessionRec.eventCount++;
        if (body.event.action === "blocked") sessionRec.blockedCount++;
        const envelope: DaemonEventEnvelope = {
          id: `ev-${eventSeq++}`,
          sessionId: sessionRec.sessionId,
          sessionName: sessionRec.sessionName,
          transport: sessionRec.transport,
          event: body.event,
        };
        events.push(envelope);
        if (events.length > maxEvents) events.shift();
        broadcast("event", envelope);

        if (auditLogPath) {
          try {
            appendFileSync(auditLogPath, JSON.stringify(envelope) + "\n", "utf8");
          } catch {
            /* ignore log write errors */
          }
        }
      }

      sessions.set(sessionRec.sessionId, sessionRec);
      broadcast("session-update", sessionRec);
      sendJson(res, 202, { ok: true });
      return;
    }

    if (method === "POST" && pathname === "/api/approvals") {
      let body: ApprovalRequestInput;
      try {
        body = (await readJsonBody(req)) as ApprovalRequestInput;
      } catch (e) {
        sendJson(res, 400, { error: (e as Error).message });
        return;
      }

      if (!body || typeof body.summary !== "string") {
        sendJson(res, 400, { error: "Invalid approval request payload" });
        return;
      }

      const timeoutMs =
        typeof body.timeoutMs === "number" && Number.isFinite(body.timeoutMs)
          ? Math.max(500, Math.min(300_000, body.timeoutMs))
          : 30_000;
      const id = `apr-${approvalSeq++}-${randomBytes(4).toString("hex")}`;
      const nowMs = Date.now();
      const record: ApprovalRequestRecord = {
        ...body,
        id,
        timeoutMs,
        createdAt: new Date(nowMs).toISOString(),
        expiresAt: new Date(nowMs + timeoutMs).toISOString(),
        status: "pending",
      };

      const decision = await new Promise<ApprovalDecision>((resolveDecision) => {
        const timer = setTimeout(() => {
          resolveApproval(id, "deny", true);
        }, timeoutMs);

        pendingApprovals.set(id, {
          record,
          timer,
          resolve: resolveDecision,
        });

        broadcast("approval-request", record);

        if (!opts.quiet) {
          try {
            stderr.write(
              `[canarywire daemon] [PROMPT ${id}] [${record.severity.toUpperCase()}] ${record.summary} — ${record.detail} (timeout ${Math.round(timeoutMs / 1000)}s)\n`,
            );
          } catch {
            /* ignore */
          }
        }

        // If the waiting wrap/proxy client disconnects early, fail closed and clean up
        req.once("close", () => {
          if (!res.writableEnded && pendingApprovals.has(id)) {
            resolveApproval(id, "deny", true);
          }
        });
      });

      if (!res.writableEnded) {
        sendJson(res, 200, { id, decision, status: record.status });
      }
      return;
    }

    const resolveMatch = pathname.match(/^\/api\/approvals\/([^/]+)\/resolve$/);
    if (method === "POST" && resolveMatch) {
      const approvalId = decodeURIComponent(resolveMatch[1]!);
      let body: { decision?: unknown };
      try {
        body = (await readJsonBody(req)) as { decision?: unknown };
      } catch (e) {
        sendJson(res, 400, { error: (e as Error).message });
        return;
      }
      if (typeof body.decision !== "string" || !ALLOWED_DECISIONS.has(body.decision as ApprovalDecision)) {
        sendJson(res, 400, { error: "decision must be one of: allow_once, allow_session, deny" });
        return;
      }
      const ok = resolveApproval(approvalId, body.decision as ApprovalDecision);
      if (!ok) {
        sendJson(res, 404, { error: `Approval "${approvalId}" not found or already resolved` });
        return;
      }
      sendJson(res, 200, { ok: true, id: approvalId, decision: body.decision });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  };

  const server: Server = createServer((req, res) => {
    void handleRequest(req, res);
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(requestedPort, host, () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });

  const addr = server.address() as AddressInfo;
  boundPort = addr.port;
  const url = `http://${formatHost(host)}:${boundPort}`;

  if (opts.registerState !== false) {
    writeDaemonDescriptor(
      {
        pid: process.pid,
        url,
        token,
        startedAt,
        version,
      },
      statePath,
    );
  }

  return {
    host,
    port: boundPort,
    url,
    token,
    statePath,
    getState,
    resolveApproval: (id, decision) => resolveApproval(id, decision),
    close: async () => {
      clearInterval(keepAliveInterval);
      for (const id of [...pendingApprovals.keys()]) {
        resolveApproval(id, "deny", true);
      }
      for (const client of sseClients) {
        try {
          client.end();
        } catch {
          /* ignore */
        }
      }
      sseClients.clear();
      if (opts.registerState !== false) {
        removeDaemonDescriptor(process.pid, statePath);
      }
      server.closeAllConnections?.();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

export async function runDaemon(opts: DaemonOptions = {}): Promise<number> {
  const stderr = opts.stderr ?? process.stderr;
  const daemon = await startDaemon(opts);

  if (!opts.quiet) {
    stderr.write(
      `[canarywire daemon] Live Shield Dashboard: ${daemon.url}/\n` +
        `[canarywire daemon] State file: ${daemon.statePath}\n` +
        `[canarywire daemon] Ready for \`canarywire wrap --mode prompt\` and \`canarywire proxy --mode prompt\`.\n` +
        `[canarywire daemon] Press Ctrl+C to stop.\n`,
    );
  }

  await new Promise<void>((resolveStop) => {
    const onSignal = (): void => {
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
      resolveStop();
    };
    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);
  });

  await daemon.close();
  return 0;
}
