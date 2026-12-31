import { existsSync, readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { ClientRequest, IncomingMessage } from "node:http";
import { homedir } from "node:os";
import { join } from "node:path";

/**
 * Zero-Dependency Local Live Shield SSE & Control Client (`packages/vscode-shield/src/shield-client.ts`).
 *
 * Connects directly to `canarywire daemon` on `127.0.0.1:8788` (discovered automatically
 * from `~/.canarywire/daemon.json`), maintains a persistent Server-Sent Events stream
 * over Node's built-in `node:http` with `X-CanaryWire-Token` header auth, and resolves
 * interactive `--mode prompt` approvals without ever leaving the IDE.
 */

export type ShieldApprovalDecision = "allow_once" | "allow_session" | "deny";
export type ShieldSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface ShieldTaintSource {
  label: string;
  tokenCount: number;
}

export interface ShieldTaintSummary {
  tainted: boolean;
  tokenCount: number;
  sources: ShieldTaintSource[];
}

export interface ShieldSessionLineage {
  parentSessionId?: string;
  rootSessionId?: string;
  ancestors?: string[];
  childSessionIds?: string[];
  depth?: number;
  agentRole?: string;
}

export interface ShieldSession {
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy" | "hook";
  mode: string;
  firstSeenAt: string;
  lastSeenAt: string;
  eventCount: number;
  blockedCount: number;
  taint: ShieldTaintSummary;
  lineage?: ShieldSessionLineage;
}

export interface ShieldRoute {
  slug: string;
  localUrl: string;
  upstreamUrl: string;
  mode: string;
  dlp: string;
  tainted: boolean;
  eventsCount: number;
  client?: string;
}

export interface ShieldAuditEvent {
  ts: string;
  kind: string;
  action: "blocked" | "sanitized" | "audited" | "allowed";
  severity: ShieldSeverity;
  summary: string;
  detail: string;
  toolName?: string;
  host?: string;
}

export interface ShieldEventEnvelope {
  id: string;
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy" | "hook";
  event: ShieldAuditEvent;
}

export interface ShieldApprovalRecord {
  id: string;
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy" | "hook";
  kind: string;
  severity: ShieldSeverity;
  toolName?: string;
  summary: string;
  detail: string;
  timeoutMs: number;
  createdAt: string;
  expiresAt: string;
  status: "pending" | "resolved" | "expired";
  decision?: ShieldApprovalDecision;
  resolvedAt?: string;
}

export interface ShieldSnapshot {
  connected: boolean;
  daemonUrl?: string;
  version?: string;
  sessions: ShieldSession[];
  routes: ShieldRoute[];
  events: ShieldEventEnvelope[];
  pendingApprovals: ShieldApprovalRecord[];
}

export interface ShieldBadgePresentation {
  mode: "offline" | "pending" | "tainted" | "clean";
  text: string;
  backgroundKind: "none" | "warning" | "error";
  tooltipMarkdown: string;
}

export interface DiscoveredDaemonTarget {
  pid?: number;
  url: string;
  token: string;
  version?: string;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

export function resolveDefaultStatePath(customPath?: string): string {
  if (customPath && customPath.trim()) return customPath.trim();
  if (process.env["CANARYWIRE_DAEMON_STATE"]) return process.env["CANARYWIRE_DAEMON_STATE"];
  return join(homedir(), ".canarywire", "daemon.json");
}

/**
 * Discover running local `canarywire daemon` from `~/.canarywire/daemon.json`
 * (strictly verifying localhost HTTP origin so the IDE never leaks tokens externally).
 */
export function discoverLocalDaemon(opts: {
  statePath?: string;
  daemonUrl?: string;
  token?: string;
} = {}): DiscoveredDaemonTarget | undefined {
  const filePath = resolveDefaultStatePath(opts.statePath);
  let desc: { pid?: number; url?: string; token?: string; version?: string } | undefined;

  if (existsSync(filePath)) {
    try {
      const parsed = JSON.parse(readFileSync(filePath, "utf8")) as Record<string, unknown>;
      if (
        typeof parsed["url"] === "string" &&
        typeof parsed["token"] === "string" &&
        (typeof parsed["pid"] !== "number" || isPidAlive(parsed["pid"]))
      ) {
        desc = {
          pid: typeof parsed["pid"] === "number" ? parsed["pid"] : undefined,
          url: parsed["url"],
          token: parsed["token"],
          version: typeof parsed["version"] === "string" ? parsed["version"] : undefined,
        };
      }
    } catch {
      desc = undefined;
    }
  }

  const rawUrl = (opts.daemonUrl && opts.daemonUrl.trim()) || desc?.url;
  const token = (opts.token && opts.token.trim()) || desc?.token || "";
  if (!rawUrl || !token) return undefined;

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    return undefined;
  }

  const host = parsedUrl.hostname.toLowerCase();
  if (
    parsedUrl.protocol !== "http:" ||
    (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]")
  ) {
    return undefined;
  }

  return {
    pid: desc?.pid,
    url: rawUrl.replace(/\/+$/, ""),
    token,
    version: desc?.version,
  };
}

/**
 * Streaming SSE frame parser tolerant of arbitrary TCP chunk boundaries and CRLF/LF line endings.
 */
export class SseStreamParser {
  private buffer = "";
  private eventName = "message";
  private dataLines: string[] = [];

  feed(chunk: string): Array<{ event: string; data: string }> {
    this.buffer += chunk;
    const out: Array<{ event: string; data: string }> = [];
    let nl = this.buffer.indexOf("\n");

    while (nl >= 0) {
      let line = this.buffer.slice(0, nl);
      this.buffer = this.buffer.slice(nl + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);

      if (line === "") {
        if (this.dataLines.length > 0) {
          out.push({ event: this.eventName, data: this.dataLines.join("\n") });
        }
        this.eventName = "message";
        this.dataLines = [];
      } else if (!line.startsWith(":")) {
        const colon = line.indexOf(":");
        const field = colon >= 0 ? line.slice(0, colon) : line;
        let value = colon >= 0 ? line.slice(colon + 1) : "";
        if (value.startsWith(" ")) value = value.slice(1);

        if (field === "event") {
          this.eventName = value || "message";
        } else if (field === "data") {
          this.dataLines.push(value);
        }
      }

      nl = this.buffer.indexOf("\n");
    }

    return out;
  }
}

/**
 * Pure presentation reducer turning a live `ShieldSnapshot` into status-bar badge text,
 * background severity color, and rich Markdown tooltip.
 */
export function computeShieldBadgeState(snap: ShieldSnapshot): ShieldBadgePresentation {
  if (!snap.connected) {
    return {
      mode: "offline",
      text: "$(shield) CanaryWire: Offline",
      backgroundKind: "none",
      tooltipMarkdown: [
        "**CanaryWire Live Shield — Offline**",
        "",
        "No local `canarywire daemon` detected at `~/.canarywire/daemon.json`.",
        "",
        "Click to start the Live Shield daemon, install login autostart (`canarywire service install`), or initialize workspace guards.",
      ].join("\n"),
    };
  }

  const pendingCount = snap.pendingApprovals.length;
  const taintedSessions = snap.sessions.filter((s) => s.taint?.tainted);
  const taintedRoutes = snap.routes.filter((r) => r.tainted);
  const totalTainted = taintedSessions.length + taintedRoutes.length;
  const taintedRoots = taintedSessions.filter((s) => !s.lineage?.parentSessionId && (s.lineage?.depth ?? 0) === 0);
  const taintedSubagents = taintedSessions.filter((s) => Boolean(s.lineage?.parentSessionId) || (s.lineage?.depth ?? 0) > 0);
  const totalBlocked = snap.events.filter((e) => e.event.action === "blocked").length;
  const lastJudgeBlock = [...snap.events]
    .reverse()
    .find((e) => e.event.kind === "intent-judge" && e.event.action === "blocked");

  const lines: string[] = [
    `**CanaryWire Live Shield${snap.version ? ` v${snap.version}` : ""}** · \`${snap.daemonUrl ?? "127.0.0.1:8788"}\``,
    "",
    `- **Sessions**: ${snap.sessions.length} active (${taintedSessions.length} tainted${taintedSubagents.length > 0 ? `, ${taintedSubagents.length} subagent(s)` : ""})`,
    `- **Remote Routes**: ${snap.routes.length} mounted${snap.routes.length > 0 ? ` (${snap.routes.map((r) => `\`/mcp/${r.slug}\``).join(", ")})` : ""}`,
    `- **Blocked Threats**: ${totalBlocked} · **Events**: ${snap.events.length}`,
  ];
  if (lastJudgeBlock) {
    lines.push(`- **Last Semantic Judge Block**: ${lastJudgeBlock.event.summary} — ${lastJudgeBlock.event.detail}`);
  }

  if (pendingCount > 0) {
    const top = snap.pendingApprovals[0]!;
    lines.push("", `**⚠️ ${pendingCount} Pending Approval(s) (\`--mode prompt\`):**`);
    lines.push(`- \`[${top.severity.toUpperCase()}]\` **${top.summary}** (${top.sessionName})`);
    lines.push("", "_Click status bar to approve or deny._");

    return {
      mode: "pending",
      text: `$(bell-dot) CanaryWire: ${pendingCount} APPROVAL${pendingCount > 1 ? "S" : ""}`,
      backgroundKind: top.severity === "critical" ? "error" : "warning",
      tooltipMarkdown: lines.join("\n"),
    };
  }

  if (totalTainted > 0) {
    const sources = taintedSessions
      .flatMap((s) => s.taint.sources.map((src) => `${src.label} (${src.tokenCount})`))
      .slice(0, 4);
    if (sources.length > 0) {
      lines.push(`- **Taint Sources**: ${sources.join(", ")}`);
    }
    lines.push("", "_Multi-agent lineage & split-exfil taint guard armed._");

    const taintedBadgeText =
      taintedSubagents.length > 0
        ? `$(flame) CanaryWire: TAINTED (${taintedRoots.length} root + ${taintedSubagents.length} subagent${taintedSubagents.length > 1 ? "s" : ""})`
        : `$(flame) CanaryWire: TAINTED (${totalTainted})`;

    return {
      mode: "tainted",
      text: taintedBadgeText,
      backgroundKind: "error",
      tooltipMarkdown: lines.join("\n"),
    };
  }

  lines.push("", "_100% Local · Zero Telemetry · Click for Shield Menu_");
  return {
    mode: "clean",
    text:
      totalBlocked > 0
        ? `$(shield) CanaryWire: CLEAN (${totalBlocked} blocked)`
        : "$(shield) CanaryWire: CLEAN",
    backgroundKind: "none",
    tooltipMarkdown: lines.join("\n"),
  };
}

export interface LiveShieldClientCallbacks {
  onStateChange?: (snapshot: ShieldSnapshot) => void;
  onApprovalRequest?: (approval: ShieldApprovalRecord) => void;
  onApprovalResolved?: (approval: { id: string; decision?: ShieldApprovalDecision; status?: string }) => void;
  onSecurityEvent?: (envelope: ShieldEventEnvelope) => void;
}

export interface LiveShieldClientOptions extends LiveShieldClientCallbacks {
  statePath?: string;
  daemonUrl?: string;
  token?: string;
  reconnectBaseMs?: number;
  pollOfflineMs?: number;
}

export class LiveShieldClient {
  private opts: LiveShieldClientOptions;
  private disposed = false;
  private activeReq?: ClientRequest;
  private activeRes?: IncomingMessage;
  private reconnectTimer?: NodeJS.Timeout;
  private reconnectAttempt = 0;
  private target?: DiscoveredDaemonTarget;

  private snapshot: ShieldSnapshot = {
    connected: false,
    sessions: [],
    routes: [],
    events: [],
    pendingApprovals: [],
  };

  constructor(opts: LiveShieldClientOptions = {}) {
    this.opts = opts;
  }

  getSnapshot(): ShieldSnapshot {
    return {
      ...this.snapshot,
      sessions: [...this.snapshot.sessions],
      routes: [...this.snapshot.routes],
      events: [...this.snapshot.events],
      pendingApprovals: [...this.snapshot.pendingApprovals],
    };
  }

  updateConfig(next: Pick<LiveShieldClientOptions, "statePath" | "daemonUrl" | "token">): void {
    this.opts = { ...this.opts, ...next };
    this.disconnectStream();
    this.reconnectAttempt = 0;
    this.connectNow();
  }

  start(): void {
    if (this.disposed) return;
    this.connectNow();
  }

  dispose(): void {
    this.disposed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = undefined;
    }
    this.disconnectStream();
  }

  async resolveApproval(id: string, decision: ShieldApprovalDecision): Promise<boolean> {
    const target = this.target ?? discoverLocalDaemon(this.opts);
    if (!target) return false;

    try {
      const res = await fetch(`${target.url}/api/approvals/${encodeURIComponent(id)}/resolve`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CanaryWire-Token": target.token,
        },
        body: JSON.stringify({ decision }),
        signal: AbortSignal.timeout(4000),
      });
      if (!res.ok) return false;
      this.snapshot.pendingApprovals = this.snapshot.pendingApprovals.filter((a) => a.id !== id);
      this.emitState();
      return true;
    } catch {
      return false;
    }
  }

  private emitState(): void {
    this.opts.onStateChange?.(this.getSnapshot());
  }

  private disconnectStream(): void {
    if (this.activeRes) {
      try {
        this.activeRes.destroy();
      } catch {
        /* ignore */
      }
      this.activeRes = undefined;
    }
    if (this.activeReq) {
      try {
        this.activeReq.destroy();
      } catch {
        /* ignore */
      }
      this.activeReq = undefined;
    }
    if (this.snapshot.connected) {
      this.snapshot = {
        connected: false,
        sessions: [],
        routes: [],
        events: [],
        pendingApprovals: [],
      };
      this.emitState();
    }
  }

  private scheduleReconnect(isOfflineDiscovery = false): void {
    if (this.disposed || this.reconnectTimer) return;
    const delay = isOfflineDiscovery
      ? (this.opts.pollOfflineMs ?? 3000)
      : Math.min(5000, (this.opts.reconnectBaseMs ?? 800) * Math.pow(2, Math.min(3, this.reconnectAttempt++)));

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      this.connectNow();
    }, delay);
    this.reconnectTimer.unref?.();
  }

  private connectNow(): void {
    if (this.disposed) return;

    const discovered = discoverLocalDaemon({
      statePath: this.opts.statePath,
      daemonUrl: this.opts.daemonUrl,
      token: this.opts.token,
    });
    this.target = discovered;

    if (!discovered) {
      this.disconnectStream();
      this.scheduleReconnect(true);
      return;
    }

    let parsed: URL;
    try {
      parsed = new URL(`${discovered.url}/api/stream`);
    } catch {
      this.scheduleReconnect(true);
      return;
    }

    const parser = new SseStreamParser();
    const req = httpRequest(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        headers: {
          Accept: "text/event-stream",
          "Cache-Control": "no-cache",
          "X-CanaryWire-Token": discovered.token,
        },
      },
      (res) => {
        this.activeRes = res;
        if (res.statusCode !== 200) {
          res.resume();
          this.disconnectStream();
          this.scheduleReconnect(false);
          return;
        }

        this.reconnectAttempt = 0;
        res.setEncoding("utf8");
        this.snapshot.connected = true;
        this.snapshot.daemonUrl = discovered.url;
        if (discovered.version) this.snapshot.version = discovered.version;
        this.emitState();

        res.on("data", (chunk: string) => {
          for (const frame of parser.feed(chunk)) {
            this.handleSseFrame(frame.event, frame.data, discovered.url);
          }
        });

        res.on("end", () => {
          if (this.disposed) return;
          this.disconnectStream();
          this.scheduleReconnect(false);
        });

        res.on("error", () => {
          if (this.disposed) return;
          this.disconnectStream();
          this.scheduleReconnect(false);
        });
      },
    );

    req.on("error", () => {
      if (this.disposed) return;
      this.disconnectStream();
      this.scheduleReconnect(false);
    });

    this.activeReq = req;
    req.end();
  }

  private handleSseFrame(eventName: string, rawData: string, daemonUrl: string): void {
    let data: unknown;
    try {
      data = JSON.parse(rawData);
    } catch {
      return;
    }
    if (!data || typeof data !== "object") return;

    if (eventName === "init") {
      const d = data as Partial<ShieldSnapshot> & { version?: string };
      const initialPending = Array.isArray(d.pendingApprovals) ? d.pendingApprovals : [];
      this.snapshot = {
        connected: true,
        daemonUrl,
        version: typeof d.version === "string" ? d.version : this.snapshot.version,
        sessions: Array.isArray(d.sessions) ? d.sessions : [],
        routes: Array.isArray(d.routes) ? d.routes : [],
        events: Array.isArray(d.events) ? d.events.slice(-200) : [],
        pendingApprovals: initialPending,
      };
      this.emitState();
      for (const pending of initialPending) {
        this.opts.onApprovalRequest?.(pending);
      }
      return;
    }

    if (eventName === "session-update") {
      const sess = data as ShieldSession;
      const idx = this.snapshot.sessions.findIndex((s) => s.sessionId === sess.sessionId);
      if (idx >= 0) this.snapshot.sessions[idx] = sess;
      else this.snapshot.sessions.unshift(sess);
      this.emitState();
      return;
    }

    if (eventName === "routes-update") {
      if (Array.isArray(data)) {
        this.snapshot.routes = data as ShieldRoute[];
        this.emitState();
      }
      return;
    }

    if (eventName === "event") {
      const env = data as ShieldEventEnvelope;
      this.snapshot.events.push(env);
      if (this.snapshot.events.length > 200) this.snapshot.events.shift();
      this.emitState();
      this.opts.onSecurityEvent?.(env);
      return;
    }

    if (eventName === "approval-request") {
      const rec = data as ShieldApprovalRecord;
      if (!this.snapshot.pendingApprovals.some((a) => a.id === rec.id)) {
        this.snapshot.pendingApprovals.unshift(rec);
      }
      this.emitState();
      this.opts.onApprovalRequest?.(rec);
      return;
    }

    if (eventName === "approval-resolved") {
      const resolved = data as { id: string; decision?: ShieldApprovalDecision; status?: string };
      this.snapshot.pendingApprovals = this.snapshot.pendingApprovals.filter((a) => a.id !== resolved.id);
      this.emitState();
      this.opts.onApprovalResolved?.(resolved);
    }
  }
}
