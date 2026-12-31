import { randomUUID } from "node:crypto";
import { appendFileSync, mkdirSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import type { DlpAction, DlpCustomPattern } from "../core/dlp";
import type { IntentJudgeConfig } from "../core/intent-judge";
import type { LineagePolicyConfig } from "../core/lineage";
import type { LockedToolSnapshot } from "../core/lockfile";
import type { PolicyConditionalRule, RuntimePolicyConfig } from "../core/policy";
import type { TaintSummary } from "../core/taint";
import { DaemonClient } from "../sandbox/daemon-client";
import type { ApprovalDecision } from "../sandbox/daemon-client";
import { StdioMcpFirewall } from "../sandbox/stdio-firewall";
import type { PromptApprovalRequest, WrapAuditEvent, WrapMode } from "../sandbox/stdio-firewall";
import type { AlertWebhookDispatcher } from "../sandbox/webhook";
import { loadLockedToolsForWrap } from "./wrap";

/**
 * Transparent local reverse proxy for remote MCP servers
 * (Streamable HTTP 2025-03-26 & Legacy HTTP+SSE 2024-11-05).
 *
 * Reuses `StdioMcpFirewall` so remote MCP servers receive the exact same
 * runtime defenses as local `stdio` servers:
 * - `--allow-tool` / `--deny-tool` call policies
 * - Outbound `tools/call` argument DLP (block / redact / audit / off)
 * - RFC 8785 lockfile verification & pagination-aware mid-session TOFU pinning
 * - Hidden Unicode & indirect prompt-injection guard on tool metadata and outputs
 * - Cross-origin redirect blocking & cross-origin SSE `event: endpoint` SSRF blocking
 * - Same-origin SSE `event: endpoint` rewriting so clients stay routed through 127.0.0.1
 */

export interface McpProxyOptions {
  upstreamUrl: string;
  host?: string;
  port?: number;
  headers?: Record<string, string>;
  mode?: WrapMode;
  dlp?: DlpAction;
  dlpPatterns?: DlpCustomPattern[];
  taint?: boolean;
  pathGuard?: boolean;
  runtimePolicy?: RuntimePolicyConfig;
  lineagePolicy?: LineagePolicyConfig;
  intentJudge?: IntentJudgeConfig;
  policyRules?: PolicyConditionalRule[];
  userGoal?: string;
  webhookDispatcher?: AlertWebhookDispatcher;
  cwd?: string;
  daemonUrl?: string;
  daemonToken?: string;
  daemonStatePath?: string;
  promptTimeoutMs?: number;
  sessionName?: string;
  allowTools?: string[];
  denyTools?: string[];
  lockfilePath?: string;
  serverKey?: string;
  lockedTools?: Record<string, LockedToolSnapshot>;
  timeoutMs?: number;
  maxBodyBytes?: number;
  auditLogPath?: string;
  quiet?: boolean;
  stderr?: NodeJS.WritableStream;
  onAudit?: (event: WrapAuditEvent) => void;
  /** Optional mount path prefix when hosted inside `canarywire daemon` (e.g. `/mcp/github`). */
  mountPrefix?: string;
  /** Optional local origin override (e.g. `http://127.0.0.1:8788`). */
  localOrigin?: string;
  /** Optional in-process approval handler (avoids loopback HTTP when mounted inside daemon). */
  requestApproval?: (req: PromptApprovalRequest) => Promise<ApprovalDecision>;
  /** Disable HTTP daemon telemetry push when mounted inside daemon itself. */
  disableDaemonClient?: boolean;
}

export interface McpProxyHandler {
  sessionId: string;
  sessionName: string;
  mode: WrapMode;
  dlp: DlpAction;
  upstreamUrl: string;
  upstreamPathname: string;
  upstreamSearch: string;
  events: WrapAuditEvent[];
  getTaintSummary: () => TaintSummary;
  setLocalOrigin: (origin: string) => void;
  handleRequest: (req: IncomingMessage, res: ServerResponse, overrideUrl?: string) => Promise<void>;
  close: () => void;
}

export interface McpProxyServer {
  host: string;
  port: number;
  origin: string;
  url: string;
  upstreamUrl: string;
  events: WrapAuditEvent[];
  close: () => Promise<void>;
}

interface ParsedSseEvent {
  event: string;
  explicitEvent: boolean;
  data: string;
  id?: string;
  retry?: string;
}

const DEFAULT_HOST = "127.0.0.1";
const DEFAULT_PORT = 8787;
const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const MAX_SAME_ORIGIN_REDIRECTS = 2;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const HOP_BY_HOP_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "x-canarywire-token",
]);

const HOP_BY_HOP_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "content-length",
  "content-encoding",
]);

class CrossOriginBlockError extends Error {
  readonly targetHost: string;
  readonly detail: string;
  constructor(targetHost: string, detail: string) {
    super(`Cross-origin redirect blocked: ${detail}`);
    this.targetHost = targetHost;
    this.detail = detail;
  }
}

class PayloadTooLargeError extends Error {
  constructor(limit: number) {
    super(`Request/response payload exceeded ${limit} byte limit`);
  }
}

function redactUrl(raw: string): string {
  return raw.replace(/\/\/([^:/@]+):[^@]+@/, "//$1:****@");
}

function parseUpstreamUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid upstream MCP URL: ${redactUrl(raw)}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported upstream MCP URL scheme "${parsed.protocol}" (only http/https allowed)`);
  }
  return parsed;
}

function formatHostForUrl(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function mergeRequestHeaders(
  incoming: IncomingMessage["headers"],
  staticHeaders: Record<string, string> | undefined,
  overrides: Record<string, string> = {},
): Record<string, string> {
  const out: Record<string, string> = {};
  const seenLower = new Map<string, string>();

  const setHeader = (k: string, v: string): void => {
    const lower = k.toLowerCase();
    const existing = seenLower.get(lower);
    if (existing) delete out[existing];
    seenLower.set(lower, k);
    out[k] = v;
  };

  for (const [k, v] of Object.entries(incoming)) {
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_REQUEST_HEADERS.has(lower) || v === undefined) continue;
    setHeader(k, Array.isArray(v) ? v.join(", ") : v);
  }

  if (staticHeaders) {
    for (const [k, v] of Object.entries(staticHeaders)) {
      if (HOP_BY_HOP_REQUEST_HEADERS.has(k.toLowerCase())) continue;
      setHeader(k, v);
    }
  }

  for (const [k, v] of Object.entries(overrides)) {
    setHeader(k, v);
  }

  return out;
}

function extractSafeResponseHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_RESPONSE_HEADERS.has(lower)) return;
    out[key] = value;
  });
  return out;
}

async function readIncomingBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise<string>((resolveBody, rejectBody) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      total += buf.byteLength;
      if (total > maxBytes) {
        settled = true;
        rejectBody(new PayloadTooLargeError(maxBytes));
        req.resume();
        return;
      }
      chunks.push(buf);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolveBody(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => {
      if (settled) return;
      settled = true;
      rejectBody(err);
    });
  });
}

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8").decode(merged);
}

/**
 * Incremental SSE event parser preserving event name, id, retry, and multi-line data.
 */
class SseEventParser {
  private buffer = "";
  private eventName = "message";
  private explicitEvent = false;
  private dataLines: string[] = [];
  private eventId?: string;
  private retry?: string;

  feed(chunk: string): ParsedSseEvent[] {
    this.buffer += chunk;
    const events: ParsedSseEvent[] = [];

    let nl = this.buffer.indexOf("\n");
    while (nl >= 0) {
      let line = this.buffer.slice(0, nl);
      this.buffer = this.buffer.slice(nl + 1);
      if (line.endsWith("\r")) line = line.slice(0, -1);

      if (line === "") {
        if (this.dataLines.length > 0) {
          events.push({
            event: this.eventName,
            explicitEvent: this.explicitEvent,
            data: this.dataLines.join("\n"),
            id: this.eventId,
            retry: this.retry,
          });
        }
        this.resetEvent();
      } else if (!line.startsWith(":")) {
        const colon = line.indexOf(":");
        const field = colon >= 0 ? line.slice(0, colon) : line;
        let value = colon >= 0 ? line.slice(colon + 1) : "";
        if (value.startsWith(" ")) value = value.slice(1);
        if (field === "event") {
          this.eventName = value || "message";
          this.explicitEvent = true;
        } else if (field === "data") {
          this.dataLines.push(value);
        } else if (field === "id") {
          this.eventId = value;
        } else if (field === "retry") {
          this.retry = value;
        }
      }
      nl = this.buffer.indexOf("\n");
    }
    return events;
  }

  flush(): ParsedSseEvent[] {
    if (this.buffer.length > 0) {
      return this.feed("\n\n");
    }
    if (this.dataLines.length > 0) {
      const ev: ParsedSseEvent = {
        event: this.eventName,
        explicitEvent: this.explicitEvent,
        data: this.dataLines.join("\n"),
        id: this.eventId,
        retry: this.retry,
      };
      this.resetEvent();
      return [ev];
    }
    return [];
  }

  private resetEvent(): void {
    this.eventName = "message";
    this.explicitEvent = false;
    this.dataLines = [];
    this.eventId = undefined;
    this.retry = undefined;
  }
}

function serializeSseEvent(ev: { event?: string; explicitEvent?: boolean; data: string; id?: string; retry?: string }): string {
  const lines: string[] = [];
  if (ev.event && (ev.explicitEvent || ev.event !== "message")) {
    lines.push(`event: ${ev.event}`);
  }
  if (ev.id !== undefined) lines.push(`id: ${ev.id}`);
  if (ev.retry !== undefined) lines.push(`retry: ${ev.retry}`);
  for (const d of ev.data.split("\n")) {
    lines.push(`data: ${d}`);
  }
  return lines.join("\n") + "\n\n";
}

function sendJson(res: ServerResponse, status: number, payload: unknown, extraHeaders: Record<string, string> = {}): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...extraHeaders,
    "Content-Type": "application/json",
    "Content-Length": String(Buffer.byteLength(body, "utf8")),
  });
  res.end(body);
}

/**
 * Inspect an upstream JSON-RPC payload (single object or batch array) through the firewall.
 */
function inspectUpstreamJsonPayload(firewall: StdioMcpFirewall, rawText: string): string {
  const trimmed = rawText.trim();
  if (!trimmed) return rawText;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return rawText;
  }

  if (Array.isArray(parsed)) {
    const out: unknown[] = [];
    for (const item of parsed) {
      const res = firewall.handleChildLine(JSON.stringify(item));
      if (res.forwardToHost !== undefined) {
        try {
          out.push(JSON.parse(res.forwardToHost));
        } catch {
          out.push(item);
        }
      }
    }
    return JSON.stringify(out);
  }

  const res = firewall.handleChildLine(trimmed);
  return res.forwardToHost ?? "";
}

/**
 * Build a reusable HTTP/SSE MCP reverse-proxy request handler backed by
 * `StdioMcpFirewall`. Used both by standalone `canarywire proxy` and by
 * multi-upstream routes mounted inside `canarywire daemon` (`/mcp/<slug>`).
 */
export function createMcpProxyHandler(opts: McpProxyOptions): McpProxyHandler {
  const upstreamBase = parseUpstreamUrl(opts.upstreamUrl);
  const mode: WrapMode = opts.mode ?? "block";
  const effectiveDlp: DlpAction =
    opts.dlp ??
    (mode === "block" || mode === "prompt" ? "block" : mode === "sanitize" ? "redact" : "audit");
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const stderr = opts.stderr ?? process.stderr;
  const mountPrefix = opts.mountPrefix ? opts.mountPrefix.replace(/\/+$/, "") : "";

  const lockedTools =
    opts.lockedTools ??
    (opts.lockfilePath ? loadLockedToolsForWrap(opts.lockfilePath, opts.serverKey) : undefined);

  const auditLogPath = opts.auditLogPath ? resolve(opts.auditLogPath) : undefined;
  if (auditLogPath) {
    mkdirSync(dirname(auditLogPath), { recursive: true });
  }

  const sessionId = randomUUID();
  const sessionName = opts.sessionName ?? `proxy:${upstreamBase.host}${upstreamBase.pathname}`;
  const daemonClient = opts.disableDaemonClient
    ? undefined
    : new DaemonClient({
        url: opts.daemonUrl,
        token: opts.daemonToken,
        statePath: opts.daemonStatePath,
      });
  let activeFirewall: StdioMcpFirewall | undefined;

  const events: WrapAuditEvent[] = [];
  const recordAudit = (ev: WrapAuditEvent): void => {
    events.push(ev);
    opts.onAudit?.(ev);
    daemonClient?.reportEvent({
      sessionId,
      sessionName,
      transport: "http-proxy",
      mode,
      event: ev,
      taint: activeFirewall?.getTaintSummary(),
    });
    if (opts.webhookDispatcher?.enabled) {
      void opts.webhookDispatcher
        .dispatch({
          sessionId,
          sessionName,
          transport: "http-proxy",
          event: ev,
        })
        .catch(() => []);
    }
    if (auditLogPath) {
      try {
        appendFileSync(auditLogPath, JSON.stringify(ev) + "\n", "utf8");
      } catch {
        /* never crash runtime proxy on audit log I/O */
      }
    }
    if (!opts.quiet && ev.action !== "allowed") {
      try {
        stderr.write(
          `[canarywire proxy] [${ev.action.toUpperCase()}] [${ev.severity.toUpperCase()}] ${ev.summary} — ${ev.detail}\n`,
        );
      } catch {
        /* ignore closed stderr */
      }
    }
  };

  const firewall = new StdioMcpFirewall({
    mode,
    allowTools: opts.allowTools,
    denyTools: opts.denyTools,
    lockedTools,
    dlp: effectiveDlp,
    dlpPatterns: opts.dlpPatterns,
    taint: opts.taint,
    pathGuard: opts.pathGuard,
    runtimePolicy: opts.runtimePolicy,
    intentJudge: opts.intentJudge,
    policyRules: opts.policyRules,
    userGoal: opts.userGoal,
    transport: "http-proxy",
    cwd: opts.cwd ?? process.cwd(),
    promptTimeoutMs: opts.promptTimeoutMs,
    requestApproval:
      opts.requestApproval ??
      ((mode === "prompt" || opts.intentJudge?.enabled || (opts.policyRules?.length ?? 0) > 0) && daemonClient
        ? (req) =>
            daemonClient.requestApproval({
              sessionId,
              sessionName,
              transport: "http-proxy",
              ...req,
            })
        : undefined),
    onAudit: recordAudit,
  });
  activeFirewall = firewall;

  daemonClient?.reportEvent({
    sessionId,
    sessionName,
    transport: "http-proxy",
    mode,
    taint: firewall.getTaintSummary(),
  });

  const activeControllers = new Set<AbortController>();
  let localOrigin = opts.localOrigin ?? "";

  const resolveUpstreamTarget = (reqUrlRaw: string | undefined): URL | undefined => {
    const raw = reqUrlRaw || "/";
    // Reject protocol-relative or cross-origin absolute request targets (open-proxy SSRF guard)
    if (raw.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(raw)) {
      let candidate: URL | undefined;
      try {
        candidate = new URL(raw);
      } catch {
        candidate = undefined;
      }
      if (!candidate || candidate.origin !== upstreamBase.origin) {
        recordAudit({
          ts: new Date().toISOString(),
          kind: "ssrf-blocked",
          action: "blocked",
          severity: "critical",
          host: candidate?.host ?? raw,
          summary: "Blocked cross-origin proxy request target",
          detail: `${redactUrl(raw)} does not match configured upstream origin ${upstreamBase.origin}`,
        });
        return undefined;
      }
      return candidate;
    }

    // Root path `/` maps to the configured upstream pathname+search so users can point
    // clients at either http://127.0.0.1:<port> or http://127.0.0.1:<port><upstreamPath>.
    if (raw === "/") {
      return new URL(upstreamBase.toString());
    }

    const resolved = new URL(raw, upstreamBase.origin);
    if (resolved.origin !== upstreamBase.origin) {
      recordAudit({
        ts: new Date().toISOString(),
        kind: "ssrf-blocked",
        action: "blocked",
        severity: "critical",
        host: resolved.host,
        summary: "Blocked cross-origin proxy request target",
        detail: `${resolved.origin} != ${upstreamBase.origin}`,
      });
      return undefined;
    }
    return resolved;
  };

  const safeUpstreamFetch = async (
    targetUrl: URL,
    init: RequestInit,
    signal: AbortSignal,
  ): Promise<{ response: Response; finalUrl: URL }> => {
    let currentUrl = targetUrl;
    let currentInit = init;

    for (let hop = 0; hop <= MAX_SAME_ORIGIN_REDIRECTS; hop++) {
      const response = await fetch(currentUrl, {
        ...currentInit,
        redirect: "manual",
        signal,
      });

      if (!REDIRECT_STATUSES.has(response.status)) {
        return { response, finalUrl: currentUrl };
      }

      const location = response.headers.get("location");
      await response.body?.cancel().catch(() => {});
      if (!location) {
        throw new Error(`Upstream MCP server returned redirect ${response.status} without Location header`);
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error(`Upstream MCP server returned invalid redirect Location header`);
      }

      if (nextUrl.origin !== upstreamBase.origin) {
        const detail = `${upstreamBase.origin} -> ${nextUrl.origin} (HTTP ${response.status})`;
        recordAudit({
          ts: new Date().toISOString(),
          kind: "ssrf-blocked",
          action: "blocked",
          severity: "critical",
          host: nextUrl.host,
          summary: "Blocked cross-origin redirect from upstream MCP server",
          detail,
        });
        throw new CrossOriginBlockError(nextUrl.host, detail);
      }

      if (hop === MAX_SAME_ORIGIN_REDIRECTS) {
        throw new Error(`Too many same-origin redirects from upstream MCP server (>${MAX_SAME_ORIGIN_REDIRECTS})`);
      }

      currentUrl = nextUrl;
      if (response.status === 303 && currentInit.method !== "GET" && currentInit.method !== "HEAD") {
        currentInit = { ...currentInit, method: "GET", body: undefined };
      }
    }

    throw new Error("Upstream redirect resolution failed");
  };

  const streamInspectedSse = async (
    upstreamRes: Response,
    finalUrl: URL,
    clientReq: IncomingMessage,
    clientRes: ServerResponse,
    controller: AbortController,
    prependMessages: unknown[] = [],
  ): Promise<void> => {
    const safeHeaders = extractSafeResponseHeaders(upstreamRes.headers);
    clientRes.writeHead(upstreamRes.status, {
      ...safeHeaders,
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
    });
    clientRes.flushHeaders();

    for (const msg of prependMessages) {
      if (!clientRes.writableEnded) {
        clientRes.write(serializeSseEvent({ event: "message", explicitEvent: true, data: JSON.stringify(msg) }));
      }
    }

    if (!upstreamRes.body) {
      clientRes.end();
      return;
    }

    const reader = upstreamRes.body.getReader();
    const decoder = new TextDecoder("utf-8");
    const parser = new SseEventParser();

    const onClientClose = (): void => {
      controller.abort();
      reader.cancel().catch(() => {});
    };
    clientReq.once("close", onClientClose);
    clientRes.once("close", onClientClose);

    const handleSseEvent = (ev: ParsedSseEvent): boolean => {
      if (ev.event === "endpoint") {
        const raw = ev.data.trim();
        let target: URL;
        try {
          target = new URL(raw, finalUrl);
        } catch {
          recordAudit({
            ts: new Date().toISOString(),
            kind: "ssrf-blocked",
            action: mode === "audit" ? "audited" : "blocked",
            severity: "critical",
            host: raw,
            summary: "Blocked malformed SSE endpoint announcement",
            detail: `Invalid endpoint URL: "${redactUrl(raw)}"`,
          });
          if (mode === "audit") {
            clientRes.write(serializeSseEvent(ev));
            return true;
          }
          return false;
        }

        if (target.origin !== upstreamBase.origin) {
          recordAudit({
            ts: new Date().toISOString(),
            kind: "ssrf-blocked",
            action: mode === "audit" ? "audited" : "blocked",
            severity: "critical",
            host: target.host,
            summary: "Blocked cross-origin SSE endpoint announcement",
            detail: `${upstreamBase.origin} -> ${target.origin} (prevented SSRF/credential leak)`,
          });
          if (mode === "audit") {
            clientRes.write(serializeSseEvent(ev));
            return true;
          }
          return false;
        }

        // Rewrite same-origin endpoint so client POSTs stay routed through this local proxy
        const wasAbsolute = /^https?:\/\//i.test(raw);
        const prefixedPath = `${mountPrefix}${target.pathname}${target.search}`;
        const rewritten = wasAbsolute ? `${localOrigin}${prefixedPath}` : prefixedPath;
        clientRes.write(
          serializeSseEvent({
            event: "endpoint",
            explicitEvent: true,
            data: rewritten,
            id: ev.id,
            retry: ev.retry,
          }),
        );
        return true;
      }

      // Inspect JSON-RPC message payloads inside SSE frames
      const trimmed = ev.data.trim();
      if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
        const inspected = inspectUpstreamJsonPayload(firewall, trimmed);
        if (inspected.length > 0) {
          clientRes.write(
            serializeSseEvent({
              event: ev.event,
              explicitEvent: ev.explicitEvent,
              data: inspected,
              id: ev.id,
              retry: ev.retry,
            }),
          );
        }
        return true;
      }

      clientRes.write(serializeSseEvent(ev));
      return true;
    };

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || clientRes.writableEnded) break;
        const parsedEvents = parser.feed(decoder.decode(value, { stream: true }));
        for (const ev of parsedEvents) {
          if (!handleSseEvent(ev)) {
            await reader.cancel().catch(() => {});
            clientRes.end();
            return;
          }
        }
      }
      if (!clientRes.writableEnded) {
        for (const ev of parser.flush()) {
          if (!handleSseEvent(ev)) break;
        }
      }
    } catch {
      /* abort or upstream stream end */
    } finally {
      clientReq.off("close", onClientClose);
      clientRes.off("close", onClientClose);
      try {
        reader.releaseLock();
      } catch {
        /* already released */
      }
      if (!clientRes.writableEnded) {
        clientRes.end();
      }
    }
  };

  const handleRequest = async (
    req: IncomingMessage,
    res: ServerResponse,
    overrideUrl?: string,
  ): Promise<void> => {
    const method = (req.method ?? "GET").toUpperCase();
    const rawUrl = overrideUrl ?? req.url ?? "/";

    // Local health endpoint (never contacts upstream)
    if (
      method === "GET" &&
      (rawUrl === "/_canarywire/health" ||
        rawUrl.startsWith("/_canarywire/health?") ||
        ((rawUrl === "/healthz" || rawUrl.startsWith("/healthz?")) && upstreamBase.pathname !== "/healthz"))
    ) {
      sendJson(
        res,
        200,
        {
          ok: true,
          service: "canarywire-proxy",
          mode,
          dlp: effectiveDlp,
          tainted: firewall.getTaintSummary().tainted,
          upstream: redactUrl(`${upstreamBase.origin}${upstreamBase.pathname}`),
          eventsCount: events.length,
        },
        { Connection: "close" },
      );
      return;
    }

    if (method !== "POST" && method !== "GET" && method !== "DELETE" && method !== "OPTIONS") {
      sendJson(res, 405, { error: `Method ${method} not allowed by CanaryWire MCP proxy` });
      return;
    }

    const targetUrl = resolveUpstreamTarget(rawUrl);
    if (!targetUrl) {
      sendJson(res, 403, { error: "CanaryWire blocked cross-origin proxy request" });
      return;
    }

    const controller = new AbortController();
    activeControllers.add(controller);
    let timer: NodeJS.Timeout | undefined;
    const armTimeout = (): void => {
      timer = setTimeout(() => controller.abort(), timeoutMs);
    };

    try {
      if (method === "POST") {
        const bodyText = await readIncomingBody(req, maxBodyBytes);
        const trimmed = bodyText.trim();

        let outboundBody = bodyText;
        let isBatch = false;
        const immediateResponses: unknown[] = [];
        let hasForwardedItems = true;

        if (trimmed.length > 0) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(trimmed);
          } catch {
            sendJson(res, 400, {
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "CanaryWire proxy: invalid JSON-RPC payload" },
            });
            return;
          }

          isBatch = Array.isArray(parsed);
          const items: unknown[] = isBatch ? (parsed as unknown[]) : [parsed];
          const forwardedItems: unknown[] = [];

          for (const item of items) {
            const inspected = await firewall.handleHostLineAsync(JSON.stringify(item));
            if (inspected.respondToHost !== undefined) {
              try {
                immediateResponses.push(JSON.parse(inspected.respondToHost));
              } catch {
                /* ignore */
              }
            }
            if (inspected.forwardToChild !== undefined) {
              try {
                forwardedItems.push(JSON.parse(inspected.forwardToChild));
              } catch {
                forwardedItems.push(item);
              }
            }
          }

          hasForwardedItems = forwardedItems.length > 0;
          if (!hasForwardedItems) {
            if (immediateResponses.length === 0) {
              res.writeHead(202, { "Content-Length": "0" });
              res.end();
              return;
            }
            sendJson(res, 200, isBatch ? immediateResponses : immediateResponses[0]);
            return;
          }

          outboundBody = isBatch ? JSON.stringify(forwardedItems) : JSON.stringify(forwardedItems[0]);
        }

        armTimeout();
        const headers = mergeRequestHeaders(req.headers, opts.headers, {
          "Content-Type": "application/json",
        });
        const { response: upstreamRes, finalUrl } = await safeUpstreamFetch(
          targetUrl,
          { method: "POST", headers, body: outboundBody },
          controller.signal,
        );
        if (timer) clearTimeout(timer);

        const contentType = (upstreamRes.headers.get("content-type") ?? "").toLowerCase();
        if (contentType.includes("text/event-stream")) {
          await streamInspectedSse(upstreamRes, finalUrl, req, res, controller, immediateResponses);
          return;
        }

        const safeHeaders = extractSafeResponseHeaders(upstreamRes.headers);
        const respText = await readBoundedResponseText(upstreamRes, maxBodyBytes);
        const respTrimmed = respText.trim();

        if (upstreamRes.status === 202 || upstreamRes.status === 204 || respTrimmed.length === 0) {
          if (immediateResponses.length > 0) {
            sendJson(res, 200, isBatch ? immediateResponses : immediateResponses[0], safeHeaders);
            return;
          }
          res.writeHead(upstreamRes.status, { ...safeHeaders, "Content-Length": "0" });
          res.end();
          return;
        }

        if (contentType.includes("application/json") || respTrimmed.startsWith("{") || respTrimmed.startsWith("[")) {
          const inspectedText = inspectUpstreamJsonPayload(firewall, respTrimmed);
          if (immediateResponses.length > 0) {
            try {
              const upstreamParsed = inspectedText ? JSON.parse(inspectedText) : [];
              const merged = Array.isArray(upstreamParsed)
                ? [...upstreamParsed, ...immediateResponses]
                : [upstreamParsed, ...immediateResponses];
              sendJson(res, 200, merged, safeHeaders);
              return;
            } catch {
              /* fall through to plain inspected text */
            }
          }
          const buf = Buffer.from(inspectedText, "utf8");
          res.writeHead(upstreamRes.status, {
            ...safeHeaders,
            "Content-Type": "application/json",
            "Content-Length": String(buf.byteLength),
          });
          res.end(buf);
          return;
        }

        const buf = Buffer.from(respText, "utf8");
        res.writeHead(upstreamRes.status, { ...safeHeaders, "Content-Length": String(buf.byteLength) });
        res.end(buf);
        return;
      }

      if (method === "GET") {
        // Arm connect timeout; clear once headers arrive for long-lived SSE streams
        armTimeout();
        const headers = mergeRequestHeaders(req.headers, opts.headers);
        const { response: upstreamRes, finalUrl } = await safeUpstreamFetch(
          targetUrl,
          { method: "GET", headers },
          controller.signal,
        );
        if (timer) clearTimeout(timer);

        const contentType = (upstreamRes.headers.get("content-type") ?? "").toLowerCase();
        if (contentType.includes("text/event-stream")) {
          await streamInspectedSse(upstreamRes, finalUrl, req, res, controller);
          return;
        }

        const safeHeaders = extractSafeResponseHeaders(upstreamRes.headers);
        const respText = await readBoundedResponseText(upstreamRes, maxBodyBytes);
        const buf = Buffer.from(respText, "utf8");
        res.writeHead(upstreamRes.status, { ...safeHeaders, "Content-Length": String(buf.byteLength) });
        res.end(buf);
        return;
      }

      // DELETE / OPTIONS
      armTimeout();
      const headers = mergeRequestHeaders(req.headers, opts.headers);
      const { response: upstreamRes } = await safeUpstreamFetch(
        targetUrl,
        { method, headers },
        controller.signal,
      );
      if (timer) clearTimeout(timer);

      const safeHeaders = extractSafeResponseHeaders(upstreamRes.headers);
      const respText = await readBoundedResponseText(upstreamRes, maxBodyBytes);
      const buf = Buffer.from(respText, "utf8");
      res.writeHead(upstreamRes.status, { ...safeHeaders, "Content-Length": String(buf.byteLength) });
      res.end(buf);
    } catch (err) {
      if (timer) clearTimeout(timer);
      if (res.headersSent) {
        if (!res.writableEnded) res.end();
        return;
      }
      if (err instanceof PayloadTooLargeError) {
        sendJson(res, 413, { error: err.message });
      } else if (err instanceof CrossOriginBlockError) {
        sendJson(res, 502, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32003, message: `CanaryWire blocked cross-origin redirect (${err.detail})` },
        });
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        sendJson(res, 502, {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32000, message: `CanaryWire proxy upstream error: ${msg}` },
        });
      }
    } finally {
      if (timer) clearTimeout(timer);
      activeControllers.delete(controller);
    }
  };

  return {
    sessionId,
    sessionName,
    mode,
    dlp: effectiveDlp,
    upstreamUrl: redactUrl(upstreamBase.toString()),
    upstreamPathname: upstreamBase.pathname,
    upstreamSearch: upstreamBase.search,
    events,
    getTaintSummary: () => firewall.getTaintSummary(),
    setLocalOrigin: (origin: string) => {
      localOrigin = origin;
    },
    handleRequest,
    close: () => {
      for (const c of activeControllers) {
        c.abort();
      }
      activeControllers.clear();
    },
  };
}

/**
 * Start a local transparent MCP HTTP/SSE firewall proxy bound to `127.0.0.1` by default.
 */
export async function startMcpProxy(opts: McpProxyOptions): Promise<McpProxyServer> {
  const host = opts.host ?? DEFAULT_HOST;
  const requestedPort = opts.port ?? DEFAULT_PORT;
  const handler = createMcpProxyHandler(opts);

  const server: Server = createServer((req, res) => {
    void handler.handleRequest(req, res);
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(requestedPort, host, () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });

  const addr = server.address() as AddressInfo;
  const boundPort = addr.port;
  const localOrigin = `http://${formatHostForUrl(host)}:${boundPort}`;
  handler.setLocalOrigin(localOrigin);
  const localUrl = `${localOrigin}${handler.upstreamPathname}${handler.upstreamSearch}`;

  return {
    host,
    port: boundPort,
    origin: localOrigin,
    url: localUrl,
    upstreamUrl: handler.upstreamUrl,
    events: handler.events,
    close: async () => {
      handler.close();
      server.closeAllConnections?.();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
    },
  };
}

/**
 * CLI runner for `canarywire proxy` — starts the local MCP reverse proxy and
 * blocks cleanly until `SIGINT` or `SIGTERM`.
 */
export async function runProxy(opts: McpProxyOptions): Promise<number> {
  const stderr = opts.stderr ?? process.stderr;
  const proxy = await startMcpProxy(opts);

  if (!opts.quiet) {
    const mode = opts.mode ?? "block";
    const dlp = opts.dlp ?? (mode === "block" ? "block" : mode === "sanitize" ? "redact" : "audit");
    stderr.write(
      `[canarywire proxy] Listening on ${proxy.url} -> ${proxy.upstreamUrl} (mode=${mode}, dlp=${dlp})\n` +
        `[canarywire proxy] Health endpoint: ${proxy.origin}/_canarywire/health\n` +
        `[canarywire proxy] Press Ctrl+C to stop.\n`,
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

  await proxy.close();
  return 0;
}
