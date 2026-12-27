import { createHmac } from "node:crypto";
import type { Severity } from "../core/types";
import { SEVERITY_ORDER } from "../core/types";
import type { DaemonTransport } from "./daemon-client";
import type { WrapAuditEvent } from "./stdio-firewall";

/**
 * 100% Opt-In, Redacted, HMAC-Signed Alert Webhook Dispatcher (`src/sandbox/webhook.ts`).
 *
 * Security & privacy invariants:
 * - Zero telemetry by default: allocates zero timers and sends zero network requests
 *   unless the user explicitly configures `--webhook <url>` or `alerts.webhooks` in `.canarywirerc.json`.
 * - Enforces HTTPS for all non-loopback targets (allows `http://127.0.0.1` / `localhost` / `[::1]`
 *   for local SIEM collectors and unit tests).
 * - Secondary secret scrubbing guarantees raw secrets, Bearer tokens, DB passwords, and
 *   unredacted `$HOME` paths are never transmitted over webhook alerts.
 * - Supports HMAC-SHA256 payload signing (`X-CanaryWire-Timestamp` + `X-CanaryWire-Signature: sha256=<hex>`),
 *   60s sliding-window deduplication, and 20-msg/min rate limiting with non-blocking 4s timeouts.
 */

export type WebhookFormat = "auto" | "slack" | "discord" | "feishu" | "generic";

export interface WebhookEndpointSpec {
  url: string;
  format?: WebhookFormat;
  minSeverity?: Severity;
  actions?: Array<WrapAuditEvent["action"]>;
  /** Direct HMAC secret (CLI `--webhook-secret` or programmatic). */
  secret?: string;
  /** Environment variable holding the HMAC secret (recommended for `.canarywirerc.json`). */
  secretEnv?: string;
  headers?: Record<string, string>;
}

export interface WebhookAlertInput {
  eventId?: string;
  sessionId: string;
  sessionName: string;
  transport: DaemonTransport;
  event: WrapAuditEvent;
}

export interface WebhookDispatchResult {
  url: string;
  format: Exclude<WebhookFormat, "auto">;
  sent: boolean;
  status?: number;
  skippedReason?: "filtered" | "deduped" | "rate-limited";
  error?: string;
}

export interface AlertWebhookDispatcher {
  readonly enabled: boolean;
  readonly endpointsCount: number;
  dispatch: (input: WebhookAlertInput) => Promise<WebhookDispatchResult[]>;
}

export interface WebhookDispatcherOptions {
  endpoints: WebhookEndpointSpec[];
  version?: string;
  home?: string;
  env?: NodeJS.ProcessEnv;
  dedupeWindowMs?: number;
  maxPerMinute?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

// Secondary defense-in-depth scrubbing patterns so webhook alerts never leak raw credentials
const DIRECT_SECRET_PATTERNS: RegExp[] = [
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bnpm_[A-Za-z0-9]{20,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
];

export function validateWebhookUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid webhook URL: "${rawUrl}"`);
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "https:") {
    return parsed;
  }
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(host)) {
    return parsed;
  }
  throw new Error(
    `Insecure webhook URL "${parsed.origin}": remote alert webhooks must use https:// (http:// is only permitted on localhost/127.0.0.1)`,
  );
}

export function detectWebhookFormat(url: URL, preferred: WebhookFormat = "auto"): Exclude<WebhookFormat, "auto"> {
  if (preferred !== "auto") return preferred;
  const host = url.hostname.toLowerCase();
  const path = url.pathname.toLowerCase();
  if (host === "hooks.slack.com" || host.endsWith(".slack.com")) return "slack";
  if (
    (host === "discord.com" || host === "discordapp.com" || host.endsWith(".discord.com")) &&
    path.includes("/api/webhooks")
  ) {
    return "discord";
  }
  if (host.includes("feishu.cn") || host.includes("larksuite.com")) return "feishu";
  return "generic";
}

export function scrubWebhookText(raw: string, home?: string, maxLen = 400): string {
  let out = raw;
  if (home && home.length > 2) {
    const escapedFwd = home.replace(/\\/g, "/").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const escapedBack = home.replace(/\//g, "\\").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out = out.replace(new RegExp(escapedFwd, "gi"), "~");
    out = out.replace(new RegExp(escapedBack, "gi"), "~");
  }
  for (const re of DIRECT_SECRET_PATTERNS) {
    out = out.replace(re, "[REDACTED]");
  }
  out = out.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi, "$1[REDACTED]");
  out = out.replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:/@\s]+:)[^@\s]+(@)/g, "$1[REDACTED]$2");
  out = out.replace(/[\r\n\t]+/g, " ").trim();
  return out.length > maxLen ? out.slice(0, maxLen - 1) + "…" : out;
}

export function computeWebhookSignature(secret: string, timestampSec: string, rawBody: string): string {
  const digest = createHmac("sha256", secret).update(`${timestampSec}.${rawBody}`, "utf8").digest("hex");
  return `sha256=${digest}`;
}

function buildFormattedPayload(
  format: Exclude<WebhookFormat, "auto">,
  input: WebhookAlertInput,
  version: string,
  sentAtIso: string,
  home?: string,
): Record<string, unknown> {
  const ev = input.event;
  const cleanSummary = scrubWebhookText(ev.summary, home, 240);
  const cleanDetail = scrubWebhookText(ev.detail, home, 500);
  const cleanSession = scrubWebhookText(input.sessionName, home, 100);
  const cleanTool = ev.toolName ? scrubWebhookText(ev.toolName, home, 80) : undefined;
  const cleanHost = ev.host ? scrubWebhookText(ev.host, home, 120) : undefined;
  const badge = `[${ev.severity.toUpperCase()} · ${ev.action.toUpperCase()}]`;

  if (format === "slack") {
    return {
      text: `CanaryWire ${badge} ${cleanSummary} (${cleanSession})`,
      blocks: [
        {
          type: "header",
          text: {
            type: "plain_text",
            text: `CanaryWire ${badge} ${ev.kind}`,
          },
        },
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*${cleanSummary}*\n\`${cleanDetail}\``,
          },
        },
        {
          type: "context",
          elements: [
            {
              type: "mrkdwn",
              text: `Session: *${cleanSession}* (${input.transport})${cleanTool ? ` · Tool: \`${cleanTool}\`` : ""} · CanaryWire v${version}`,
            },
          ],
        },
      ],
    };
  }

  if (format === "discord") {
    const color =
      ev.severity === "critical"
        ? 0xef4444
        : ev.severity === "high"
          ? 0xf59e0b
          : ev.severity === "medium"
            ? 0x38bdf8
            : 0x34d399;
    return {
      username: "CanaryWire Shield",
      embeds: [
        {
          title: `${badge} ${cleanSummary}`,
          description: `\`${cleanDetail}\``,
          color,
          timestamp: ev.ts || sentAtIso,
          fields: [
            { name: "Kind", value: ev.kind, inline: true },
            { name: "Session", value: `${cleanSession} (${input.transport})`, inline: true },
            ...(cleanTool ? [{ name: "Tool", value: cleanTool, inline: true }] : []),
          ],
          footer: { text: `CanaryWire v${version} · Redacted Local Alert` },
        },
      ],
    };
  }

  if (format === "feishu") {
    const template = ev.severity === "critical" ? "red" : ev.severity === "high" ? "orange" : "blue";
    return {
      msg_type: "interactive",
      card: {
        header: {
          template,
          title: { tag: "plain_text", content: `CanaryWire ${badge} ${ev.kind}` },
        },
        elements: [
          {
            tag: "div",
            text: {
              tag: "lark_md",
              content: `**${cleanSummary}**\nDetail: \`${cleanDetail}\`\nSession: ${cleanSession} (${input.transport})${cleanTool ? ` · Tool: \`${cleanTool}\`` : ""}`,
            },
          },
        ],
      },
    };
  }

  return {
    schemaVersion: 1,
    tool: "canarywire",
    version,
    sentAt: sentAtIso,
    session: {
      sessionId: input.sessionId,
      sessionName: cleanSession,
      transport: input.transport,
    },
    event: {
      ...(input.eventId ? { id: input.eventId } : {}),
      ts: ev.ts || sentAtIso,
      kind: ev.kind,
      action: ev.action,
      severity: ev.severity,
      ...(cleanTool ? { toolName: cleanTool } : {}),
      ...(cleanHost ? { host: cleanHost } : {}),
      summary: cleanSummary,
      detail: cleanDetail,
    },
  };
}

/**
 * Create an opt-in alert webhook dispatcher. When `endpoints` is empty, returns
 * a zero-overhead disabled stub (`enabled: false`) that never performs I/O.
 */
export function createAlertWebhookDispatcher(opts: WebhookDispatcherOptions): AlertWebhookDispatcher {
  if (!opts.endpoints || opts.endpoints.length === 0) {
    return {
      enabled: false,
      endpointsCount: 0,
      dispatch: async () => [],
    };
  }

  const normalized = opts.endpoints.map((ep) => {
    const parsedUrl = validateWebhookUrl(ep.url);
    const format = detectWebhookFormat(parsedUrl, ep.format ?? "auto");
    const minSev: Severity = ep.minSeverity ?? "high";
    const allowedActions = new Set<WrapAuditEvent["action"]>(
      ep.actions && ep.actions.length > 0 ? ep.actions : ["blocked", "sanitized"],
    );
    return {
      spec: ep,
      parsedUrl,
      format,
      minSev,
      allowedActions,
    };
  });

  const version = opts.version ?? "2.2.0";
  const env = opts.env ?? process.env;
  const dedupeWindowMs = opts.dedupeWindowMs ?? 60_000;
  const maxPerMinute = opts.maxPerMinute ?? 20;
  const timeoutMs = opts.timeoutMs ?? 4_000;
  const fetchFn = opts.fetchImpl ?? fetch;
  const nowFn = opts.now ?? (() => Date.now());

  const dedupeCache = new Map<string, number>();
  const recentSendTimestamps: number[] = [];

  const dispatch = async (input: WebhookAlertInput): Promise<WebhookDispatchResult[]> => {
    const nowMs = nowFn();
    const sentAtIso = new Date(nowMs).toISOString();
    const results: WebhookDispatchResult[] = [];

    // Evict expired dedupe keys opportunistically
    if (dedupeCache.size > 256) {
      for (const [k, ts] of dedupeCache.entries()) {
        if (nowMs - ts >= dedupeWindowMs) dedupeCache.delete(k);
      }
    }

    // Evict timestamps older than 60s from rate-limit window
    while (recentSendTimestamps.length > 0 && nowMs - recentSendTimestamps[0]! >= 60_000) {
      recentSendTimestamps.shift();
    }

    for (const ep of normalized) {
      const ev = input.event;
      if (
        !ep.allowedActions.has(ev.action) ||
        SEVERITY_ORDER[ev.severity] < SEVERITY_ORDER[ep.minSev]
      ) {
        results.push({ url: ep.parsedUrl.href, format: ep.format, sent: false, skippedReason: "filtered" });
        continue;
      }

      const dedupeKey = `${ep.parsedUrl.href}|${input.sessionId}|${ev.kind}|${ev.action}|${ev.toolName ?? ""}|${ev.summary}`;
      const lastSent = dedupeCache.get(dedupeKey);
      if (lastSent !== undefined && nowMs - lastSent < dedupeWindowMs) {
        results.push({ url: ep.parsedUrl.href, format: ep.format, sent: false, skippedReason: "deduped" });
        continue;
      }

      if (recentSendTimestamps.length >= maxPerMinute) {
        results.push({ url: ep.parsedUrl.href, format: ep.format, sent: false, skippedReason: "rate-limited" });
        continue;
      }

      dedupeCache.set(dedupeKey, nowMs);
      recentSendTimestamps.push(nowMs);

      const payloadObj = buildFormattedPayload(ep.format, input, version, sentAtIso, opts.home);
      const rawBody = JSON.stringify(payloadObj);
      const timestampSec = String(Math.floor(nowMs / 1000));

      const headers: Record<string, string> = {
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": `CanaryWire-Webhook/${version}`,
        "X-CanaryWire-Timestamp": timestampSec,
        ...(ep.spec.headers ?? {}),
      };

      const resolvedSecret =
        ep.spec.secret ?? (ep.spec.secretEnv ? env[ep.spec.secretEnv] : undefined);
      if (resolvedSecret && resolvedSecret.length > 0) {
        headers["X-CanaryWire-Signature"] = computeWebhookSignature(resolvedSecret, timestampSec, rawBody);
      }

      try {
        const res = await fetchFn(ep.parsedUrl.href, {
          method: "POST",
          headers,
          body: rawBody,
          redirect: "manual",
          signal: AbortSignal.timeout(timeoutMs),
        });
        results.push({
          url: ep.parsedUrl.href,
          format: ep.format,
          sent: res.status >= 200 && res.status < 300,
          status: res.status,
          ...(res.status < 200 || res.status >= 300 ? { error: `HTTP ${res.status}` } : {}),
        });
      } catch (e) {
        results.push({
          url: ep.parsedUrl.href,
          format: ep.format,
          sent: false,
          error: (e as Error).message,
        });
      }
    }

    return results;
  };

  return {
    enabled: true,
    endpointsCount: normalized.length,
    dispatch,
  };
}
