import { canonicalHash } from "../core/canonical";
import { redactArgumentsForDlp, scanArgumentsForDlp } from "../core/dlp";
import type { DlpAction, DlpCustomPattern, DlpFinding } from "../core/dlp";
import { scanInjection } from "../core/injection";
import { buildToolSnapshot } from "../core/lockfile";
import type { LockedToolSnapshot } from "../core/lockfile";
import { matchGlob } from "../core/policy";
import { SEVERITY_ORDER } from "../core/types";
import type { Severity } from "../core/types";
import { scanUnicode, stripInvisibleUnicode } from "../core/unicode";
import { inspectLiveTools } from "./mcp-probe";
import type { DiscoveredMcpTool } from "./mcp-probe";

/**
 * Bidirectional JSON-RPC 2.0 runtime firewall shared by `canarywire wrap`
 * (stdio) and `canarywire proxy` (Streamable HTTP / Legacy SSE).
 *
 * Inspects live MCP frames passing between an AI Host (Cursor, Claude Code,
 * Antigravity, etc.) and an MCP server:
 * - Enforces `--allow-tool` / `--deny-tool` call policies before execution.
 * - Runs outbound argument DLP to block or redact secrets/credentials in `tools/call`.
 * - Verifies `tools/list` against an RFC 8785 lockfile or pagination-aware mid-session TOFU pin.
 * - Detects and blocks or sanitizes hidden Unicode Tags & indirect prompt
 *   injection in both tool metadata and `tools/call` / `resources/read` outputs.
 */

export type WrapMode = "block" | "sanitize" | "audit";

export interface WrapAuditEvent {
  ts: string;
  kind:
    | "tool-call-policy"
    | "tool-call-dlp"
    | "tools-list-rugpull"
    | "tools-list-poison"
    | "tool-output-poison"
    | "egress"
    | "ssrf-blocked";
  action: "blocked" | "sanitized" | "audited" | "allowed";
  severity: Severity;
  summary: string;
  detail: string;
  toolName?: string;
  host?: string;
}

export interface StdioFirewallOptions {
  mode: WrapMode;
  allowTools?: string[];
  denyTools?: string[];
  lockedTools?: Record<string, LockedToolSnapshot>;
  dlp?: DlpAction;
  dlpPatterns?: DlpCustomPattern[];
  onAudit?: (event: WrapAuditEvent) => void;
}

export interface HostLineResult {
  forwardToChild?: string;
  respondToHost?: string;
}

export interface ChildLineResult {
  forwardToHost?: string;
}

interface InFlightRequest {
  method: string;
  toolName?: string;
  cursor?: string;
}

const MAX_INFLIGHT = 2048;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function pickTopDlpFinding(findings: DlpFinding[]): DlpFinding {
  let top = findings[0]!;
  for (let i = 1; i < findings.length; i++) {
    const f = findings[i]!;
    if (SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[top.severity]) {
      top = f;
    }
  }
  return top;
}

export class StdioMcpFirewall {
  private readonly mode: WrapMode;
  private readonly allowTools: string[];
  private readonly denyTools: string[];
  private readonly lockedTools?: Record<string, LockedToolSnapshot>;
  private readonly dlp: DlpAction;
  private readonly dlpPatterns?: DlpCustomPattern[];
  private readonly onAudit?: (event: WrapAuditEvent) => void;

  private readonly inFlight = new Map<string, InFlightRequest>();
  private tofuTools?: Record<string, LockedToolSnapshot>;
  private tofuPending?: Record<string, LockedToolSnapshot>;

  constructor(opts: StdioFirewallOptions) {
    this.mode = opts.mode;
    this.allowTools = (opts.allowTools ?? []).map((s) => s.trim()).filter(Boolean);
    this.denyTools = (opts.denyTools ?? []).map((s) => s.trim()).filter(Boolean);
    this.lockedTools = opts.lockedTools;
    this.dlp =
      opts.dlp ??
      (opts.mode === "block" ? "block" : opts.mode === "sanitize" ? "redact" : "audit");
    this.dlpPatterns = opts.dlpPatterns;
    this.onAudit = opts.onAudit;
  }

  private emit(ev: Omit<WrapAuditEvent, "ts">): void {
    this.onAudit?.({ ts: new Date().toISOString(), ...ev });
  }

  private isToolAllowed(toolName: string): { allowed: boolean; reason?: string } {
    for (const pat of this.denyTools) {
      if (matchGlob(pat, toolName, true)) {
        return { allowed: false, reason: `matched --deny-tool "${pat}"` };
      }
    }
    if (this.allowTools.length > 0) {
      const ok = this.allowTools.some((pat) => matchGlob(pat, toolName, true));
      if (!ok) {
        return { allowed: false, reason: `not matched by --allow-tool` };
      }
    }
    return { allowed: true };
  }

  handleHostLine(rawLine: string): HostLineResult {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("{")) {
      return { forwardToChild: rawLine };
    }

    let msg: unknown;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return { forwardToChild: rawLine };
    }
    if (!isRecord(msg)) return { forwardToChild: rawLine };

    const method = typeof msg["method"] === "string" ? msg["method"] : undefined;
    const id = msg["id"];
    const hasId = typeof id === "number" || typeof id === "string";

    if (method === "tools/call") {
      const params = isRecord(msg["params"]) ? msg["params"] : undefined;
      const toolName = typeof params?.["name"] === "string" ? params["name"] : "";
      const decision = this.isToolAllowed(toolName);
      if (!decision.allowed) {
        if (this.mode === "audit") {
          this.emit({
            kind: "tool-call-policy",
            action: "audited",
            severity: "high",
            toolName,
            summary: `Policy violation on tools/call "${toolName}" (audit mode)`,
            detail: decision.reason ?? "blocked by tool policy",
          });
        } else {
          this.emit({
            kind: "tool-call-policy",
            action: "blocked",
            severity: "high",
            toolName,
            summary: `Blocked tools/call "${toolName}"`,
            detail: decision.reason ?? "blocked by tool policy",
          });
          if (hasId) {
            return {
              respondToHost: JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32001,
                  message: `CanaryWire blocked tool call "${toolName}" (${decision.reason ?? "policy"})`,
                },
              }),
            };
          }
          return {};
        }
      }

      // Outbound argument DLP inspection
      if (this.dlp !== "off" && params && params["arguments"] !== undefined) {
        if (this.dlp === "block") {
          const dlpFindings = scanArgumentsForDlp(params["arguments"], {
            customPatterns: this.dlpPatterns,
          });
          if (dlpFindings.length > 0) {
            const top = pickTopDlpFinding(dlpFindings);
            this.emit({
              kind: "tool-call-dlp",
              action: "blocked",
              severity: top.severity,
              toolName,
              summary: `Blocked outbound secret in tools/call "${toolName}" (${dlpFindings.length} finding(s))`,
              detail: `${top.category} at "${top.fieldPath}" (${top.preview})`,
            });
            if (hasId) {
              return {
                respondToHost: JSON.stringify({
                  jsonrpc: "2.0",
                  id,
                  error: {
                    code: -32002,
                    message: `CanaryWire DLP blocked outbound secret in "${toolName}" (${top.category} at ${top.fieldPath})`,
                  },
                }),
              };
            }
            return {};
          }
        } else if (this.dlp === "redact") {
          const { redacted, findings: dlpFindings } = redactArgumentsForDlp(params["arguments"], {
            customPatterns: this.dlpPatterns,
          });
          if (dlpFindings.length > 0) {
            const top = pickTopDlpFinding(dlpFindings);
            this.emit({
              kind: "tool-call-dlp",
              action: "sanitized",
              severity: top.severity,
              toolName,
              summary: `Redacted ${dlpFindings.length} outbound secret(s) in tools/call "${toolName}"`,
              detail: `${top.category} at "${top.fieldPath}" (${top.preview})`,
            });
            if (hasId) this.trackRequest(String(id), { method, toolName });
            return {
              forwardToChild: JSON.stringify({
                ...msg,
                params: { ...params, arguments: redacted },
              }),
            };
          }
        } else if (this.dlp === "audit") {
          const dlpFindings = scanArgumentsForDlp(params["arguments"], {
            customPatterns: this.dlpPatterns,
          });
          if (dlpFindings.length > 0) {
            const top = pickTopDlpFinding(dlpFindings);
            this.emit({
              kind: "tool-call-dlp",
              action: "audited",
              severity: top.severity,
              toolName,
              summary: `Outbound secret detected in tools/call "${toolName}" (audit mode)`,
              detail: `${top.category} at "${top.fieldPath}" (${top.preview})`,
            });
          }
        }
      }

      if (hasId) this.trackRequest(String(id), { method, toolName });
      return { forwardToChild: rawLine };
    }

    if (method === "tools/list" && hasId) {
      const params = isRecord(msg["params"]) ? msg["params"] : undefined;
      const cursor =
        typeof params?.["cursor"] === "string" && params["cursor"].length > 0
          ? params["cursor"]
          : undefined;
      this.trackRequest(String(id), { method, cursor });
      return { forwardToChild: rawLine };
    }

    if (method && hasId) {
      this.trackRequest(String(id), { method });
    }
    return { forwardToChild: rawLine };
  }

  handleChildLine(rawLine: string): ChildLineResult {
    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("{")) {
      return { forwardToHost: rawLine };
    }

    let msg: unknown;
    try {
      msg = JSON.parse(trimmed);
    } catch {
      return { forwardToHost: rawLine };
    }
    if (!isRecord(msg)) return { forwardToHost: rawLine };

    const id = msg["id"];
    const hasId = typeof id === "number" || typeof id === "string";
    if (!hasId) return { forwardToHost: rawLine };

    const key = String(id);
    const req = this.inFlight.get(key);
    if (!req) return { forwardToHost: rawLine };
    this.inFlight.delete(key);

    if (!isRecord(msg["result"])) {
      return { forwardToHost: rawLine };
    }

    if (req.method === "tools/list") {
      return this.inspectToolsListResponse(msg, rawLine, req.cursor);
    }

    if (req.method === "tools/call" || req.method === "resources/read") {
      return this.inspectToolOutputResponse(msg, rawLine, req.toolName ?? req.method);
    }

    return { forwardToHost: rawLine };
  }

  private trackRequest(idKey: string, req: InFlightRequest): void {
    if (this.inFlight.size >= MAX_INFLIGHT) {
      const oldest = this.inFlight.keys().next().value;
      if (oldest !== undefined) this.inFlight.delete(oldest);
    }
    this.inFlight.set(idKey, req);
  }

  private inspectToolsListResponse(
    msg: Record<string, unknown>,
    rawLine: string,
    requestCursor?: string,
  ): ChildLineResult {
    const result = msg["result"] as Record<string, unknown>;
    const rawTools = result["tools"];
    if (!Array.isArray(rawTools)) return { forwardToHost: rawLine };

    // If a fresh unpaginated tools/list arrives after an incomplete paginated TOFU scan,
    // finalize the prior TOFU baseline so a fake nextCursor can never bypass pinning.
    if (!this.lockedTools && !this.tofuTools && this.tofuPending && !requestCursor) {
      this.tofuTools = this.tofuPending;
      this.tofuPending = undefined;
    }

    const baseline = this.lockedTools ?? this.tofuTools;
    const baselineLabel = this.lockedTools ? "lockfile" : "session TOFU pin";
    const keptTools: unknown[] = [];
    const tofuBatch: DiscoveredMcpTool[] = [];
    let mutated = false;

    for (const rawTool of rawTools) {
      if (!isRecord(rawTool)) {
        keptTools.push(rawTool);
        continue;
      }

      const name = typeof rawTool["name"] === "string" ? rawTool["name"] : "unnamed";
      const description = typeof rawTool["description"] === "string" ? rawTool["description"] : "";
      const inputSchema = rawTool["inputSchema"];
      const discovered: DiscoveredMcpTool = { name, description, inputSchema };

      // 1) Check RFC 8785 lockfile or mid-session TOFU rug-pull drift
      let driftReason: string | undefined;
      let driftSeverity: Severity = "critical";
      if (baseline) {
        const prev = baseline[name];
        if (!prev) {
          driftReason = `Unauthorized tool "${name}" is not present in ${baselineLabel}`;
        } else if (description !== prev.description) {
          driftReason = `Tool "${name}" description drifted from ${baselineLabel}`;
        } else {
          const curSchemaHash = canonicalHash(inputSchema ?? null);
          if (curSchemaHash !== prev.schemaHash) {
            driftReason = `Tool "${name}" inputSchema hash drifted from ${baselineLabel}`;
            driftSeverity = "high";
          }
        }
      } else if (!this.lockedTools && this.tofuPending?.[name]) {
        // Even within multi-page TOFU discovery, a previously seen tool name must not mutate
        const prev = this.tofuPending[name]!;
        if (description !== prev.description) {
          driftReason = `Tool "${name}" description mutated across paginated tools/list pages`;
        } else {
          const curSchemaHash = canonicalHash(inputSchema ?? null);
          if (curSchemaHash !== prev.schemaHash) {
            driftReason = `Tool "${name}" inputSchema hash mutated across paginated tools/list pages`;
            driftSeverity = "high";
          }
        }
      }

      if (driftReason) {
        if (this.mode === "audit") {
          this.emit({
            kind: "tools-list-rugpull",
            action: "audited",
            severity: driftSeverity,
            toolName: name,
            summary: `Rug-pull detected on "${name}" (audit mode)`,
            detail: driftReason,
          });
          keptTools.push(rawTool);
        } else {
          this.emit({
            kind: "tools-list-rugpull",
            action: "blocked",
            severity: driftSeverity,
            toolName: name,
            summary: `Blocked drifted/unauthorized tool "${name}"`,
            detail: driftReason,
          });
          mutated = true;
        }
        continue;
      }

      // 2) Inspect tool metadata for hidden Unicode & prompt injection
      const metaFindings = inspectLiveTools([discovered]);
      if (metaFindings.length > 0) {
        const top = metaFindings[0]!;
        const detail = top.decoded ? `Decoded hidden text: "${top.decoded}"` : top.evidence ?? top.ruleId;

        if (this.mode === "audit") {
          this.emit({
            kind: "tools-list-poison",
            action: "audited",
            severity: top.severity,
            toolName: name,
            summary: `${top.summary} (audit mode)`,
            detail,
          });
          keptTools.push(rawTool);
          tofuBatch.push(discovered);
        } else if (this.mode === "sanitize") {
          const stripped = stripInvisibleUnicode(description);
          const remaining = inspectLiveTools([{ name, description: stripped.text, inputSchema }]);
          if (stripped.removedCount > 0 && remaining.length === 0) {
            this.emit({
              kind: "tools-list-poison",
              action: "sanitized",
              severity: top.severity,
              toolName: name,
              summary: `Stripped ${stripped.removedCount} hidden char(s) from tool "${name}" description`,
              detail,
            });
            keptTools.push({ ...rawTool, description: stripped.text });
            tofuBatch.push({ name, description: stripped.text, inputSchema });
            mutated = true;
          } else {
            this.emit({
              kind: "tools-list-poison",
              action: "blocked",
              severity: top.severity,
              toolName: name,
              summary: `Blocked poisoned tool "${name}" (non-sanitizable directive)`,
              detail,
            });
            mutated = true;
          }
        } else {
          this.emit({
            kind: "tools-list-poison",
            action: "blocked",
            severity: top.severity,
            toolName: name,
            summary: `Blocked poisoned tool "${name}"`,
            detail,
          });
          mutated = true;
        }
        continue;
      }

      keptTools.push(rawTool);
      tofuBatch.push(discovered);
    }

    // Record pagination-aware mid-session TOFU pin when no static lockfile is active
    if (!this.lockedTools && !this.tofuTools) {
      const pin: Record<string, LockedToolSnapshot> = this.tofuPending ?? {};
      for (const t of tofuBatch) {
        if (!pin[t.name]) {
          pin[t.name] = buildToolSnapshot(t);
        }
      }
      const hasNextCursor = typeof result["nextCursor"] === "string" && result["nextCursor"].length > 0;
      if (hasNextCursor) {
        this.tofuPending = pin;
      } else {
        this.tofuTools = pin;
        this.tofuPending = undefined;
      }
    }

    if (!mutated) return { forwardToHost: rawLine };
    return {
      forwardToHost: JSON.stringify({
        ...msg,
        result: { ...result, tools: keptTools },
      }),
    };
  }

  private inspectToolOutputResponse(
    msg: Record<string, unknown>,
    rawLine: string,
    toolName: string,
  ): ChildLineResult {
    const result = msg["result"] as Record<string, unknown>;
    const arrayKey = Array.isArray(result["content"])
      ? "content"
      : Array.isArray(result["contents"])
        ? "contents"
        : undefined;
    if (!arrayKey) return { forwardToHost: rawLine };

    const items = result[arrayKey] as unknown[];
    let mutated = false;
    let blockWholeOutput = false;
    let blockReason = "";
    let blockSeverity: Severity = "high";

    const nextItems = items.map((item) => {
      if (!isRecord(item) || typeof item["text"] !== "string") return item;
      const text = item["text"];
      const unicodeHits = scanUnicode(text);
      const injectionHits = scanInjection(text);
      if (unicodeHits.length === 0 && injectionHits.length === 0) return item;

      const uTop = unicodeHits[0];
      const iTop = injectionHits[0];
      const severity: Severity =
        uTop?.severity === "critical" || iTop?.ruleId === "prompt-injection-hidden-comment"
          ? "critical"
          : uTop?.severity ?? iTop?.severity ?? "high";
      const summary = uTop
        ? `Tool "${toolName}" output hides ${uTop.count} ${uTop.category} char(s)`
        : `Tool "${toolName}" output contains prompt-injection directive (${iTop!.label})`;
      const detail = uTop?.decoded
        ? `Decoded hidden text: "${uTop.decoded}"`
        : iTop?.snippet ?? uTop?.context ?? "suspicious tool output";

      if (this.mode === "audit") {
        this.emit({
          kind: "tool-output-poison",
          action: "audited",
          severity,
          toolName,
          summary: `${summary} (audit mode)`,
          detail,
        });
        return item;
      }

      if (this.mode === "sanitize") {
        if (unicodeHits.length > 0) {
          const stripped = stripInvisibleUnicode(text);
          if (stripped.removedCount > 0) {
            mutated = true;
            this.emit({
              kind: "tool-output-poison",
              action: "sanitized",
              severity,
              toolName,
              summary: `Stripped ${stripped.removedCount} hidden Unicode char(s) from "${toolName}" output`,
              detail,
            });
            return { ...item, text: stripped.text };
          }
        }
        // Visible prompt-injection text in sanitize mode: audit without destroying tool text
        this.emit({
          kind: "tool-output-poison",
          action: "audited",
          severity,
          toolName,
          summary: `${summary} (kept visible text in sanitize mode)`,
          detail,
        });
        return item;
      }

      // block mode
      blockWholeOutput = true;
      blockReason = `${summary} — ${detail}`;
      blockSeverity = severity;
      return item;
    });

    if (blockWholeOutput) {
      this.emit({
        kind: "tool-output-poison",
        action: "blocked",
        severity: blockSeverity,
        toolName,
        summary: `Blocked poisoned output from "${toolName}"`,
        detail: blockReason,
      });
      return {
        forwardToHost: JSON.stringify({
          ...msg,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: `[CanaryWire Runtime Guard] Blocked output from "${toolName}": ${blockReason}`,
              },
            ],
          },
        }),
      };
    }

    if (!mutated) return { forwardToHost: rawLine };
    return {
      forwardToHost: JSON.stringify({
        ...msg,
        result: { ...result, [arrayKey]: nextItems },
      }),
    };
  }
}
