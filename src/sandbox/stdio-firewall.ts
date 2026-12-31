import { canonicalHash } from "../core/canonical";
import { redactArgumentsForDlp, scanArgumentsForDlp } from "../core/dlp";
import type { DlpAction, DlpCustomPattern, DlpFinding } from "../core/dlp";
import { scanInjection } from "../core/injection";
import { inspectCapabilityCeiling } from "../core/lineage";
import type { CapabilityCeiling } from "../core/lineage";
import { buildToolSnapshot } from "../core/lockfile";
import type { LockedToolSnapshot } from "../core/lockfile";
import { inspectToolPathAccess } from "../core/path-guard";
import { matchGlob } from "../core/policy";
import type { RuntimePolicyConfig } from "../core/policy";
import { SessionTaintTracker } from "../core/taint";
import type { RequestTaintContext, TaintSummary } from "../core/taint";
import { SEVERITY_ORDER } from "../core/types";
import type { Severity } from "../core/types";
import { scanUnicode, stripInvisibleUnicode } from "../core/unicode";
import type { ApprovalDecision } from "./daemon-client";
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
 * - Tracks cross-tool session taint (sensitive file reads / secret outputs -> outbound exfil).
 * - Supports real-time interactive `--mode prompt` approvals via local daemon (fail-closed).
 * - Verifies `tools/list` against an RFC 8785 lockfile or pagination-aware mid-session TOFU pin.
 * - Detects and blocks or sanitizes hidden Unicode Tags & indirect prompt
 *   injection in both tool metadata and `tools/call` / `resources/read` outputs.
 */

export type WrapMode = "block" | "sanitize" | "audit" | "prompt";

export interface WrapAuditEvent {
  ts: string;
  kind:
    | "tool-call-policy"
    | "tool-call-dlp"
    | "taint-source"
    | "taint-exfil"
    | "tools-list-rugpull"
    | "tools-list-poison"
    | "tool-output-poison"
    | "egress"
    | "ssrf-blocked"
    | "shell-guard"
    | "path-guard"
    | "lineage-capability"
    | "hook-output-poison";
  action: "blocked" | "sanitized" | "audited" | "allowed";
  severity: Severity;
  summary: string;
  detail: string;
  toolName?: string;
  host?: string;
}

export interface PromptApprovalRequest {
  kind: WrapAuditEvent["kind"];
  severity: Severity;
  toolName?: string;
  summary: string;
  detail: string;
  timeoutMs: number;
}

export interface StdioFirewallOptions {
  mode: WrapMode;
  allowTools?: string[];
  denyTools?: string[];
  lockedTools?: Record<string, LockedToolSnapshot>;
  dlp?: DlpAction;
  dlpPatterns?: DlpCustomPattern[];
  taint?: boolean;
  pathGuard?: boolean;
  runtimePolicy?: RuntimePolicyConfig;
  capabilityCeiling?: CapabilityCeiling;
  agentRole?: string;
  cwd?: string;
  home?: string;
  promptTimeoutMs?: number;
  requestApproval?: (req: PromptApprovalRequest) => Promise<ApprovalDecision>;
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
  taintCtx?: RequestTaintContext;
}

const MAX_INFLIGHT = 2048;
const DEFAULT_PROMPT_TIMEOUT_MS = 30_000;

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
  private readonly taintEnabled: boolean;
  private readonly pathGuardEnabled: boolean;
  private readonly runtimePolicy?: RuntimePolicyConfig;
  private readonly capabilityCeiling?: CapabilityCeiling;
  private readonly agentRole?: string;
  private readonly cwd?: string;
  private readonly home?: string;
  private readonly taint = new SessionTaintTracker();
  private readonly promptTimeoutMs: number;
  private readonly requestApproval?: (req: PromptApprovalRequest) => Promise<ApprovalDecision>;
  private readonly approvedSessionKeys = new Set<string>();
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
      (opts.mode === "block" || opts.mode === "prompt"
        ? "block"
        : opts.mode === "sanitize"
          ? "redact"
          : "audit");
    this.dlpPatterns = opts.dlpPatterns;
    this.taintEnabled = opts.taint !== false;
    this.pathGuardEnabled = opts.pathGuard !== false;
    this.runtimePolicy = opts.runtimePolicy;
    this.capabilityCeiling = opts.capabilityCeiling;
    this.agentRole = opts.agentRole;
    this.cwd = opts.cwd;
    this.home = opts.home;
    this.promptTimeoutMs = opts.promptTimeoutMs ?? DEFAULT_PROMPT_TIMEOUT_MS;
    this.requestApproval = opts.requestApproval;
    this.onAudit = opts.onAudit;
  }

  getTaintSummary(): TaintSummary {
    return this.taint.getSummary();
  }

  private async askPromptApproval(req: Omit<PromptApprovalRequest, "timeoutMs">): Promise<ApprovalDecision> {
    const cacheKey = `${req.kind}:${req.toolName ?? ""}`;
    if (this.approvedSessionKeys.has(cacheKey)) {
      return "allow_session";
    }
    if (!this.requestApproval) {
      return "deny";
    }
    try {
      const decision = await this.requestApproval({
        ...req,
        timeoutMs: this.promptTimeoutMs,
      });
      if (decision === "allow_session") {
        this.approvedSessionKeys.add(cacheKey);
      }
      return decision;
    } catch {
      return "deny";
    }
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

      // Attenuated Subagent Lineage Capability Ceiling Guard
      if (this.capabilityCeiling) {
        const capHits = inspectCapabilityCeiling({
          toolName,
          toolInput: params?.["arguments"],
          ceiling: this.capabilityCeiling,
          agentRole: this.agentRole,
          cwd: this.cwd,
          home: this.home,
        });
        if (capHits.length > 0) {
          const hit = capHits[0]!;
          if (this.mode === "audit") {
            this.emit({
              kind: "lineage-capability",
              action: "audited",
              severity: hit.severity,
              toolName,
              summary: `${hit.summary} (audit mode)`,
              detail: hit.detail,
            });
          } else {
            this.emit({
              kind: "lineage-capability",
              action: "blocked",
              severity: hit.severity,
              toolName,
              summary: hit.summary,
              detail: hit.detail,
            });
            if (hasId) {
              return {
                respondToHost: JSON.stringify({
                  jsonrpc: "2.0",
                  id,
                  error: {
                    code: -32006,
                    message: `CanaryWire Lineage Guard blocked "${toolName}": ${hit.summary}`,
                  },
                }),
              };
            }
            return {};
          }
        }
      }

      // Self-Tamper & Runtime Path Capability Guard
      if ((this.pathGuardEnabled || this.runtimePolicy) && params && params["arguments"] !== undefined) {
        const pathHits = inspectToolPathAccess(toolName, params["arguments"], {
          cwd: this.cwd,
          home: this.home,
          selfTamperGuard: this.pathGuardEnabled,
          runtimePolicy: this.runtimePolicy,
        });
        if (pathHits.length > 0) {
          const hit = pathHits[0]!;
          if (this.mode === "audit") {
            this.emit({
              kind: "path-guard",
              action: "audited",
              severity: hit.severity,
              toolName,
              summary: `${hit.summary} (audit mode)`,
              detail: hit.detail,
            });
          } else {
            this.emit({
              kind: "path-guard",
              action: "blocked",
              severity: hit.severity,
              toolName,
              summary: hit.summary,
              detail: hit.detail,
            });
            if (hasId) {
              return {
                respondToHost: JSON.stringify({
                  jsonrpc: "2.0",
                  id,
                  error: {
                    code: -32005,
                    message: `CanaryWire Path Guard blocked "${toolName}": ${hit.summary}`,
                  },
                }),
              };
            }
            return {};
          }
        }
      }

      let forwardLine = rawLine;
      let effectiveArgs: unknown = params?.["arguments"];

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
            effectiveArgs = redacted;
            forwardLine = JSON.stringify({
              ...msg,
              params: { ...params, arguments: redacted },
            });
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

      // Cross-tool taint exfiltration inspection
      if (this.taintEnabled && effectiveArgs !== undefined) {
        const taintMatches = this.taint.checkOutboundArguments(effectiveArgs);
        if (taintMatches.length > 0) {
          const m = taintMatches[0]!;
          const detail = `Tainted value from ${m.sourceLabel} leaked at "${m.fieldPath}" via ${m.encoding} (${m.preview}, sha256:${m.tokenHash})`;
          if (this.mode === "audit") {
            this.emit({
              kind: "taint-exfil",
              action: "audited",
              severity: "critical",
              toolName,
              summary: `Cross-tool taint exfiltration detected in "${toolName}" (audit mode)`,
              detail,
            });
          } else {
            this.emit({
              kind: "taint-exfil",
              action: "blocked",
              severity: "critical",
              toolName,
              summary: `Blocked cross-tool taint exfiltration via "${toolName}"`,
              detail,
            });
            if (hasId) {
              return {
                respondToHost: JSON.stringify({
                  jsonrpc: "2.0",
                  id,
                  error: {
                    code: -32004,
                    message: `CanaryWire Taint Guard blocked exfiltration of sensitive data from ${m.sourceLabel} via "${toolName}"`,
                  },
                }),
              };
            }
            return {};
          }
        }
      }

      const taintCtx = this.taintEnabled ? this.taint.classifyRequest(toolName, params) : undefined;
      if (hasId) this.trackRequest(String(id), { method, toolName, taintCtx });
      return { forwardToChild: forwardLine };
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

    if (method === "resources/read" && hasId) {
      const params = isRecord(msg["params"]) ? msg["params"] : undefined;
      const taintCtx = this.taintEnabled ? this.taint.classifyRequest("resources/read", params) : undefined;
      this.trackRequest(String(id), { method, toolName: "resources/read", taintCtx });
      return { forwardToChild: rawLine };
    }

    if (method && hasId) {
      this.trackRequest(String(id), { method });
    }
    return { forwardToChild: rawLine };
  }

  /**
   * Async host-line handler supporting real-time interactive `--mode prompt`
   * approvals via local daemon. Delegates directly to `handleHostLine` when
   * `mode !== "prompt"`.
   */
  async handleHostLineAsync(rawLine: string): Promise<HostLineResult> {
    if (this.mode !== "prompt") {
      return this.handleHostLine(rawLine);
    }

    const trimmed = rawLine.trim();
    if (!trimmed.startsWith("{")) return { forwardToChild: rawLine };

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

    if (method !== "tools/call") {
      return this.handleHostLine(rawLine);
    }

    const params = isRecord(msg["params"]) ? msg["params"] : undefined;
    const toolName = typeof params?.["name"] === "string" ? params["name"] : "";

    // 1) Tool policy check with interactive prompt
    const decision = this.isToolAllowed(toolName);
    if (!decision.allowed) {
      const reason = decision.reason ?? "blocked by tool policy";
      const approval = await this.askPromptApproval({
        kind: "tool-call-policy",
        severity: "high",
        toolName,
        summary: `Approval required for tools/call "${toolName}"`,
        detail: reason,
      });
      if (approval === "deny") {
        this.emit({
          kind: "tool-call-policy",
          action: "blocked",
          severity: "high",
          toolName,
          summary: `Denied tools/call "${toolName}" (prompt)`,
          detail: reason,
        });
        if (hasId) {
          return {
            respondToHost: JSON.stringify({
              jsonrpc: "2.0",
              id,
              error: {
                code: -32001,
                message: `CanaryWire prompt denied tool call "${toolName}" (${reason})`,
              },
            }),
          };
        }
        return {};
      }
      this.emit({
        kind: "tool-call-policy",
        action: "allowed",
        severity: "info",
        toolName,
        summary: `Approved tools/call "${toolName}" (${approval})`,
        detail: reason,
      });
    }

    // 1a) Attenuated Subagent Lineage Capability Ceiling check with interactive prompt
    if (this.capabilityCeiling) {
      const capHits = inspectCapabilityCeiling({
        toolName,
        toolInput: params?.["arguments"],
        ceiling: this.capabilityCeiling,
        agentRole: this.agentRole,
        cwd: this.cwd,
        home: this.home,
      });
      if (capHits.length > 0) {
        const hit = capHits[0]!;
        const approval = await this.askPromptApproval({
          kind: "lineage-capability",
          severity: hit.severity,
          toolName,
          summary: `Approval required: ${hit.summary}`,
          detail: hit.detail,
        });
        if (approval === "deny") {
          this.emit({
            kind: "lineage-capability",
            action: "blocked",
            severity: hit.severity,
            toolName,
            summary: `Denied ${hit.summary} (prompt)`,
            detail: hit.detail,
          });
          if (hasId) {
            return {
              respondToHost: JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32006,
                  message: `CanaryWire Lineage Guard denied "${toolName}": ${hit.summary}`,
                },
              }),
            };
          }
          return {};
        }
        this.emit({
          kind: "lineage-capability",
          action: "allowed",
          severity: "info",
          toolName,
          summary: `Approved ${hit.summary} (${approval})`,
          detail: hit.detail,
        });
      }
    }

    // 1b) Self-Tamper & Runtime Path Capability check with interactive prompt
    if ((this.pathGuardEnabled || this.runtimePolicy) && params && params["arguments"] !== undefined) {
      const pathHits = inspectToolPathAccess(toolName, params["arguments"], {
        cwd: this.cwd,
        home: this.home,
        selfTamperGuard: this.pathGuardEnabled,
        runtimePolicy: this.runtimePolicy,
      });
      if (pathHits.length > 0) {
        const hit = pathHits[0]!;
        const approval = await this.askPromptApproval({
          kind: "path-guard",
          severity: hit.severity,
          toolName,
          summary: `Approval required: ${hit.summary}`,
          detail: hit.detail,
        });
        if (approval === "deny") {
          this.emit({
            kind: "path-guard",
            action: "blocked",
            severity: hit.severity,
            toolName,
            summary: `Denied ${hit.summary} (prompt)`,
            detail: hit.detail,
          });
          if (hasId) {
            return {
              respondToHost: JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32005,
                  message: `CanaryWire prompt denied "${toolName}": ${hit.summary}`,
                },
              }),
            };
          }
          return {};
        }
        this.emit({
          kind: "path-guard",
          action: "allowed",
          severity: "info",
          toolName,
          summary: `Approved protected path access on "${toolName}" (${approval})`,
          detail: hit.detail,
        });
      }
    }

    let forwardLine = rawLine;
    let effectiveArgs: unknown = params?.["arguments"];

    // 2) Outbound DLP check with interactive prompt (when dlp === "block")
    if (this.dlp !== "off" && params && params["arguments"] !== undefined) {
      if (this.dlp === "redact") {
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
          effectiveArgs = redacted;
          forwardLine = JSON.stringify({
            ...msg,
            params: { ...params, arguments: redacted },
          });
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
      } else {
        const dlpFindings = scanArgumentsForDlp(params["arguments"], {
          customPatterns: this.dlpPatterns,
        });
        if (dlpFindings.length > 0) {
          const top = pickTopDlpFinding(dlpFindings);
          const detail = `${top.category} at "${top.fieldPath}" (${top.preview})`;
          const approval = await this.askPromptApproval({
            kind: "tool-call-dlp",
            severity: top.severity,
            toolName,
            summary: `Approval required: outbound secret in "${toolName}" (${dlpFindings.length} finding(s))`,
            detail,
          });
          if (approval === "deny") {
            this.emit({
              kind: "tool-call-dlp",
              action: "blocked",
              severity: top.severity,
              toolName,
              summary: `Denied outbound secret in tools/call "${toolName}" (prompt)`,
              detail,
            });
            if (hasId) {
              return {
                respondToHost: JSON.stringify({
                  jsonrpc: "2.0",
                  id,
                  error: {
                    code: -32002,
                    message: `CanaryWire prompt denied outbound secret in "${toolName}" (${top.category} at ${top.fieldPath})`,
                  },
                }),
              };
            }
            return {};
          }
          this.emit({
            kind: "tool-call-dlp",
            action: "allowed",
            severity: "info",
            toolName,
            summary: `Approved DLP-flagged tools/call "${toolName}" (${approval})`,
            detail,
          });
        }
      }
    }

    // 3) Cross-tool taint exfiltration check with interactive prompt
    if (this.taintEnabled && effectiveArgs !== undefined) {
      const taintMatches = this.taint.checkOutboundArguments(effectiveArgs);
      if (taintMatches.length > 0) {
        const m = taintMatches[0]!;
        const detail = `Tainted value from ${m.sourceLabel} leaked at "${m.fieldPath}" via ${m.encoding} (${m.preview}, sha256:${m.tokenHash})`;
        const approval = await this.askPromptApproval({
          kind: "taint-exfil",
          severity: "critical",
          toolName,
          summary: `Approval required: tainted data exfiltration via "${toolName}"`,
          detail,
        });
        if (approval === "deny") {
          this.emit({
            kind: "taint-exfil",
            action: "blocked",
            severity: "critical",
            toolName,
            summary: `Denied cross-tool taint exfiltration via "${toolName}" (prompt)`,
            detail,
          });
          if (hasId) {
            return {
              respondToHost: JSON.stringify({
                jsonrpc: "2.0",
                id,
                error: {
                  code: -32004,
                  message: `CanaryWire prompt denied exfiltration of tainted data from ${m.sourceLabel} via "${toolName}"`,
                },
              }),
            };
          }
          return {};
        }
        this.emit({
          kind: "taint-exfil",
          action: "allowed",
          severity: "info",
          toolName,
          summary: `Approved taint-flagged tools/call "${toolName}" (${approval})`,
          detail,
        });
      }
    }

    const taintCtx = this.taintEnabled ? this.taint.classifyRequest(toolName, params) : undefined;
    if (hasId) this.trackRequest(String(id), { method, toolName, taintCtx });
    return { forwardToChild: forwardLine };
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
      return this.inspectToolOutputResponse(msg, rawLine, req.toolName ?? req.method, req.taintCtx);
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
    taintCtx?: RequestTaintContext,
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

    // Record session taint from non-blocked tool/resource outputs entering agent context
    if (this.taintEnabled) {
      const deliveredTexts: string[] = [];
      for (const item of nextItems) {
        if (isRecord(item) && typeof item["text"] === "string") {
          deliveredTexts.push(item["text"]);
        }
      }
      if (deliveredTexts.length > 0) {
        const res = this.taint.observeResponseTexts(taintCtx ?? { toolName }, deliveredTexts);
        if (res.addedCount > 0) {
          this.emit({
            kind: "taint-source",
            action: "audited",
            severity: "low",
            toolName,
            summary: `Session tainted by ${res.sourceLabel} (${res.addedCount} secret value(s) tracked)`,
            detail: "Tainted values fingerprinted in local memory only; outbound exfiltration will be intercepted",
          });
        }
      }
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
