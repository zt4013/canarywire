/**
 * Multi-client AI Agent Hook Protocol Adapter (`src/core/hook-adapter.ts`).
 *
 * Normalizes stdin JSON hook payloads from Claude Code (`PreToolUse` / `PostToolUse`)
 * and Cursor (`beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile` /
 * `afterFileEdit`) into a unified internal event structure, and formats allow / deny
 * / warning responses back into each client's exact expected JSON contract.
 */

export type HookClientKind = "auto" | "claude" | "cursor";

export interface NormalizedHookEvent {
  client: "claude" | "cursor";
  phase: "pre" | "post";
  eventName: string;
  sessionId: string;
  cwd?: string;
  toolName: string;
  toolInput: Record<string, unknown>;
  shellCommand?: string;
  filePath?: string;
  responseTexts: string[];
}

export interface HookFormatDecision {
  allow: boolean;
  reason?: string;
  warningContext?: string;
}

export interface FormattedHookOutput {
  stdoutJson?: Record<string, unknown>;
  stderrMessage?: string;
  exitCode: number;
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function extractStringsDeep(value: unknown, out: string[], depth = 0): void {
  if (depth > 8 || out.length >= 120 || value === null || value === undefined) return;
  if (typeof value === "string") {
    if (value.length > 0) out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) extractStringsDeep(item, out, depth + 1);
    return;
  }
  if (typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      extractStringsDeep(v, out, depth + 1);
    }
  }
}

const CURSOR_PRE_EVENTS = new Set([
  "beforeshellexecution",
  "beforemcpexecution",
  "beforereadfile",
  "beforesubmitprompt",
]);

const CURSOR_POST_EVENTS = new Set([
  "afterfileedit",
  "aftershellexecution",
  "aftermcpexecution",
  "afteragentresponse",
]);

/**
 * Normalize an incoming JSON payload from Claude Code or Cursor hooks.
 */
export function normalizeHookInput(
  raw: unknown,
  preferredClient: HookClientKind = "auto",
): NormalizedHookEvent {
  const rec = isRecord(raw) ? raw : {};
  const rawEvent =
    typeof rec["hook_event_name"] === "string"
      ? rec["hook_event_name"]
      : typeof rec["event"] === "string"
        ? rec["event"]
        : "";
  const lowerEvent = rawEvent.toLowerCase();

  // Detect client dialect
  let client: "claude" | "cursor";
  if (preferredClient === "claude" || preferredClient === "cursor") {
    client = preferredClient;
  } else if (
    CURSOR_PRE_EVENTS.has(lowerEvent) ||
    CURSOR_POST_EVENTS.has(lowerEvent) ||
    typeof rec["conversation_id"] === "string" ||
    Array.isArray(rec["workspace_roots"])
  ) {
    client = "cursor";
  } else {
    client = "claude";
  }

  // Detect pre vs post phase
  let phase: "pre" | "post" = "pre";
  if (
    lowerEvent === "posttooluse" ||
    lowerEvent.startsWith("post") ||
    lowerEvent.startsWith("after") ||
    rec["tool_response"] !== undefined ||
    rec["tool_output"] !== undefined
  ) {
    phase = "post";
  }

  const eventName =
    rawEvent || (client === "claude" ? (phase === "post" ? "PostToolUse" : "PreToolUse") : "beforeShellExecution");

  const sessionId =
    (typeof rec["session_id"] === "string" && rec["session_id"]) ||
    (typeof rec["conversation_id"] === "string" && rec["conversation_id"]) ||
    (typeof rec["sessionId"] === "string" && rec["sessionId"]) ||
    "default-hook-session";

  const workspaceRoots = Array.isArray(rec["workspace_roots"])
    ? rec["workspace_roots"].filter((x): x is string => typeof x === "string")
    : [];
  const cwd =
    (typeof rec["cwd"] === "string" && rec["cwd"]) ||
    workspaceRoots[0] ||
    undefined;

  // Normalize tool name & tool input across Claude Code & Cursor shapes
  const rawInput = isRecord(rec["tool_input"])
    ? { ...rec["tool_input"] }
    : isRecord(rec["input"])
      ? { ...rec["input"] }
      : {};

  let toolName =
    (typeof rec["tool_name"] === "string" && rec["tool_name"]) ||
    (typeof rec["toolName"] === "string" && rec["toolName"]) ||
    "";

  if (!toolName) {
    if (lowerEvent === "beforeshellexecution" || lowerEvent === "aftershellexecution" || typeof rec["command"] === "string") {
      toolName = "Bash";
    } else if (lowerEvent === "beforereadfile") {
      toolName = "Read";
    } else if (lowerEvent === "afterfileedit") {
      toolName = "Edit";
    } else {
      toolName = "unknown_tool";
    }
  }

  // Lift top-level Cursor fields into toolInput so DLP/Taint/ShellGuard see uniform inputs
  if (typeof rec["command"] === "string" && rawInput["command"] === undefined) {
    rawInput["command"] = rec["command"];
  }
  if (typeof rec["file_path"] === "string" && rawInput["file_path"] === undefined) {
    rawInput["file_path"] = rec["file_path"];
  }
  if (typeof rec["content"] === "string" && rawInput["content"] === undefined) {
    rawInput["content"] = rec["content"];
  }

  const shellCommand =
    typeof rawInput["command"] === "string"
      ? rawInput["command"]
      : typeof rawInput["cmd"] === "string"
        ? rawInput["cmd"]
        : undefined;

  const filePath =
    typeof rawInput["file_path"] === "string"
      ? rawInput["file_path"]
      : typeof rawInput["path"] === "string"
        ? rawInput["path"]
        : undefined;

  const responseTexts: string[] = [];
  if (rec["tool_response"] !== undefined) extractStringsDeep(rec["tool_response"], responseTexts);
  if (rec["tool_output"] !== undefined) extractStringsDeep(rec["tool_output"], responseTexts);
  if (rec["output"] !== undefined) extractStringsDeep(rec["output"], responseTexts);
  if (phase === "post" && typeof rec["content"] === "string" && responseTexts.length === 0) {
    responseTexts.push(rec["content"]);
  }

  return {
    client,
    phase,
    eventName,
    sessionId,
    cwd,
    toolName,
    toolInput: rawInput,
    shellCommand,
    filePath,
    responseTexts,
  };
}

/**
 * Format CanaryWire's decision into the exact JSON + exit code expected by the client.
 *
 * Per approved v2.1.0 Design Decision #2:
 * - Claude Code PreToolUse denies default to exit 0 + structured JSON
 *   (`hookSpecificOutput.permissionDecision: "deny"`) so the agent sees the
 *   clear security explanation cleanly; pass `strictExit: true` for exit 2.
 */
export function formatHookOutput(
  event: NormalizedHookEvent,
  decision: HookFormatDecision,
  opts: { strictExit?: boolean } = {},
): FormattedHookOutput {
  if (event.client === "cursor") {
    if (!decision.allow) {
      const reason = decision.reason ?? "Blocked by CanaryWire runtime guard";
      return {
        stdoutJson: {
          permission: "deny",
          user_message: reason,
          agent_message: reason,
        },
        stderrMessage: opts.strictExit ? reason : undefined,
        exitCode: opts.strictExit ? 2 : 0,
      };
    }
    return {
      stdoutJson: decision.warningContext
        ? { permission: "allow", agent_message: decision.warningContext }
        : { permission: "allow" },
      exitCode: 0,
    };
  }

  // Claude Code contract
  if (!decision.allow) {
    const reason = decision.reason ?? "Blocked by CanaryWire runtime guard";
    if (opts.strictExit) {
      return {
        stderrMessage: reason,
        exitCode: 2,
      };
    }
    return {
      stdoutJson: {
        hookSpecificOutput: {
          hookEventName: event.eventName,
          permissionDecision: "deny",
          permissionDecisionReason: reason,
        },
      },
      exitCode: 0,
    };
  }

  if (decision.warningContext) {
    return {
      stdoutJson: {
        hookSpecificOutput: {
          hookEventName: event.eventName,
          additionalContext: decision.warningContext,
        },
      },
      exitCode: 0,
    };
  }

  return {
    stdoutJson: {},
    exitCode: 0,
  };
}
