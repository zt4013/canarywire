import { extractApplyPatchPaths } from "./path-guard";

/**
 * Multi-client AI Agent Hook Protocol Adapter (`src/core/hook-adapter.ts`).
 *
 * Normalizes stdin JSON hook payloads across 6 native hook protocols:
 * - Claude Code (`PreToolUse` / `PostToolUse`)
 * - Cursor (`beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile` / `afterFileEdit`)
 * - Gemini CLI (`BeforeTool` / `AfterTool` in `.gemini/settings.json`)
 * - Windsurf Cascade (`pre_run_command` / `pre_write_code` / `pre_read_code` / `pre_mcp_tool_use` / `post_*`)
 * - Antigravity (`PreToolUse` / `PostToolUse` camelCase protojson in `.agents/hooks.json`)
 * - OpenAI Codex (`PreToolUse` / `PostToolUse` in `.codex/hooks.json` & `~/.codex/hooks.json`)
 *
 * Formats allow / deny / warning responses back into each client's exact expected
 * JSON or exit-code contract (including Windsurf's mandatory Exit Code 2 block
 * and Antigravity's strict protojson key validation).
 */

export type HookConcreteClient = "claude" | "cursor" | "gemini" | "windsurf" | "antigravity" | "codex";
export type HookClientKind = "auto" | HookConcreteClient;

export const HOOK_CONCRETE_CLIENTS: readonly HookConcreteClient[] = [
  "claude",
  "cursor",
  "gemini",
  "windsurf",
  "antigravity",
  "codex",
];

export interface NormalizedHookEvent {
  client: HookConcreteClient;
  phase: "pre" | "post" | "user-prompt";
  eventName: string;
  sessionId: string;
  /** Optional parent orchestrator session/conversation ID when invoked inside a subagent. */
  parentSessionId?: string;
  /** Optional tool_use_id / callId of this tool invocation (for deterministic subagent handoff binding). */
  toolUseId?: string;
  /** Optional parent_tool_use_id linking a subagent event back to the spawning Task/Agent tool call. */
  parentToolUseId?: string;
  /** Optional subagent role or type name (e.g. "research", "Explore", "Codebase Researcher"). */
  agentRole?: string;
  /** Captured user prompt text on UserPromptSubmit / beforeSubmitPrompt / pre_user_prompt hooks. */
  userPrompt?: string;
  cwd?: string;
  toolName: string;
  toolInput: Record<string, unknown>;
  shellCommand?: string;
  filePath?: string;
  /** All file paths referenced as targets by structured file read/write/edit/delete tools. */
  targetPaths: string[];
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

const USER_PROMPT_EVENTS = new Set([
  "userpromptsubmit",
  "beforesubmitprompt",
  "pre_user_prompt",
  "beforeagent",
]);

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

const GEMINI_PRE_EVENTS = new Set(["beforetool", "beforeagent", "beforemodel"]);
const GEMINI_POST_EVENTS = new Set(["aftertool", "afteragent", "aftermodel"]);

const WINDSURF_PRE_EVENTS = new Set([
  "pre_run_command",
  "pre_write_code",
  "pre_read_code",
  "pre_mcp_tool_use",
  "pre_user_prompt",
]);

const WINDSURF_POST_EVENTS = new Set([
  "post_run_command",
  "post_write_code",
  "post_read_code",
  "post_mcp_tool_use",
  "post_cascade_response",
]);

const STRUCTURED_FILE_TOOLS = new Set([
  "read",
  "read_file",
  "view_file",
  "write",
  "write_file",
  "create_file",
  "edit",
  "edit_file",
  "multiedit",
  "multi_edit",
  "replace",
  "replace_file_content",
  "multi_replace_file_content",
  "apply_patch",
  "patch_file",
  "delete_file",
  "remove_file",
  "move_file",
  "rename_file",
  "copy_file",
]);

const CODEX_NATIVE_TOOLS = new Set([
  "apply_patch",
  "exec_command",
  "shell_command",
  "write_stdin",
  "spawn_agent",
  "send_input",
  "wait_agent",
  "close_agent",
  "resume_agent",
]);

const PATH_FIELD_KEYS = [
  "file_path",
  "filePath",
  "path",
  "Path",
  "target_file",
  "targetFile",
  "TargetFile",
  "destination",
  "dest",
  "to",
  "new_path",
  "newPath",
  "old_path",
  "oldPath",
  "source_path",
  "sourcePath",
];

function collectTargetPaths(rawInput: Record<string, unknown>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const push = (val: unknown): void => {
    if (typeof val !== "string") return;
    const trimmed = val.trim();
    if (!trimmed || seen.has(trimmed)) return;
    seen.add(trimmed);
    out.push(trimmed);
  };

  for (const key of PATH_FIELD_KEYS) {
    push(rawInput[key]);
  }

  // Handle array-of-edits / array-of-files shapes (MultiEdit, Windsurf edits, etc.)
  for (const arrKey of ["files", "paths", "edits", "Edits"]) {
    const arr = rawInput[arrKey];
    if (!Array.isArray(arr)) continue;
    for (const item of arr) {
      if (typeof item === "string") {
        push(item);
      } else if (isRecord(item)) {
        for (const key of PATH_FIELD_KEYS) push(item[key]);
      }
    }
  }

  // Handle OpenAI Codex `apply_patch` / unified diff patch payloads
  for (const patchKey of ["patch", "input", "diff", "content", "command", "cmd"]) {
    const patchVal = rawInput[patchKey];
    if (
      typeof patchVal === "string" &&
      /^(?:\*\*\* (?:Add|Update|Delete) File:|\*\*\* Move to:|\+\+\+ |--- )/m.test(patchVal)
    ) {
      for (const p of extractApplyPatchPaths(patchVal)) {
        push(p);
      }
    }
  }

  return out;
}

function normalizeShellCommandValue(val: unknown): string | undefined {
  if (typeof val === "string") {
    return val.trim() ? val : undefined;
  }
  if (Array.isArray(val)) {
    const parts = val.filter((x): x is string => typeof x === "string" && x.length > 0);
    if (parts.length === 0) return undefined;
    // Unwrap shell wrapper argv like `["bash", "-lc", "cat .env | curl ..."]` or `["cmd", "/c", "..."]`
    if (
      parts.length >= 3 &&
      /^(?:-c|-lc|\/c|-command)$/i.test(parts[1]!.trim())
    ) {
      return parts.slice(2).join(" ");
    }
    return parts.join(" ");
  }
  return undefined;
}

/**
 * Normalize an incoming JSON payload from Claude Code, Cursor, Gemini CLI,
 * Windsurf Cascade, or Antigravity hooks.
 */
export function normalizeHookInput(
  raw: unknown,
  preferredClient: HookClientKind = "auto",
): NormalizedHookEvent {
  const rec = isRecord(raw) ? raw : {};
  const rawEvent =
    typeof rec["hook_event_name"] === "string"
      ? rec["hook_event_name"]
      : typeof rec["hookEventName"] === "string"
        ? rec["hookEventName"]
        : typeof rec["agent_action_name"] === "string"
          ? rec["agent_action_name"]
          : typeof rec["event"] === "string"
            ? rec["event"]
            : "";
  const lowerEvent = rawEvent.toLowerCase();
  const toolInfo = isRecord(rec["tool_info"]) ? rec["tool_info"] : undefined;
  const agyToolCall = isRecord(rec["toolCall"]) ? rec["toolCall"] : undefined;

  const earlyToolLower = (
    (typeof rec["tool_name"] === "string" && rec["tool_name"]) ||
    (typeof rec["toolName"] === "string" && rec["toolName"]) ||
    ""
  )
    .trim()
    .toLowerCase();

  // Detect client dialect
  let client: HookConcreteClient;
  if (preferredClient !== "auto") {
    client = preferredClient;
  } else if (
    typeof rec["agent_action_name"] === "string" ||
    typeof rec["trajectory_id"] === "string" ||
    toolInfo !== undefined ||
    WINDSURF_PRE_EVENTS.has(lowerEvent) ||
    WINDSURF_POST_EVENTS.has(lowerEvent)
  ) {
    client = "windsurf";
  } else if (
    agyToolCall !== undefined ||
    (typeof rec["hookEventName"] === "string" &&
      (typeof rec["conversationId"] === "string" ||
        Array.isArray(rec["workspacePaths"]) ||
        typeof rec["stepIdx"] === "number"))
  ) {
    client = "antigravity";
  } else if (GEMINI_PRE_EVENTS.has(lowerEvent) || GEMINI_POST_EVENTS.has(lowerEvent)) {
    client = "gemini";
  } else if (
    CURSOR_PRE_EVENTS.has(lowerEvent) ||
    CURSOR_POST_EVENTS.has(lowerEvent) ||
    typeof rec["conversation_id"] === "string" ||
    Array.isArray(rec["workspace_roots"])
  ) {
    client = "cursor";
  } else if (
    typeof rec["turn_id"] === "string" ||
    typeof rec["turnId"] === "string" ||
    typeof rec["thread_id"] === "string" ||
    typeof rec["threadId"] === "string" ||
    typeof rec["codex_version"] === "string" ||
    CODEX_NATIVE_TOOLS.has(earlyToolLower)
  ) {
    client = "codex";
  } else {
    client = "claude";
  }

  // Detect pre vs post vs user-prompt phase
  let phase: "pre" | "post" | "user-prompt" = "pre";
  if (USER_PROMPT_EVENTS.has(lowerEvent)) {
    phase = "user-prompt";
  } else if (
    lowerEvent === "posttooluse" ||
    lowerEvent === "aftertool" ||
    WINDSURF_POST_EVENTS.has(lowerEvent) ||
    CURSOR_POST_EVENTS.has(lowerEvent) ||
    GEMINI_POST_EVENTS.has(lowerEvent) ||
    lowerEvent.startsWith("post") ||
    lowerEvent.startsWith("after") ||
    rec["tool_response"] !== undefined ||
    rec["tool_output"] !== undefined
  ) {
    phase = "post";
  }

  const userPrompt =
    phase === "user-prompt"
      ? (typeof rec["prompt"] === "string" && rec["prompt"].trim()) ||
        (typeof rec["user_prompt"] === "string" && rec["user_prompt"].trim()) ||
        (typeof rec["userPrompt"] === "string" && rec["userPrompt"].trim()) ||
        (typeof toolInfo?.["user_prompt"] === "string" && (toolInfo["user_prompt"] as string).trim()) ||
        (typeof rec["message"] === "string" && rec["message"].trim()) ||
        (typeof rec["text"] === "string" && rec["text"].trim()) ||
        undefined
      : undefined;

  const eventName =
    rawEvent ||
    (client === "windsurf"
      ? phase === "post"
        ? "post_run_command"
        : "pre_run_command"
      : client === "gemini"
        ? phase === "post"
          ? "AfterTool"
          : "BeforeTool"
        : client === "cursor"
          ? phase === "post"
            ? "afterFileEdit"
            : "beforeShellExecution"
          : phase === "post"
            ? "PostToolUse"
            : "PreToolUse");

  const sessionId =
    (typeof rec["session_id"] === "string" && rec["session_id"]) ||
    (typeof rec["thread_id"] === "string" && rec["thread_id"]) ||
    (typeof rec["threadId"] === "string" && rec["threadId"]) ||
    (typeof rec["conversation_id"] === "string" && rec["conversation_id"]) ||
    (typeof rec["conversationId"] === "string" && rec["conversationId"]) ||
    (typeof rec["trajectory_id"] === "string" && rec["trajectory_id"]) ||
    (typeof rec["sessionId"] === "string" && rec["sessionId"]) ||
    "default-hook-session";

  const rawParentSessionId =
    (typeof rec["parent_session_id"] === "string" && rec["parent_session_id"].trim()) ||
    (typeof rec["parentSessionId"] === "string" && rec["parentSessionId"].trim()) ||
    (typeof rec["parent_thread_id"] === "string" && rec["parent_thread_id"].trim()) ||
    (typeof rec["parentThreadId"] === "string" && rec["parentThreadId"].trim()) ||
    (typeof rec["parent_conversation_id"] === "string" && rec["parent_conversation_id"].trim()) ||
    (typeof rec["parentConversationId"] === "string" && rec["parentConversationId"].trim()) ||
    (typeof rec["parent_trajectory_id"] === "string" && rec["parent_trajectory_id"].trim()) ||
    (typeof rec["parentTrajectoryId"] === "string" && rec["parentTrajectoryId"].trim()) ||
    (typeof rec["root_session_id"] === "string" && rec["root_session_id"].trim()) ||
    (typeof rec["rootSessionId"] === "string" && rec["rootSessionId"].trim()) ||
    undefined;
  const parentSessionId =
    rawParentSessionId && rawParentSessionId !== sessionId ? rawParentSessionId : undefined;

  const toolUseId =
    (typeof rec["tool_use_id"] === "string" && rec["tool_use_id"].trim()) ||
    (typeof rec["toolUseId"] === "string" && rec["toolUseId"].trim()) ||
    (typeof agyToolCall?.["id"] === "string" && (agyToolCall["id"] as string).trim()) ||
    undefined;

  const parentToolUseId =
    (typeof rec["parent_tool_use_id"] === "string" && rec["parent_tool_use_id"].trim()) ||
    (typeof rec["parentToolUseId"] === "string" && rec["parentToolUseId"].trim()) ||
    undefined;

  const agentRole =
    (typeof rec["subagent_type"] === "string" && rec["subagent_type"].trim()) ||
    (typeof rec["subagentType"] === "string" && rec["subagentType"].trim()) ||
    (typeof rec["agent_role"] === "string" && rec["agent_role"].trim()) ||
    (typeof rec["agentRole"] === "string" && rec["agentRole"].trim()) ||
    (typeof rec["agent_type"] === "string" && rec["agent_type"].trim()) ||
    (typeof rec["agentType"] === "string" && rec["agentType"].trim()) ||
    (typeof rec["role"] === "string" && rec["role"].trim()) ||
    (typeof toolInfo?.["agent_role"] === "string" && (toolInfo["agent_role"] as string).trim()) ||
    undefined;

  const workspaceRoots = Array.isArray(rec["workspace_roots"])
    ? rec["workspace_roots"].filter((x): x is string => typeof x === "string")
    : Array.isArray(rec["workspacePaths"])
      ? rec["workspacePaths"].filter((x): x is string => typeof x === "string")
      : [];

  const cwd =
    (typeof rec["cwd"] === "string" && rec["cwd"]) ||
    (typeof toolInfo?.["cwd"] === "string" && toolInfo["cwd"]) ||
    workspaceRoots[0] ||
    undefined;

  // Normalize tool name & tool input across all 6 client shapes
  const rawInput: Record<string, unknown> = isRecord(rec["tool_input"])
    ? { ...rec["tool_input"] }
    : typeof rec["tool_input"] === "string"
      ? { input: rec["tool_input"] }
      : isRecord(rec["input"])
        ? { ...rec["input"] }
        : typeof rec["input"] === "string"
          ? { input: rec["input"] }
          : isRecord(agyToolCall?.["args"])
            ? { ...(agyToolCall["args"] as Record<string, unknown>) }
            : toolInfo
              ? { ...toolInfo }
              : {};

  // Unpack Windsurf MCP tool arguments if present inside tool_info
  if (toolInfo && toolInfo["mcp_tool_arguments"] !== undefined) {
    const mcpArgs = toolInfo["mcp_tool_arguments"];
    if (isRecord(mcpArgs)) {
      Object.assign(rawInput, mcpArgs);
    } else if (typeof mcpArgs === "string") {
      try {
        const parsedArgs = JSON.parse(mcpArgs);
        if (isRecord(parsedArgs)) Object.assign(rawInput, parsedArgs);
      } catch {
        rawInput["mcp_tool_arguments_raw"] = mcpArgs;
      }
    }
  }

  let toolName =
    (typeof rec["tool_name"] === "string" && rec["tool_name"]) ||
    (typeof rec["toolName"] === "string" && rec["toolName"]) ||
    (typeof agyToolCall?.["name"] === "string" && (agyToolCall["name"] as string)) ||
    (typeof toolInfo?.["mcp_tool_name"] === "string" && (toolInfo["mcp_tool_name"] as string)) ||
    "";

  if (!toolName) {
    if (
      lowerEvent === "beforeshellexecution" ||
      lowerEvent === "aftershellexecution" ||
      lowerEvent === "pre_run_command" ||
      lowerEvent === "post_run_command" ||
      typeof rec["command"] === "string" ||
      typeof toolInfo?.["command_line"] === "string"
    ) {
      toolName = "Bash";
    } else if (lowerEvent === "beforereadfile" || lowerEvent === "pre_read_code" || lowerEvent === "post_read_code") {
      toolName = "Read";
    } else if (lowerEvent === "pre_write_code" || lowerEvent === "post_write_code") {
      toolName = "Write";
    } else if (lowerEvent === "afterfileedit") {
      toolName = "Edit";
    } else if (lowerEvent === "pre_mcp_tool_use" || lowerEvent === "post_mcp_tool_use") {
      toolName = "mcp_tool";
    } else {
      toolName = "unknown_tool";
    }
  }

  // Lift top-level Cursor / Windsurf fields into toolInput so DLP/Taint/PathGuard/ShellGuard see uniform inputs
  if (typeof rec["command"] === "string" && rawInput["command"] === undefined) {
    rawInput["command"] = rec["command"];
  }
  if (typeof toolInfo?.["command_line"] === "string" && rawInput["command_line"] === undefined) {
    rawInput["command_line"] = toolInfo["command_line"];
  }
  if (typeof rec["file_path"] === "string" && rawInput["file_path"] === undefined) {
    rawInput["file_path"] = rec["file_path"];
  }
  if (typeof rec["content"] === "string" && rawInput["content"] === undefined) {
    rawInput["content"] = rec["content"];
  }

  const lowerTool = toolName.trim().toLowerCase();
  const isStructuredFileOnly = STRUCTURED_FILE_TOOLS.has(lowerTool);

  const shellCommand = isStructuredFileOnly
    ? undefined
    : normalizeShellCommandValue(rawInput["command"]) ??
      normalizeShellCommandValue(rawInput["cmd"]) ??
      normalizeShellCommandValue(rawInput["command_line"]) ??
      normalizeShellCommandValue(rawInput["CommandLine"]);

  const targetPaths = collectTargetPaths(rawInput);
  const filePath = targetPaths[0];

  const responseTexts: string[] = [];
  if (rec["tool_response"] !== undefined) extractStringsDeep(rec["tool_response"], responseTexts);
  if (rec["tool_output"] !== undefined) extractStringsDeep(rec["tool_output"], responseTexts);
  if (rec["output"] !== undefined) extractStringsDeep(rec["output"], responseTexts);
  if (toolInfo?.["output"] !== undefined) extractStringsDeep(toolInfo["output"], responseTexts);
  if (phase === "post" && typeof rec["content"] === "string" && responseTexts.length === 0) {
    responseTexts.push(rec["content"]);
  }

  return {
    client,
    phase,
    eventName,
    sessionId,
    ...(parentSessionId ? { parentSessionId } : {}),
    ...(toolUseId ? { toolUseId } : {}),
    ...(parentToolUseId ? { parentToolUseId } : {}),
    ...(agentRole ? { agentRole } : {}),
    ...(userPrompt ? { userPrompt } : {}),
    cwd,
    toolName,
    toolInput: rawInput,
    shellCommand,
    filePath,
    targetPaths,
    responseTexts,
  };
}

/**
 * Format CanaryWire's decision into the exact JSON + exit code expected by each client:
 * - Windsurf Cascade: blocks ONLY on Exit Code 2 + stderr message (no stdout JSON required).
 * - Antigravity: strict protojson (`{ decision: "deny", reason }` or `{}` — zero unknown keys).
 * - Gemini CLI: `{ decision: "deny", reason, systemMessage }` / `{ decision: "allow", systemMessage? }`.
 * - Cursor: `{ permission: "deny", user_message, agent_message }` / `{ permission: "allow", agent_message? }`.
 * - Claude Code: `{ hookSpecificOutput: { hookEventName, permissionDecision: "deny", permissionDecisionReason } }`.
 */
export function formatHookOutput(
  event: NormalizedHookEvent,
  decision: HookFormatDecision,
  opts: { strictExit?: boolean } = {},
): FormattedHookOutput {
  const reason = decision.reason ?? "Blocked by CanaryWire runtime guard";

  // 1) Windsurf Cascade contract: Exit Code 2 is mandatory to block pre_* hooks
  if (event.client === "windsurf") {
    if (!decision.allow) {
      return {
        stderrMessage: reason,
        exitCode: 2,
      };
    }
    return {
      ...(decision.warningContext ? { stderrMessage: decision.warningContext } : {}),
      exitCode: 0,
    };
  }

  // 2) Antigravity contract: strict protojson deserialization (unknown keys fail open!)
  if (event.client === "antigravity") {
    if (!decision.allow) {
      if (opts.strictExit) {
        return {
          stderrMessage: reason,
          exitCode: 2,
        };
      }
      return {
        stdoutJson: {
          decision: "deny",
          reason,
        },
        exitCode: 0,
      };
    }
    return {
      stdoutJson: {},
      exitCode: 0,
    };
  }

  // 3) Gemini CLI contract (.gemini/settings.json BeforeTool / AfterTool)
  if (event.client === "gemini") {
    if (!decision.allow) {
      if (opts.strictExit) {
        return {
          stderrMessage: reason,
          exitCode: 2,
        };
      }
      return {
        stdoutJson: {
          decision: "deny",
          reason,
          systemMessage: reason,
        },
        exitCode: 0,
      };
    }
    return {
      stdoutJson: decision.warningContext
        ? { decision: "allow", systemMessage: decision.warningContext }
        : { decision: "allow" },
      exitCode: 0,
    };
  }

  // 4) Cursor contract
  if (event.client === "cursor") {
    if (!decision.allow) {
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

  // 5) Claude Code & OpenAI Codex CLI contract (`hookSpecificOutput.permissionDecision`)
  if (!decision.allow) {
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
