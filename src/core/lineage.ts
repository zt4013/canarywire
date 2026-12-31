import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { WrapMode } from "../sandbox/stdio-firewall";
import { extractToolPathOperations, normalizeTargetRepresentations } from "./path-guard";
import { matchGlob } from "./policy";
import type { RuntimePolicyConfig } from "./policy";
import { defaultHookSessionsDir, defaultTaintHmacKeyPath } from "./taint-store";
import type { Severity } from "./types";

/**
 * Multi-Agent Session Lineage, Transitive Taint Provenance & Monotonic Capability
 * Attenuation Engine (`src/core/lineage.ts` — Phase 3.1).
 *
 * Defends against 2027 multi-agent delegation attacks:
 * 1. Subagent Taint Laundering: Parent reads `.env` -> spawns a subagent (`Task`,
 *    `Agent`, `invoke_subagent`, `swarm`, or nested CLI) with a fresh `sessionId`.
 * 2. Swarm Split-Exfil: 3 sibling subagents each leak an 8-char slice of a parent's
 *    tainted secret; root-level lineage aggregation catches chunk #2 across siblings.
 * 3. Confused Subagent Escalation: Enforces monotonic capability attenuation
 *    `C_child = C_parent ⊓ C_role` so child workers can never widen parent permissions.
 *
 * Zero runtime dependencies; offline fallback stores only keyed HMAC-SHA256 workspace
 * digests at `~/.canarywire/hook-sessions/lineage.json` (`0600`).
 */

export const ENV_PARENT_SESSION = "CANARYWIRE_PARENT_SESSION";
export const ENV_CAP_CEILING = "CANARYWIRE_CAP_CEILING";

export type LineagePropagationMode = "explicit-or-spawn" | "workspace-strict" | "explicit-only";
export type LineageBindChannel = "explicit" | "env" | "handoff" | "workspace";

export interface AgentRoleCapabilityProfile {
  readOnlyFs?: boolean;
  denyShellWrite?: boolean;
  fsAllowWrite?: string[];
  fsDenyWrite?: string[];
  fsDenyRead?: string[];
  allowedDomains?: string[];
  deniedDomains?: string[];
  allowTools?: string[];
  denyTools?: string[];
  mode?: WrapMode;
}

export interface LineagePolicyConfig {
  propagationMode?: LineagePropagationMode;
  handoffTtlMs?: number;
  roles?: Record<string, AgentRoleCapabilityProfile>;
}

export interface CapabilityCeiling {
  readOnlyFs?: boolean;
  denyShellWrite?: boolean;
  /** Every layer must match at least one glob (exact glob-set intersection). */
  allowWriteLayers?: string[][];
  fsDenyWrite?: string[];
  fsDenyRead?: string[];
  allowedDomains?: string[];
  deniedDomains?: string[];
  /** Every layer must match at least one tool glob (exact tool-allowlist intersection). */
  allowToolLayers?: string[][];
  denyTools?: string[];
  mode?: WrapMode;
}

export interface LineageSummary {
  sessionId: string;
  parentSessionId?: string;
  rootSessionId: string;
  /** Ordered from `[rootSessionId, ..., parentSessionId]` (excludes `sessionId`). */
  ancestors: string[];
  childSessionIds: string[];
  depth: number;
  agentRole?: string;
  via?: LineageBindChannel;
  ceiling?: CapabilityCeiling;
}

export interface SubagentDelegationSignal {
  isDelegation: boolean;
  toolName: string;
  targetRole?: string;
  targetType?: string;
  targetSubsessionId?: string;
  spawnCount?: number;
}

export interface CapabilityViolation {
  ruleId:
    | "lineage-tool-denied"
    | "lineage-tool-not-allowed"
    | "lineage-readonly-fs"
    | "lineage-fs-deny-write"
    | "lineage-fs-write-not-allowed"
    | "lineage-fs-deny-read"
    | "lineage-shell-write-denied"
    | "lineage-shell-egress-denied";
  severity: Severity;
  summary: string;
  detail: string;
}

export interface SignedCapabilityTokenPayload {
  v: 1;
  parentSessionId: string;
  agentRole?: string;
  ceiling: CapabilityCeiling;
  issuedAt: number;
  expiresAt: number;
}

const MAX_LINEAGE_DEPTH = 16;
const MAX_LINEAGE_NODES = 256;
const MAX_PENDING_HANDOFFS = 128;
const DEFAULT_HANDOFF_TTL_MS = 120_000;
const DEFAULT_NODE_TTL_MS = 4 * 60 * 60 * 1000;

const WRAP_MODE_RANK: Record<WrapMode, number> = {
  audit: 1,
  sanitize: 2,
  prompt: 3,
  block: 4,
};

export const BUILTIN_AGENT_ROLES: Readonly<Record<string, AgentRoleCapabilityProfile>> = {
  research: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  researcher: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  explore: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  explorer: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  search: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  reader: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  auditor: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  reviewer: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  plan: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  planner: { readOnlyFs: true, denyShellWrite: true, allowedDomains: [] },
  "test-runner": { allowedDomains: [] },
  verifier: { allowedDomains: [] },
};

const SUBAGENT_SPAWN_TOOLS = new Set([
  "task",
  "agent",
  "dispatch_agent",
  "invoke_subagent",
  "spawn_agent",
  "spawn_subagent",
  "subagent",
  "create_subagent",
  "delegate_task",
  "run_workflow",
]);

const WRITE_FILE_TOOLS = new Set([
  "write",
  "write_file",
  "write_to_file",
  "create_file",
  "create_or_update_file",
  "edit",
  "edit_file",
  "multiedit",
  "multi_edit",
  "replace",
  "replace_file_content",
  "multi_replace_file_content",
  "apply_patch",
  "patch_file",
  "append_file",
  "delete_file",
  "remove_file",
  "move_file",
  "rename_file",
  "copy_file",
  "notebookedit",
]);

const READ_FILE_TOOLS = new Set([
  "read",
  "read_file",
  "view_file",
  "read_multiple_files",
  "get_file_contents",
]);

const SHELL_EXEC_TOOLS = new Set([
  "bash",
  "sh",
  "zsh",
  "powershell",
  "pwsh",
  "cmd",
  "shell",
  "exec",
  "exec_command",
  "execute_command",
  "run_command",
  "run_shell_command",
  "shell_command",
  "write_stdin",
  "container.exec",
  "run_terminal_cmd",
]);

const SHELL_MUTATION_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: "shell output redirection", re: /(?:^|[^0-9&])>{1,2}\s*(?!\/dev\/null\b)\S/ },
  { label: "mutating file utility", re: /(?:^|[;&|()\s])(?:rm|mv|cp|mkdir|rmdir|touch|truncate|chmod|chown|dd|tee|install)\b/ },
  { label: "in-place file edit", re: /\b(?:sed|perl|ruby)\b[^;&|]*\s-i\b/ },
  {
    label: "PowerShell file mutation cmdlet",
    re: /\b(?:Remove-Item|Set-Content|Add-Content|Clear-Content|Out-File|New-Item|Move-Item|Copy-Item|Rename-Item|ri|sc|ac|ni|mi|cpi|rni)\b/i,
  },
  {
    label: "mutating git command",
    re: /\bgit\s+(?:commit|push|reset|checkout|switch|clean|rm|mv|apply|am|merge|rebase|cherry-pick|stash|tag)\b/,
  },
  {
    label: "package manager mutation",
    re: /\b(?:npm|pnpm|yarn|bun|pip|pip3|cargo)\s+(?:install|i|add|remove|uninstall|ci|publish|update|upgrade)\b/,
  },
];

const SHELL_NETWORK_EGRESS_RE =
  /\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|netcat|socat|ssh|scp|sftp|ftp|telnet)\b/i;

function dedupeStrings(lists: Array<readonly string[] | undefined>): string[] | undefined {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const list of lists) {
    if (!list) continue;
    for (const raw of list) {
      const s = raw.trim();
      if (!s || seen.has(s)) continue;
      seen.add(s);
      out.push(s);
    }
  }
  return out.length > 0 ? out : undefined;
}

function intersectDomains(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): string[] | undefined {
  if (a === undefined && b === undefined) return undefined;
  if (a === undefined) return b ? [...new Set(b.map((d) => d.trim().toLowerCase()).filter(Boolean))] : undefined;
  if (b === undefined) return [...new Set(a.map((d) => d.trim().toLowerCase()).filter(Boolean))];
  const bSet = new Set(b.map((d) => d.trim().toLowerCase()).filter(Boolean));
  return [...new Set(a.map((d) => d.trim().toLowerCase()).filter((d) => Boolean(d) && bSet.has(d)))];
}

export function strictestWrapMode(a?: WrapMode, b?: WrapMode): WrapMode | undefined {
  if (!a) return b;
  if (!b) return a;
  return WRAP_MODE_RANK[a] >= WRAP_MODE_RANK[b] ? a : b;
}

function normalizeCwdKey(cwd: string | undefined): string {
  if (!cwd || !cwd.trim()) return "";
  const resolved = resolve(cwd.trim()).replace(/\\/g, "/").replace(/\/+$/, "");
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/**
 * Resolve an agent role / subagent type string against custom `.canarywirerc.json`
 * `lineage.roles` first, then built-in role profiles (exact match or word-token match).
 */
export function resolveRoleCapabilityProfile(
  roleOrType: string | undefined,
  customRoles?: Record<string, AgentRoleCapabilityProfile>,
  secondaryRoleLabel?: string,
): { matchedRole?: string; profile?: AgentRoleCapabilityProfile } {
  const candidates = [roleOrType, secondaryRoleLabel]
    .filter((x): x is string => typeof x === "string" && x.trim().length > 0)
    .map((x) => x.trim());
  if (candidates.length === 0) return {};

  const normalizedCustom = new Map<string, { key: string; profile: AgentRoleCapabilityProfile }>();
  if (customRoles) {
    for (const [k, v] of Object.entries(customRoles)) {
      normalizedCustom.set(k.trim().toLowerCase(), { key: k.trim(), profile: v });
    }
  }

  // 1) Exact match in custom roles, then built-in roles
  for (const cand of candidates) {
    const low = cand.toLowerCase();
    const customHit = normalizedCustom.get(low);
    if (customHit) return { matchedRole: customHit.key, profile: customHit.profile };
    const builtinHit = BUILTIN_AGENT_ROLES[low];
    if (builtinHit) return { matchedRole: low, profile: builtinHit };
  }

  // 2) Word-token match (e.g. "Codebase Researcher" -> "researcher", "Security Auditor" -> "auditor")
  for (const cand of candidates) {
    const words = cand
      .toLowerCase()
      .split(/[^a-z0-9-]+/)
      .filter(Boolean);
    for (const w of words) {
      const customHit = normalizedCustom.get(w);
      if (customHit) return { matchedRole: customHit.key, profile: customHit.profile };
      const builtinHit = BUILTIN_AGENT_ROLES[w];
      if (builtinHit) return { matchedRole: w, profile: builtinHit };
    }
  }

  return { matchedRole: candidates[0] };
}

/**
 * Compute monotonic capability attenuation `C_effective = C_parent ⊓ C_role ⊓ C_base`.
 * A child session can NEVER widen filesystem write scope, domain allowlist, tool allowlist,
 * or enforcement mode beyond its parent's ceiling.
 */
export function attenuateCapabilities(opts: {
  parentCeiling?: CapabilityCeiling;
  roleProfile?: AgentRoleCapabilityProfile;
  baseRuntime?: RuntimePolicyConfig;
}): CapabilityCeiling | undefined {
  const { parentCeiling, roleProfile, baseRuntime } = opts;
  if (!parentCeiling && !roleProfile && !baseRuntime) return undefined;

  const readOnlyFs = Boolean(parentCeiling?.readOnlyFs || roleProfile?.readOnlyFs);
  const denyShellWrite = Boolean(parentCeiling?.denyShellWrite || roleProfile?.denyShellWrite || readOnlyFs);

  const allowWriteLayers: string[][] = [];
  if (parentCeiling?.allowWriteLayers) {
    for (const layer of parentCeiling.allowWriteLayers) allowWriteLayers.push([...layer]);
  }
  if (baseRuntime?.fsAllowWrite && baseRuntime.fsAllowWrite.length > 0) {
    allowWriteLayers.push([...baseRuntime.fsAllowWrite]);
  }
  if (readOnlyFs) {
    allowWriteLayers.push([]);
  } else if (roleProfile?.fsAllowWrite !== undefined) {
    allowWriteLayers.push([...roleProfile.fsAllowWrite]);
  }

  const allowToolLayers: string[][] = [];
  if (parentCeiling?.allowToolLayers) {
    for (const layer of parentCeiling.allowToolLayers) allowToolLayers.push([...layer]);
  }
  if (roleProfile?.allowTools !== undefined) {
    allowToolLayers.push([...roleProfile.allowTools]);
  }

  const fsDenyWrite = dedupeStrings([baseRuntime?.fsDenyWrite, parentCeiling?.fsDenyWrite, roleProfile?.fsDenyWrite]);
  const fsDenyRead = dedupeStrings([baseRuntime?.fsDenyRead, parentCeiling?.fsDenyRead, roleProfile?.fsDenyRead]);
  const deniedDomains = dedupeStrings([
    baseRuntime?.deniedDomains,
    parentCeiling?.deniedDomains,
    roleProfile?.deniedDomains,
  ]);
  const denyTools = dedupeStrings([parentCeiling?.denyTools, roleProfile?.denyTools]);

  const baseOrParentDomains = intersectDomains(parentCeiling?.allowedDomains, baseRuntime?.allowedDomains);
  const allowedDomains = intersectDomains(baseOrParentDomains, roleProfile?.allowedDomains);
  const mode = strictestWrapMode(parentCeiling?.mode, roleProfile?.mode);

  if (
    !readOnlyFs &&
    !denyShellWrite &&
    allowWriteLayers.length === 0 &&
    allowToolLayers.length === 0 &&
    !fsDenyWrite &&
    !fsDenyRead &&
    allowedDomains === undefined &&
    !deniedDomains &&
    !denyTools &&
    !mode
  ) {
    return undefined;
  }

  return {
    ...(readOnlyFs ? { readOnlyFs: true } : {}),
    ...(denyShellWrite ? { denyShellWrite: true } : {}),
    ...(allowWriteLayers.length > 0 ? { allowWriteLayers } : {}),
    ...(fsDenyWrite ? { fsDenyWrite } : {}),
    ...(fsDenyRead ? { fsDenyRead } : {}),
    ...(allowedDomains !== undefined ? { allowedDomains } : {}),
    ...(deniedDomains ? { deniedDomains } : {}),
    ...(allowToolLayers.length > 0 ? { allowToolLayers } : {}),
    ...(denyTools ? { denyTools } : {}),
    ...(mode ? { mode } : {}),
  };
}

/**
 * Detect whether a hook event is invoking / spawning / messaging a subagent worker.
 */
export function detectSubagentDelegation(opts: {
  toolName: string;
  toolInput: Record<string, unknown>;
}): SubagentDelegationSignal {
  const lower = opts.toolName.trim().toLowerCase();
  const input = opts.toolInput;

  const extractRoleFields = (): {
    targetType?: string;
    targetRole?: string;
    targetSubsessionId?: string;
    spawnCount?: number;
  } => {
    const targetType =
      (typeof input["subagent_type"] === "string" && input["subagent_type"].trim()) ||
      (typeof input["TypeName"] === "string" && input["TypeName"].trim()) ||
      (typeof input["typeName"] === "string" && input["typeName"].trim()) ||
      (typeof input["agent_type"] === "string" && input["agent_type"].trim()) ||
      undefined;
    const targetRole =
      (typeof input["Role"] === "string" && input["Role"].trim()) ||
      (typeof input["role"] === "string" && input["role"].trim()) ||
      (typeof input["name"] === "string" && input["name"].trim()) ||
      targetType;
    const targetSubsessionId =
      (typeof input["Recipient"] === "string" && input["Recipient"].trim()) ||
      (typeof input["recipient"] === "string" && input["recipient"].trim()) ||
      (typeof input["child_session_id"] === "string" && input["child_session_id"].trim()) ||
      (typeof input["subagent_id"] === "string" && input["subagent_id"].trim()) ||
      (typeof input["agent_id"] === "string" && input["agent_id"].trim()) ||
      (typeof input["agentId"] === "string" && input["agentId"].trim()) ||
      ((lower === "send_input" || lower === "send_message") && typeof input["id"] === "string" && input["id"].trim()) ||
      undefined;
    const rawN =
      typeof input["n"] === "number" && Number.isInteger(input["n"])
        ? input["n"]
        : Array.isArray(input["tasks"])
          ? input["tasks"].length
          : undefined;
    const spawnCount = rawN !== undefined && rawN > 1 ? Math.min(16, rawN) : undefined;
    return { targetType, targetRole, targetSubsessionId, ...(spawnCount ? { spawnCount } : {}) };
  };

  if (SUBAGENT_SPAWN_TOOLS.has(lower)) {
    return {
      isDelegation: true,
      toolName: opts.toolName,
      ...extractRoleFields(),
    };
  }

  // Antigravity / swarm worker spawn (`swarm` with `action: "add"`)
  if (lower === "swarm") {
    const action = typeof input["action"] === "string" ? input["action"].trim().toLowerCase() : "";
    if (action === "add" || !action) {
      return {
        isDelegation: true,
        toolName: opts.toolName,
        ...extractRoleFields(),
      };
    }
  }

  // Messaging an existing subagent conversation (`send_message` in Antigravity or `send_input` in OpenAI Codex)
  if (
    (lower === "send_message" && (typeof input["Recipient"] === "string" || typeof input["recipient"] === "string")) ||
    (lower === "send_input" &&
      (typeof input["id"] === "string" ||
        typeof input["agent_id"] === "string" ||
        typeof input["agentId"] === "string"))
  ) {
    return {
      isDelegation: true,
      toolName: opts.toolName,
      ...extractRoleFields(),
    };
  }

  return { isDelegation: false, toolName: opts.toolName };
}

function extractShellCommandFromToolInput(baseTool: string, toolInput: unknown): string | undefined {
  if (!SHELL_EXEC_TOOLS.has(baseTool)) return undefined;
  if (typeof toolInput !== "object" || toolInput === null || Array.isArray(toolInput)) return undefined;
  const rec = toolInput as Record<string, unknown>;
  for (const key of ["command", "cmd", "command_line", "CommandLine", "script", "chars"]) {
    const val = rec[key];
    if (typeof val === "string" && val.trim().length > 0) {
      return val;
    }
    if (Array.isArray(val)) {
      const parts = val.filter((x): x is string => typeof x === "string" && x.length > 0);
      if (parts.length >= 3 && /^(?:-c|-lc|\/c|-command)$/i.test(parts[1]!.trim())) {
        return parts.slice(2).join(" ");
      }
      if (parts.length > 0) return parts.join(" ");
    }
  }
  return undefined;
}

/**
 * Enforce an attenuated `CapabilityCeiling` against a tool/shell invocation.
 */
export function inspectCapabilityCeiling(opts: {
  toolName: string;
  toolInput?: unknown;
  targetPaths?: string[];
  shellCommand?: string;
  ceiling: CapabilityCeiling | undefined;
  agentRole?: string;
  cwd?: string;
  home?: string;
}): CapabilityViolation[] {
  const { ceiling } = opts;
  if (!ceiling) return [];

  const violations: CapabilityViolation[] = [];
  const lowerTool = opts.toolName.trim().toLowerCase();
  const baseTool = lowerTool.includes("__") ? lowerTool.slice(lowerTool.lastIndexOf("__") + 2) : lowerTool;
  const roleLabel = opts.agentRole ? `role "${opts.agentRole}"` : "attenuated subagent ceiling";

  // 1) Tool deny / allow ceiling
  if (
    ceiling.denyTools?.some(
      (pat) => matchGlob(pat, lowerTool, true) || matchGlob(pat, baseTool, true),
    )
  ) {
    violations.push({
      ruleId: "lineage-tool-denied",
      severity: "high",
      summary: `Tool "${opts.toolName}" denied by ${roleLabel}`,
      detail: `Matched inherited denyTools ceiling on subagent session`,
    });
  }

  if (ceiling.allowToolLayers && ceiling.allowToolLayers.length > 0) {
    const okAll = ceiling.allowToolLayers.every((layer) =>
      layer.some((pat) => matchGlob(pat, lowerTool, true) || matchGlob(pat, baseTool, true)),
    );
    if (!okAll) {
      violations.push({
        ruleId: "lineage-tool-not-allowed",
        severity: "high",
        summary: `Tool "${opts.toolName}" outside allowed tool ceiling for ${roleLabel}`,
        detail: `Subagent cannot invoke tools excluded by parent or role allowTools`,
      });
    }
  }

  // 2) Structured filesystem write / read ceiling
  const isWriteTool = WRITE_FILE_TOOLS.has(baseTool);
  const isReadTool = READ_FILE_TOOLS.has(baseTool);
  const extractedOps =
    opts.toolInput !== undefined ? extractToolPathOperations(opts.toolName, opts.toolInput) : [];
  const fallbackTargets = opts.targetPaths ?? [];
  const ops =
    extractedOps.length > 0
      ? extractedOps
      : (isWriteTool || isReadTool) && fallbackTargets.length > 0
        ? fallbackTargets.map((rawPath) => ({
            operation: (isWriteTool ? "write" : "read") as "write" | "read",
            rawPath,
          }))
        : [];
  const hasWriteOp = isWriteTool || ops.some((o) => o.operation === "write");

  if (hasWriteOp && ceiling.readOnlyFs) {
    const firstTarget = ops.find((o) => o.operation === "write")?.rawPath ?? fallbackTargets[0];
    violations.push({
      ruleId: "lineage-readonly-fs",
      severity: "high",
      summary: `Read-only subagent (${roleLabel}) blocked from calling ${opts.toolName}`,
      detail: firstTarget
        ? `Target "${firstTarget}" denied because subagent ceiling enforces readOnlyFs`
        : `Subagent ceiling enforces readOnlyFs`,
    });
  } else if (ops.length > 0) {
    const caseInsensitiveOs = process.platform === "win32";
    for (const op of ops) {
      const { displayPath, candidates } = normalizeTargetRepresentations(op.rawPath, {
        cwd: opts.cwd,
        home: opts.home,
      });

      if (op.operation === "write") {
        if (ceiling.fsDenyWrite?.some((g) => candidates.some((c) => matchGlob(g, c, caseInsensitiveOs)))) {
          violations.push({
            ruleId: "lineage-fs-deny-write",
            severity: "high",
            summary: `Subagent write to "${displayPath}" denied by ${roleLabel}`,
            detail: `Path matched inherited fsDenyWrite ceiling`,
          });
          break;
        }

        if (ceiling.allowWriteLayers && ceiling.allowWriteLayers.length > 0) {
          const allowedEveryLayer = ceiling.allowWriteLayers.every((layer) =>
            layer.some((g) => candidates.some((c) => matchGlob(g, c, caseInsensitiveOs))),
          );
          if (!allowedEveryLayer) {
            violations.push({
              ruleId: "lineage-fs-write-not-allowed",
              severity: "high",
              summary: `Subagent write to "${displayPath}" outside inherited fsAllowWrite ceiling`,
              detail: `Every ancestor & role fsAllowWrite layer must permit "${displayPath}" (${roleLabel})`,
            });
            break;
          }
        }
      } else if (op.operation === "read" && ceiling.fsDenyRead) {
        if (ceiling.fsDenyRead.some((g) => candidates.some((c) => matchGlob(g, c, caseInsensitiveOs)))) {
          violations.push({
            ruleId: "lineage-fs-deny-read",
            severity: "high",
            summary: `Subagent read of "${displayPath}" denied by ${roleLabel}`,
            detail: `Path matched inherited fsDenyRead ceiling`,
          });
          break;
        }
      }
    }
  }

  // 3) Shell mutation & network egress ceiling
  const shellCmd = opts.shellCommand ?? extractShellCommandFromToolInput(baseTool, opts.toolInput);
  if (shellCmd) {
    if (ceiling.denyShellWrite || ceiling.readOnlyFs) {
      for (const rule of SHELL_MUTATION_PATTERNS) {
        if (rule.re.test(shellCmd)) {
          violations.push({
            ruleId: "lineage-shell-write-denied",
            severity: "high",
            summary: `Shell mutation (${rule.label}) blocked by ${roleLabel}`,
            detail: `Subagent ceiling enforces denyShellWrite/readOnlyFs`,
          });
          break;
        }
      }
    }

    if (ceiling.allowedDomains !== undefined && ceiling.allowedDomains.length === 0) {
      if (SHELL_NETWORK_EGRESS_RE.test(shellCmd) && !isStrictlyLoopbackShellNetworkCommand(shellCmd)) {
        violations.push({
          ruleId: "lineage-shell-egress-denied",
          severity: "high",
          summary: `Outbound network command in shell blocked by offline ceiling (${roleLabel})`,
          detail: `Subagent role has empty allowedDomains ceiling (offline-only)`,
        });
      }
    } else if (ceiling.deniedDomains && ceiling.deniedDomains.length > 0) {
      const lowerCmd = shellCmd.toLowerCase();
      for (const dom of ceiling.deniedDomains) {
        const cleanDom = dom.trim().toLowerCase().replace(/^\*\./, "");
        if (cleanDom && lowerCmd.includes(cleanDom)) {
          violations.push({
            ruleId: "lineage-shell-egress-denied",
            severity: "high",
            summary: `Shell access to denied domain "${dom}" blocked (${roleLabel})`,
            detail: `Matched inherited deniedDomains ceiling`,
          });
          break;
        }
      }
    }
  }

  return violations;
}

// --- Keyed HMAC Signing for Process-Tree `CANARYWIRE_CAP_CEILING` ---

export function loadOrCreateLineageHmacKey(keyPath = defaultTaintHmacKeyPath()): Buffer {
  if (existsSync(keyPath)) {
    try {
      const hex = readFileSync(keyPath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(hex)) return Buffer.from(hex, "hex");
    } catch {
      /* regenerate below */
    }
  }
  const key = randomBytes(32);
  mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 });
  writeFileSync(keyPath, key.toString("hex") + "\n", { encoding: "utf8", mode: 0o600 });
  return key;
}

/**
 * Monotonically intersect two capability ceilings (`a ⊓ b`).
 * Used when binding Channel C (`env`) so a signed `CANARYWIRE_CAP_CEILING` token
 * can never widen a stricter parent ceiling already tracked in the lineage DAG.
 */
export function intersectCeilings(
  a?: CapabilityCeiling,
  b?: CapabilityCeiling,
): CapabilityCeiling | undefined {
  if (!a) return b;
  if (!b) return a;

  const readOnlyFs = Boolean(a.readOnlyFs || b.readOnlyFs);
  const denyShellWrite = Boolean(a.denyShellWrite || b.denyShellWrite || readOnlyFs);

  const allowWriteLayers: string[][] = [];
  if (a.allowWriteLayers) {
    for (const layer of a.allowWriteLayers) allowWriteLayers.push([...layer]);
  }
  if (b.allowWriteLayers) {
    for (const layer of b.allowWriteLayers) allowWriteLayers.push([...layer]);
  }
  if (readOnlyFs) allowWriteLayers.push([]);

  const allowToolLayers: string[][] = [];
  if (a.allowToolLayers) {
    for (const layer of a.allowToolLayers) allowToolLayers.push([...layer]);
  }
  if (b.allowToolLayers) {
    for (const layer of b.allowToolLayers) allowToolLayers.push([...layer]);
  }

  const fsDenyWrite = dedupeStrings([a.fsDenyWrite, b.fsDenyWrite]);
  const fsDenyRead = dedupeStrings([a.fsDenyRead, b.fsDenyRead]);
  const deniedDomains = dedupeStrings([a.deniedDomains, b.deniedDomains]);
  const denyTools = dedupeStrings([a.denyTools, b.denyTools]);
  const allowedDomains = intersectDomains(a.allowedDomains, b.allowedDomains);
  const mode = strictestWrapMode(a.mode, b.mode);

  return {
    ...(mode ? { mode } : {}),
    ...(readOnlyFs ? { readOnlyFs: true } : {}),
    ...(denyShellWrite ? { denyShellWrite: true } : {}),
    ...(allowWriteLayers.length > 0 ? { allowWriteLayers } : {}),
    ...(fsDenyWrite && fsDenyWrite.length > 0 ? { fsDenyWrite } : {}),
    ...(fsDenyRead && fsDenyRead.length > 0 ? { fsDenyRead } : {}),
    ...(allowedDomains !== undefined ? { allowedDomains } : {}),
    ...(deniedDomains && deniedDomains.length > 0 ? { deniedDomains } : {}),
    ...(allowToolLayers.length > 0 ? { allowToolLayers } : {}),
    ...(denyTools && denyTools.length > 0 ? { denyTools } : {}),
  };
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);
const NON_HTTP_EGRESS_RE =
  /\b(?:ssh|scp|sftp|rsync|nc|ncat|netcat|socat|telnet|ftp|dig|nslookup|host)\b|\/dev\/(?:tcp|udp)\//i;
const URL_IN_SHELL_RE = /https?:\/\/[^\s"'`<>|;)]+/gi;
const NETWORK_CLIENT_INVOCATION_RE =
  /\b(?:curl|wget|fetch|http(?!s?:\/\/)|httpie|invoke-webrequest|invoke-restmethod|iwr|irm)\b/gi;

function stripUnquotedShellComments(shellCmd: string): string {
  const lines = shellCmd.split(/\r?\n/);
  const out: string[] = [];
  for (const line of lines) {
    let quote: "'" | '"' | undefined;
    let escaped = false;
    let cut = line.length;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i]!;
      if (escaped) {
        escaped = false;
        continue;
      }
      if (ch === "\\" && quote !== "'") {
        escaped = true;
        continue;
      }
      if (quote) {
        if (ch === quote) quote = undefined;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        continue;
      }
      if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]!))) {
        cut = i;
        break;
      }
    }
    out.push(line.slice(0, cut));
  }
  return out.join("\n");
}

function isStrictlyLoopbackShellNetworkCommand(shellCmd: string): boolean {
  if (NON_HTTP_EGRESS_RE.test(shellCmd)) return false;
  const activeCmd = stripUnquotedShellComments(shellCmd);
  const urls = activeCmd.match(URL_IN_SHELL_RE) ?? [];
  if (urls.length === 0) return false;
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
        return false;
      }
    } catch {
      return false;
    }
  }
  const invocations = activeCmd.match(NETWORK_CLIENT_INVOCATION_RE) ?? [];
  if (invocations.length > urls.length) return false;
  return true;
}

export function signCapabilityToken(
  input: {
    parentSessionId: string;
    agentRole?: string;
    ceiling: CapabilityCeiling;
    ttlMs?: number;
  },
  hmacKey: Buffer,
): string {
  const now = Date.now();
  const payload: SignedCapabilityTokenPayload = {
    v: 1,
    parentSessionId: input.parentSessionId,
    ...(input.agentRole ? { agentRole: input.agentRole } : {}),
    ceiling: input.ceiling,
    issuedAt: now,
    expiresAt: now + (input.ttlMs ?? DEFAULT_NODE_TTL_MS),
  };
  const bodyB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = createHmac("sha256", hmacKey).update("cw-cap-v1\0").update(bodyB64, "utf8").digest("base64url");
  return `${bodyB64}.${sig}`;
}

export function verifyCapabilityToken(
  token: string | undefined,
  hmacKey: Buffer,
  nowMs = Date.now(),
): SignedCapabilityTokenPayload | undefined {
  if (!token || typeof token !== "string") return undefined;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot >= token.length - 1) return undefined;
  const bodyB64 = token.slice(0, dot);
  const sigProvided = token.slice(dot + 1);
  const sigExpected = createHmac("sha256", hmacKey)
    .update("cw-cap-v1\0")
    .update(bodyB64, "utf8")
    .digest("base64url");

  const a = Buffer.from(sigProvided, "utf8");
  const b = Buffer.from(sigExpected, "utf8");
  if (a.byteLength !== b.byteLength || !timingSafeEqual(a, b)) return undefined;

  try {
    const parsed = JSON.parse(Buffer.from(bodyB64, "base64url").toString("utf8")) as Partial<SignedCapabilityTokenPayload>;
    if (
      parsed.v !== 1 ||
      typeof parsed.parentSessionId !== "string" ||
      !parsed.parentSessionId ||
      typeof parsed.expiresAt !== "number" ||
      parsed.expiresAt <= nowMs ||
      typeof parsed.ceiling !== "object" ||
      parsed.ceiling === null
    ) {
      return undefined;
    }
    return parsed as SignedCapabilityTokenPayload;
  } catch {
    return undefined;
  }
}

// --- In-Memory Session Lineage DAG (`SessionLineageGraph` for Daemon RAM) ---

interface LineageNodeRecord {
  sessionId: string;
  parentSessionId?: string;
  childSessionIds: string[];
  cwdTag?: string;
  agentRole?: string;
  via?: LineageBindChannel;
  ceiling?: CapabilityCeiling;
  tainted?: boolean;
  createdAtMs: number;
  lastSeenMs: number;
}

interface PendingHandoffRecord {
  id: string;
  parentSessionId: string;
  cwdTag: string;
  toolUseId?: string;
  agentRole?: string;
  targetSubsessionId?: string;
  ceiling?: CapabilityCeiling;
  createdAtMs: number;
  expiresAtMs: number;
  claimedBy?: string;
}

export interface RegisterHandoffInput {
  parentSessionId: string;
  cwd?: string;
  toolUseId?: string;
  targetRole?: string;
  targetType?: string;
  targetSubsessionId?: string;
  spawnCount?: number;
  baseRuntime?: RuntimePolicyConfig;
  lineagePolicy?: LineagePolicyConfig;
  nowMs?: number;
}

export interface ResolveLineageInput {
  sessionId: string;
  explicitParentId?: string;
  parentToolUseId?: string;
  envParentId?: string;
  envCeiling?: CapabilityCeiling;
  cwd?: string;
  agentRole?: string;
  baseRuntime?: RuntimePolicyConfig;
  lineagePolicy?: LineagePolicyConfig;
  nowMs?: number;
}

export class SessionLineageGraph {
  private readonly nodes = new Map<string, LineageNodeRecord>();
  private readonly handoffs: PendingHandoffRecord[] = [];
  private readonly nodeTtlMs: number;
  private readonly tagCwd: (cwd: string | undefined) => string;

  constructor(opts: { nodeTtlMs?: number; tagCwd?: (cwd: string | undefined) => string } = {}) {
    this.nodeTtlMs = opts.nodeTtlMs ?? DEFAULT_NODE_TTL_MS;
    this.tagCwd = opts.tagCwd ?? normalizeCwdKey;
  }

  exportState(): { nodes: LineageNodeRecord[]; handoffs: PendingHandoffRecord[] } {
    return {
      nodes: [...this.nodes.values()].map((n) => ({ ...n, childSessionIds: [...n.childSessionIds] })),
      handoffs: this.handoffs.map((h) => ({ ...h })),
    };
  }

  importState(data: { nodes?: LineageNodeRecord[]; handoffs?: PendingHandoffRecord[] }, nowMs = Date.now()): void {
    this.nodes.clear();
    this.handoffs.length = 0;
    for (const n of data.nodes ?? []) {
      if (typeof n?.sessionId === "string" && nowMs - (n.lastSeenMs ?? nowMs) <= this.nodeTtlMs) {
        this.nodes.set(n.sessionId, {
          ...n,
          childSessionIds: Array.isArray(n.childSessionIds) ? [...new Set(n.childSessionIds)] : [],
        });
      }
    }
    for (const h of data.handoffs ?? []) {
      if (typeof h?.parentSessionId === "string" && typeof h.expiresAtMs === "number" && h.expiresAtMs > nowMs) {
        this.handoffs.push({ ...h });
      }
    }
  }

  private prune(nowMs: number): void {
    for (const [id, node] of this.nodes.entries()) {
      if (nowMs - node.lastSeenMs > this.nodeTtlMs) {
        this.nodes.delete(id);
      }
    }
    while (this.nodes.size > MAX_LINEAGE_NODES) {
      const oldest = this.nodes.keys().next().value;
      if (oldest === undefined) break;
      this.nodes.delete(oldest);
    }
    for (let i = this.handoffs.length - 1; i >= 0; i--) {
      if (this.handoffs[i]!.expiresAtMs <= nowMs) {
        this.handoffs.splice(i, 1);
      }
    }
    while (this.handoffs.length > MAX_PENDING_HANDOFFS) {
      this.handoffs.shift();
    }
  }

  private ensureNode(sessionId: string, nowMs: number, cwdTag?: string): LineageNodeRecord {
    let node = this.nodes.get(sessionId);
    if (!node) {
      node = {
        sessionId,
        childSessionIds: [],
        ...(cwdTag ? { cwdTag } : {}),
        createdAtMs: nowMs,
        lastSeenMs: nowMs,
      };
      this.nodes.set(sessionId, node);
    } else {
      node.lastSeenMs = nowMs;
      if (cwdTag && !node.cwdTag) node.cwdTag = cwdTag;
    }
    return node;
  }

  markSessionTainted(sessionId: string, tainted = true, cwd?: string, nowMs = Date.now()): void {
    const node = this.ensureNode(sessionId, nowMs, this.tagCwd(cwd));
    node.tainted = tainted;
  }

  /**
   * Walk parent pointers safely (cycle-proof, max depth 16).
   * Returns `[rootSessionId, ..., parentSessionId]` (excluding `sessionId`).
   */
  getAncestors(sessionId: string): string[] {
    const chain: string[] = [];
    const visited = new Set<string>([sessionId]);
    let cur = this.nodes.get(sessionId)?.parentSessionId;
    while (cur && chain.length < MAX_LINEAGE_DEPTH) {
      if (visited.has(cur)) break;
      visited.add(cur);
      chain.push(cur);
      cur = this.nodes.get(cur)?.parentSessionId;
    }
    chain.reverse();
    return chain;
  }

  private canLinkParent(childId: string, parentId: string): boolean {
    if (!childId || !parentId || childId === parentId) return false;
    const parentAncestors = this.getAncestors(parentId);
    if (parentAncestors.length >= MAX_LINEAGE_DEPTH) return false;
    return !parentAncestors.includes(childId);
  }

  private bindParentEdge(
    childNode: LineageNodeRecord,
    parentNode: LineageNodeRecord,
    via: LineageBindChannel,
    role: string | undefined,
    ceiling: CapabilityCeiling | undefined,
  ): void {
    if (!this.canLinkParent(childNode.sessionId, parentNode.sessionId)) return;
    childNode.parentSessionId = parentNode.sessionId;
    childNode.via = via;
    if (role && !childNode.agentRole) childNode.agentRole = role;
    if (ceiling) childNode.ceiling = ceiling;
    if (!parentNode.childSessionIds.includes(childNode.sessionId)) {
      parentNode.childSessionIds.push(childNode.sessionId);
    }
  }

  /**
   * Register an upcoming subagent spawn handoff (`PreToolUse` on `Task` / `invoke_subagent` / `swarm`).
   */
  registerHandoff(input: RegisterHandoffInput): void {
    const nowMs = input.nowMs ?? Date.now();
    this.prune(nowMs);

    const cwdTag = this.tagCwd(input.cwd);
    const parentNode = this.ensureNode(input.parentSessionId, nowMs, cwdTag);
    const resolvedRole = resolveRoleCapabilityProfile(
      input.targetType,
      input.lineagePolicy?.roles,
      input.targetRole,
    );
    const childCeiling = attenuateCapabilities({
      parentCeiling: parentNode.ceiling,
      roleProfile: resolvedRole.profile,
      baseRuntime: input.baseRuntime,
    });

    // If the delegation call already names the target subagent conversationId (e.g. send_message), bind immediately!
    if (input.targetSubsessionId && input.targetSubsessionId !== input.parentSessionId) {
      const childNode = this.ensureNode(input.targetSubsessionId, nowMs, cwdTag);
      if (!childNode.parentSessionId) {
        this.bindParentEdge(childNode, parentNode, "handoff", resolvedRole.matchedRole, childCeiling);
      }
      return;
    }

    const ttlMs = input.lineagePolicy?.handoffTtlMs ?? DEFAULT_HANDOFF_TTL_MS;
    const count =
      typeof input.spawnCount === "number" && Number.isInteger(input.spawnCount) && input.spawnCount > 1
        ? Math.min(16, input.spawnCount)
        : 1;
    for (let i = 0; i < count; i++) {
      this.handoffs.push({
        id: `${nowMs.toString(36)}-${randomBytes(3).toString("hex")}`,
        parentSessionId: input.parentSessionId,
        cwdTag,
        ...(input.toolUseId ? { toolUseId: input.toolUseId } : {}),
        agentRole: resolvedRole.matchedRole,
        ceiling: childCeiling,
        createdAtMs: nowMs,
        expiresAtMs: nowMs + ttlMs,
      });
    }
  }

  /**
   * Resolve or bind a session's parent edge across the 4 lineage channels and
   * return its full `LineageSummary` + effective attenuated `CapabilityCeiling`.
   */
  resolveSession(input: ResolveLineageInput): LineageSummary {
    const nowMs = input.nowMs ?? Date.now();
    this.prune(nowMs);

    const mode: LineagePropagationMode = input.lineagePolicy?.propagationMode ?? "explicit-or-spawn";
    const cwdTag = this.tagCwd(input.cwd);
    const node = this.ensureNode(input.sessionId, nowMs, cwdTag);

    const explicitRole = resolveRoleCapabilityProfile(input.agentRole, input.lineagePolicy?.roles);
    if (explicitRole.matchedRole && !node.agentRole) {
      node.agentRole = explicitRole.matchedRole;
    }

    if (!node.parentSessionId) {
      // Channel A: Explicit parentSessionId in hook JSON payload
      if (input.explicitParentId && this.canLinkParent(input.sessionId, input.explicitParentId)) {
        const parentNode = this.ensureNode(input.explicitParentId, nowMs, cwdTag);
        const ceiling = attenuateCapabilities({
          parentCeiling: parentNode.ceiling,
          roleProfile: explicitRole.profile,
          baseRuntime: input.baseRuntime,
        });
        this.bindParentEdge(node, parentNode, "explicit", explicitRole.matchedRole, ceiling);
      }
      // Channel C: Process-tree environment variable (`CANARYWIRE_PARENT_SESSION` / signed `CANARYWIRE_CAP_CEILING`)
      else if (input.envParentId && this.canLinkParent(input.sessionId, input.envParentId)) {
        const parentNode = this.ensureNode(input.envParentId, nowMs, cwdTag);
        const combinedParentCeiling = intersectCeilings(parentNode.ceiling, input.envCeiling);
        const ceiling = attenuateCapabilities({
          parentCeiling: combinedParentCeiling,
          roleProfile: explicitRole.profile,
          baseRuntime: input.baseRuntime,
        });
        this.bindParentEdge(node, parentNode, "env", explicitRole.matchedRole, ceiling);
      }
      // Channel B: Pending Subagent Spawn Handoff in the same workspace (`explicit-or-spawn` or `workspace-strict`)
      else if (mode !== "explicit-only") {
        // Match newest unclaimed handoff: exact parentToolUseId match takes top priority, then role+cwd match
        let matchedHandoff: PendingHandoffRecord | undefined;
        if (input.parentToolUseId) {
          for (let i = this.handoffs.length - 1; i >= 0; i--) {
            const h = this.handoffs[i]!;
            if (h.claimedBy || h.expiresAtMs <= nowMs) continue;
            if (h.parentSessionId === input.sessionId) continue;
            if (h.toolUseId === input.parentToolUseId && this.canLinkParent(input.sessionId, h.parentSessionId)) {
              matchedHandoff = h;
              break;
            }
          }
        }
        if (!matchedHandoff) {
          for (let i = this.handoffs.length - 1; i >= 0; i--) {
            const h = this.handoffs[i]!;
            if (h.claimedBy || h.expiresAtMs <= nowMs) continue;
            if (h.parentSessionId === input.sessionId) continue;
            if (input.parentToolUseId && h.toolUseId && h.toolUseId !== input.parentToolUseId) continue;
            const cwdMatches = !h.cwdTag || !cwdTag || h.cwdTag === cwdTag;
            if (!cwdMatches) continue;
            if (!this.canLinkParent(input.sessionId, h.parentSessionId)) continue;
            if (explicitRole.matchedRole && h.agentRole && h.agentRole === explicitRole.matchedRole) {
              matchedHandoff = h;
              break;
            }
            if (!matchedHandoff) matchedHandoff = h;
          }
        }

        if (matchedHandoff) {
          matchedHandoff.claimedBy = input.sessionId;
          const parentNode = this.ensureNode(matchedHandoff.parentSessionId, nowMs, cwdTag);
          const roleToUse = explicitRole.matchedRole ?? matchedHandoff.agentRole;
          const roleProf = resolveRoleCapabilityProfile(roleToUse, input.lineagePolicy?.roles).profile;
          const ceiling =
            matchedHandoff.ceiling ??
            attenuateCapabilities({
              parentCeiling: parentNode.ceiling,
              roleProfile: roleProf,
              baseRuntime: input.baseRuntime,
            });
          this.bindParentEdge(node, parentNode, "handoff", roleToUse, ceiling);
        }
        // Channel D: Workspace-strict fallback (inherit active tainted root in same workspace)
        else if (mode === "workspace-strict" && cwdTag) {
          for (const candidate of this.nodes.values()) {
            if (
              candidate.sessionId !== input.sessionId &&
              candidate.cwdTag === cwdTag &&
              candidate.tainted &&
              !candidate.parentSessionId &&
              this.canLinkParent(input.sessionId, candidate.sessionId)
            ) {
              const ceiling = attenuateCapabilities({
                parentCeiling: candidate.ceiling,
                roleProfile: explicitRole.profile,
                baseRuntime: input.baseRuntime,
              });
              this.bindParentEdge(node, candidate, "workspace", explicitRole.matchedRole, ceiling);
              break;
            }
          }
        }
      }
    }

    // Even if this session is a root session (no parent), if it carries an explicit subagent role or envCeiling, compute its ceiling!
    if (!node.ceiling && (explicitRole.profile || input.envCeiling)) {
      node.ceiling = attenuateCapabilities({
        parentCeiling: input.envCeiling,
        roleProfile: explicitRole.profile,
        baseRuntime: input.baseRuntime,
      });
    }

    return this.getSummary(input.sessionId);
  }

  getSummary(sessionId: string): LineageSummary {
    const node = this.nodes.get(sessionId);
    const ancestors = this.getAncestors(sessionId);
    const rootSessionId = ancestors[0] ?? sessionId;
    return {
      sessionId,
      ...(node?.parentSessionId ? { parentSessionId: node.parentSessionId } : {}),
      rootSessionId,
      ancestors,
      childSessionIds: node ? [...node.childSessionIds] : [],
      depth: ancestors.length,
      ...(node?.agentRole ? { agentRole: node.agentRole } : {}),
      ...(node?.via ? { via: node.via } : {}),
      ...(node?.ceiling ? { ceiling: node.ceiling } : {}),
    };
  }
}

// --- Zero-Plaintext `0600` Disk Lineage Store (for Daemon-less `canarywire hook`) ---

interface PersistedLineageFile {
  schemaVersion: 1;
  updatedAt: string;
  nodes: LineageNodeRecord[];
  handoffs: PendingHandoffRecord[];
}

export class BlindLineageStore {
  private readonly sessionsDir: string;
  private readonly keyPath: string;
  private readonly nodeTtlMs: number;

  constructor(opts: { sessionsDir?: string; keyPath?: string; ttlMs?: number } = {}) {
    this.sessionsDir = opts.sessionsDir ?? defaultHookSessionsDir();
    this.keyPath = opts.keyPath ?? defaultTaintHmacKeyPath();
    this.nodeTtlMs = opts.ttlMs ?? DEFAULT_NODE_TTL_MS;
  }

  private getFilePath(): string {
    return join(this.sessionsDir, "lineage.json");
  }

  private makeGraph(): SessionLineageGraph {
    const key = loadOrCreateLineageHmacKey(this.keyPath);
    const tagCwd = (cwd: string | undefined): string => {
      const norm = normalizeCwdKey(cwd);
      if (!norm) return "";
      return createHmac("sha256", key).update("lineage-cwd\0").update(norm, "utf8").digest("hex").slice(0, 24);
    };
    const graph = new SessionLineageGraph({ nodeTtlMs: this.nodeTtlMs, tagCwd });
    const fp = this.getFilePath();
    if (existsSync(fp)) {
      try {
        const parsed = JSON.parse(readFileSync(fp, "utf8")) as Partial<PersistedLineageFile>;
        if (parsed.schemaVersion === 1) {
          graph.importState({ nodes: parsed.nodes, handoffs: parsed.handoffs });
        }
      } catch {
        /* start fresh on corrupt file */
      }
    }
    return graph;
  }

  private saveGraph(graph: SessionLineageGraph): void {
    const state = graph.exportState();
    const payload: PersistedLineageFile = {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      nodes: state.nodes,
      handoffs: state.handoffs,
    };
    mkdirSync(this.sessionsDir, { recursive: true, mode: 0o700 });
    const target = this.getFilePath();
    const tmp = `${target}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    try {
      writeFileSync(tmp, JSON.stringify(payload, null, 2) + "\n", {
        encoding: "utf8",
        mode: 0o600,
      });
      renameSync(tmp, target);
    } catch (err) {
      rmSync(tmp, { force: true });
      throw err;
    }
  }

  registerHandoff(input: RegisterHandoffInput): void {
    const graph = this.makeGraph();
    graph.registerHandoff(input);
    this.saveGraph(graph);
  }

  markSessionTainted(sessionId: string, tainted = true, cwd?: string): void {
    const graph = this.makeGraph();
    graph.markSessionTainted(sessionId, tainted, cwd);
    this.saveGraph(graph);
  }

  resolveSession(input: ResolveLineageInput): LineageSummary {
    const graph = this.makeGraph();
    const summary = graph.resolveSession(input);
    this.saveGraph(graph);
    return summary;
  }

  getSummary(sessionId: string): LineageSummary {
    const graph = this.makeGraph();
    return graph.getSummary(sessionId);
  }
}
