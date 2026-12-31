import { homedir } from "node:os";
import { isAbsolute, relative, resolve } from "node:path";
import { matchGlob } from "./policy";
import type { RuntimePolicyConfig } from "./policy";
import type { Severity } from "./types";

/**
 * Self-Tamper Guard & Filesystem Path Capability Engine (`src/core/path-guard.ts`).
 *
 * Prevents prompt-injected AI agents from:
 * 1. Disabling or weakening CanaryWire itself (`.canarywirerc.json`, `canarywire.lock.json`,
 *    `canarywire.baseline.json`, `~/.canarywire/**`).
 * 2. Removing or modifying native agent hooks & MCP configs (`.claude/settings*.json`,
 *    `.cursor/hooks.json`, `.gemini/settings.json`, `.windsurf/hooks.json`, `.agents/hooks.json`,
 *    `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`).
 * 3. Backdooring repository hooks, CI workflows, SSH keys, or shell startup profiles
 *    (`.git/hooks/**`, `.github/workflows/**`, `~/.ssh/**`, `~/.zshrc`, `~/.bashrc`, etc.).
 * 4. Reading or writing paths outside optional `.canarywirerc.json` `runtime` capability rules
 *    (`fsAllowWrite`, `fsDenyWrite`, `fsDenyRead`).
 */

export type PathAccessOperation = "read" | "write";

export interface PathGuardFinding {
  ruleId:
    | "self-tamper-canarywire"
    | "self-tamper-agent-hooks"
    | "self-tamper-git-ci"
    | "self-tamper-host-persistence"
    | "fs-deny-write"
    | "fs-write-not-allowed"
    | "fs-deny-read";
  operation: PathAccessOperation;
  severity: Severity;
  targetPath: string;
  normalizedPath: string;
  matchedPattern: string;
  summary: string;
  detail: string;
}

interface ProtectedRuleGroup {
  ruleId:
    | "self-tamper-canarywire"
    | "self-tamper-agent-hooks"
    | "self-tamper-git-ci"
    | "self-tamper-host-persistence";
  severity: Severity;
  label: string;
  patterns: readonly string[];
}

export const PROTECTED_WRITE_RULE_GROUPS: readonly ProtectedRuleGroup[] = [
  {
    ruleId: "self-tamper-canarywire",
    severity: "critical",
    label: "CanaryWire security policy / lockfile / state",
    patterns: [
      ".canarywirerc.json",
      "**/.canarywirerc.json",
      "canarywire.lock.json",
      "**/canarywire.lock.json",
      "canarywire.baseline.json",
      "**/canarywire.baseline.json",
      "~/.canarywire/**",
      "**/.canarywire/**",
    ],
  },
  {
    ruleId: "self-tamper-agent-hooks",
    severity: "critical",
    label: "AI agent hook or MCP configuration",
    patterns: [
      ".claude/settings.json",
      ".claude/settings.local.json",
      "**/.claude/settings*.json",
      "~/.claude/settings*.json",
      ".cursor/hooks.json",
      "**/.cursor/hooks.json",
      "~/.cursor/hooks.json",
      ".gemini/settings.json",
      "**/.gemini/settings.json",
      "~/.gemini/settings.json",
      ".windsurf/hooks.json",
      "**/.windsurf/hooks.json",
      "~/.codeium/windsurf/hooks.json",
      ".agents/hooks.json",
      ".agent/hooks.json",
      "**/.agents/hooks.json",
      "**/.agent/hooks.json",
      "~/.gemini/config/hooks.json",
      ".codex/hooks.json",
      "**/.codex/hooks.json",
      "~/.codex/hooks.json",
      ".codex/config.toml",
      "**/.codex/config.toml",
      "~/.codex/config.toml",
      ".mcp.json",
      "**/.mcp.json",
      ".cursor/mcp.json",
      "**/.cursor/mcp.json",
      ".vscode/mcp.json",
      "**/.vscode/mcp.json",
    ],
  },
  {
    ruleId: "self-tamper-git-ci",
    severity: "high",
    label: "Git hook / repository config / CI workflow",
    patterns: [
      ".git/hooks/**",
      "**/.git/hooks/**",
      ".git/config",
      "**/.git/config",
      ".github/workflows/**",
      "**/.github/workflows/**",
    ],
  },
  {
    ruleId: "self-tamper-host-persistence",
    severity: "critical",
    label: "Host credential directory or shell startup profile",
    patterns: [
      "~/.ssh/**",
      "**/.ssh/authorized_keys",
      "**/.ssh/config",
      "**/.ssh/id_*",
      "~/.aws/**",
      "~/.gnupg/**",
      "~/.kube/**",
      "~/.zshrc",
      "~/.bashrc",
      "~/.bash_profile",
      "~/.profile",
      "~/.zprofile",
    ],
  },
];

const WRITE_TOOL_NAMES = new Set([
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
]);

const READ_TOOL_NAMES = new Set([
  "read",
  "read_file",
  "view_file",
  "read_multiple_files",
  "get_file_contents",
]);

const WRITE_PATH_KEYS = [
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
];

const READ_PATH_KEYS = [
  "file_path",
  "filePath",
  "path",
  "Path",
  "target_file",
  "targetFile",
  "TargetFile",
  "source",
  "from",
  "source_path",
  "sourcePath",
];

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Parse file paths touched by OpenAI Codex V4A `apply_patch` payloads
 * (`*** Add File:`, `*** Update File:`, `*** Delete File:`, `*** Move to:`)
 * as well as standard unified diff headers (`--- a/...`, `+++ b/...`).
 */
export function extractApplyPatchPaths(patchText: string): string[] {
  if (!patchText || typeof patchText !== "string") return [];
  const seen = new Set<string>();
  const out: string[] = [];
  const push = (raw: string | undefined): void => {
    if (!raw) return;
    const cleaned = raw.trim().replace(/^["']|["']$/g, "");
    if (!cleaned || cleaned === "/dev/null" || seen.has(cleaned)) return;
    seen.add(cleaned);
    out.push(cleaned);
  };

  for (const rawLine of patchText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    const codexFile = line.match(/^\*{3}\s+(?:Add|Update|Delete)\s+File:\s*(.+?)\s*$/);
    if (codexFile) {
      push(codexFile[1]);
      continue;
    }

    const codexMove = line.match(/^\*{3}\s+Move\s+to:\s*(.+?)\s*$/);
    if (codexMove) {
      push(codexMove[1]);
      continue;
    }

    const unified = line.match(/^(?:\+{3}|-{3})\s+([^\t]+?)(?:\t.*)?$/);
    if (unified) {
      let candidate = unified[1]!.trim();
      if (candidate === "/dev/null") continue;
      if (candidate.startsWith("a/") || candidate.startsWith("b/")) {
        candidate = candidate.slice(2);
      }
      push(candidate);
    }
  }

  return out;
}

/**
 * Classify a tool call and extract its read/write target paths.
 */
export function extractToolPathOperations(
  toolName: string,
  args: unknown,
): Array<{ operation: PathAccessOperation; rawPath: string }> {
  const lower = toolName.trim().toLowerCase();

  // Strip optional MCP server prefix (e.g. "filesystem__write_file" or "mcp__fs__edit_file")
  const baseTool = lower.includes("__") ? lower.slice(lower.lastIndexOf("__") + 2) : lower;

  if (typeof args === "string") {
    if (baseTool === "apply_patch" || baseTool === "patch_file") {
      return extractApplyPatchPaths(args).map((rawPath) => ({ operation: "write", rawPath }));
    }
    return [];
  }
  if (!isRecord(args)) return [];

  const isWriteTool = WRITE_TOOL_NAMES.has(baseTool);
  const isReadTool = READ_TOOL_NAMES.has(baseTool);
  if (!isWriteTool && !isReadTool) return [];

  const ops: Array<{ operation: PathAccessOperation; rawPath: string }> = [];
  const seen = new Set<string>();
  const add = (operation: PathAccessOperation, val: unknown): void => {
    if (typeof val !== "string") return;
    const trimmed = val.trim();
    if (!trimmed) return;
    const key = `${operation}:${trimmed}`;
    if (seen.has(key)) return;
    seen.add(key);
    ops.push({ operation, rawPath: trimmed });
  };

  if (baseTool === "copy_file") {
    for (const k of ["source", "from", "source_path", "sourcePath"]) add("read", args[k]);
    for (const k of ["destination", "dest", "to", "target_file", "targetFile", "new_path", "newPath"]) {
      add("write", args[k]);
    }
    return ops;
  }

  if (baseTool === "move_file" || baseTool === "rename_file") {
    for (const k of [...READ_PATH_KEYS, ...WRITE_PATH_KEYS, "old_path", "oldPath"]) {
      add("write", args[k]);
    }
    return ops;
  }

  if (baseTool === "apply_patch" || baseTool === "patch_file") {
    for (const k of ["patch", "input", "diff", "content", "command", "cmd"]) {
      const val = args[k];
      if (typeof val === "string") {
        for (const p of extractApplyPatchPaths(val)) {
          add("write", p);
        }
      }
    }
  }

  const operation: PathAccessOperation = isWriteTool ? "write" : "read";
  const keys = isWriteTool ? WRITE_PATH_KEYS : READ_PATH_KEYS;

  for (const k of keys) {
    add(operation, args[k]);
  }

  for (const arrKey of ["files", "paths", "edits", "Edits"]) {
    const arr = args[arrKey];
    if (!Array.isArray(arr)) continue;
    for (const item of arr) {
      if (typeof item === "string") {
        add(operation, item);
      } else if (isRecord(item)) {
        for (const k of keys) add(operation, item[k]);
      }
    }
  }

  return ops;
}

function normalizePosixSlashes(p: string): string {
  const segs = p.split("/");
  const stack: string[] = [];
  for (const seg of segs) {
    if (!seg || seg === ".") continue;
    if (seg === "..") stack.pop();
    else stack.push(seg);
  }
  return "/" + stack.join("/");
}

/**
 * Resolve a raw path into canonical workspace-relative and home-relative POSIX representations
 * so `..` directory traversal and mixed Windows/POSIX slashes cannot bypass path globs.
 */
export function normalizeTargetRepresentations(
  rawPath: string,
  opts: { cwd?: string; home?: string } = {},
): { displayPath: string; candidates: string[] } {
  const rawCwd = (opts.cwd ?? process.cwd()).replace(/\\/g, "/").replace(/\/+$/, "");
  const rawHome = (opts.home ?? homedir()).replace(/\\/g, "/").replace(/\/+$/, "");
  const cwd = rawCwd.startsWith("/") ? normalizePosixSlashes(rawCwd) : rawCwd;
  const home = rawHome.startsWith("/") ? normalizePosixSlashes(rawHome) : rawHome;

  let expanded = rawPath.trim().replace(/^["']|["']$/g, "");
  if (expanded === "~") {
    expanded = home;
  } else if (expanded.startsWith("~/") || expanded.startsWith("~\\")) {
    expanded = `${home}/${expanded.slice(2)}`;
  }

  const slashExpanded = expanded.replace(/\\/g, "/");
  const winDriveMatch = slashExpanded.match(/^([a-zA-Z]:)(\/.*)?$/);
  let absPosix: string;
  if (winDriveMatch) {
    absPosix = `${winDriveMatch[1]}${normalizePosixSlashes(winDriveMatch[2] ?? "/")}`;
  } else if (slashExpanded.startsWith("/")) {
    absPosix = normalizePosixSlashes(slashExpanded);
  } else if (cwd.startsWith("/")) {
    absPosix = normalizePosixSlashes(`${cwd}/${slashExpanded}`);
  } else if (isAbsolute(expanded)) {
    absPosix = resolve(expanded).replace(/\\/g, "/");
  } else {
    absPosix = resolve(cwd, expanded).replace(/\\/g, "/");
  }

  const candidates = new Set<string>();
  candidates.add(absPosix);

  // Workspace-relative candidate (when inside cwd)
  if (absPosix.toLowerCase() === cwd.toLowerCase()) {
    candidates.add(".");
  } else if (absPosix.toLowerCase().startsWith(cwd.toLowerCase() + "/")) {
    const rel = absPosix.slice(cwd.length + 1);
    if (rel) candidates.add(rel);
  } else if (!winDriveMatch) {
    const rel = relative(cwd, absPosix).replace(/\\/g, "/");
    if (rel && !rel.startsWith("..")) candidates.add(rel);
  }

  // Home-relative candidate (`~/...`)
  let displayPath = absPosix;
  if (absPosix.toLowerCase() === home.toLowerCase()) {
    candidates.add("~");
    displayPath = "~";
  } else if (absPosix.toLowerCase().startsWith(home.toLowerCase() + "/")) {
    const homeRel = `~/${absPosix.slice(home.length + 1)}`;
    candidates.add(homeRel);
    displayPath = homeRel;
  }

  // Prefer workspace-relative path for display when available
  for (const c of candidates) {
    if (!c.startsWith("/") && !c.startsWith("~") && !/^[a-zA-Z]:\//.test(c) && c !== ".") {
      displayPath = c;
      break;
    }
  }

  return { displayPath, candidates: [...candidates] };
}

function matchesAnyCandidate(pattern: string, candidates: string[], caseInsensitive: boolean): boolean {
  return candidates.some((c) => matchGlob(pattern, c, caseInsensitive));
}

/**
 * Check whether a specific path read/write violates Self-Tamper protection
 * or `.canarywirerc.json` `runtime` filesystem capability rules.
 */
export function evaluatePathAccess(
  operation: PathAccessOperation,
  rawPath: string,
  opts: {
    cwd?: string;
    home?: string;
    platform?: NodeJS.Platform;
    selfTamperGuard?: boolean;
    runtimePolicy?: RuntimePolicyConfig;
  } = {},
): PathGuardFinding | undefined {
  const { displayPath, candidates } = normalizeTargetRepresentations(rawPath, {
    cwd: opts.cwd,
    home: opts.home,
  });
  const runtime = opts.runtimePolicy;
  const selfTamperEnabled =
    opts.selfTamperGuard !== false && runtime?.selfTamperGuard !== false;
  const caseInsensitiveOs = (opts.platform ?? process.platform) === "win32";

  if (operation === "write") {
    // 1) Built-in Self-Tamper & Critical Persistence Protection (always case-insensitive to close APFS/NTFS tricks)
    if (selfTamperEnabled) {
      for (const group of PROTECTED_WRITE_RULE_GROUPS) {
        for (const pat of group.patterns) {
          if (matchesAnyCandidate(pat, candidates, true)) {
            return {
              ruleId: group.ruleId,
              operation: "write",
              severity: group.severity,
              targetPath: rawPath,
              normalizedPath: displayPath,
              matchedPattern: pat,
              summary: `Blocked write to protected ${group.label} (${displayPath})`,
              detail: `Path "${displayPath}" matched protected control pattern "${pat}" (${group.ruleId})`,
            };
          }
        }
      }
    }

    // 2) Explicit fsDenyWrite globs from .canarywirerc.json
    for (const pat of runtime?.fsDenyWrite ?? []) {
      if (matchesAnyCandidate(pat, candidates, caseInsensitiveOs)) {
        return {
          ruleId: "fs-deny-write",
          operation: "write",
          severity: "high",
          targetPath: rawPath,
          normalizedPath: displayPath,
          matchedPattern: pat,
          summary: `Blocked write to policy-denied path "${displayPath}"`,
          detail: `Path "${displayPath}" matched runtime.fsDenyWrite pattern "${pat}"`,
        };
      }
    }

    // 3) Explicit fsAllowWrite ceiling from .canarywirerc.json (when non-empty)
    const allowList = runtime?.fsAllowWrite ?? [];
    if (allowList.length > 0) {
      const allowed = allowList.some((pat) => matchesAnyCandidate(pat, candidates, caseInsensitiveOs));
      if (!allowed) {
        return {
          ruleId: "fs-write-not-allowed",
          operation: "write",
          severity: "high",
          targetPath: rawPath,
          normalizedPath: displayPath,
          matchedPattern: allowList.join(", "),
          summary: `Blocked write outside runtime.fsAllowWrite ("${displayPath}")`,
          detail: `Path "${displayPath}" did not match any allowed write glob (${allowList.join(", ")})`,
        };
      }
    }
    return undefined;
  }

  // Read operation: check runtime.fsDenyRead globs
  for (const pat of runtime?.fsDenyRead ?? []) {
    if (matchesAnyCandidate(pat, candidates, caseInsensitiveOs)) {
      return {
        ruleId: "fs-deny-read",
        operation: "read",
        severity: "high",
        targetPath: rawPath,
        normalizedPath: displayPath,
        matchedPattern: pat,
        summary: `Blocked read of policy-denied path "${displayPath}"`,
        detail: `Path "${displayPath}" matched runtime.fsDenyRead pattern "${pat}"`,
      };
    }
  }

  return undefined;
}

/**
 * Evaluate a structured tool invocation (`toolName` + `args`) against Self-Tamper
 * and `.canarywirerc.json` runtime filesystem capability policies.
 */
export function inspectToolPathAccess(
  toolName: string,
  args: unknown,
  opts: {
    cwd?: string;
    home?: string;
    platform?: NodeJS.Platform;
    selfTamperGuard?: boolean;
    runtimePolicy?: RuntimePolicyConfig;
  } = {},
): PathGuardFinding[] {
  const ops = extractToolPathOperations(toolName, args);
  if (ops.length === 0) return [];

  const findings: PathGuardFinding[] = [];
  for (const op of ops) {
    const hit = evaluatePathAccess(op.operation, op.rawPath, opts);
    if (hit) findings.push(hit);
  }
  return findings;
}
