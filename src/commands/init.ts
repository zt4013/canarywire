import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, extname, isAbsolute, join, resolve } from "node:path";
import { discoverMachine, discoverTarget, readTextFile, resolveCodexHome } from "../adapters/discover";
import {
  formatTomlString,
  formatTomlStringArray,
  parseJsonc,
  parseToml,
  splitTomlDotted,
  stripTomlComment,
  tomlBracketBalance,
} from "../adapters/parsers";
import type { HookConcreteClient } from "../core/hook-adapter";
import { HOOK_CONCRETE_CLIENTS } from "../core/hook-adapter";
import {
  DEFAULT_JUDGE_MODEL,
  DEFAULT_OLLAMA_ENDPOINT,
  DEFAULT_OPENAI_LOCAL_ENDPOINT,
} from "../core/intent-judge";
import type { JudgeProbeSummary } from "../core/intent-judge";
import {
  buildBaseline,
  DEFAULT_BASELINE_FILENAME,
  DEFAULT_CONFIG_FILENAME,
  discoverConfigPath,
  loadBaselineFile,
  loadConfigFile,
  migrateConfigToPolicyV3,
  writeBaselineFile,
} from "../core/policy";
import {
  defaultRoutesPath,
  loadRoutesFile,
  removeRoute,
  sanitizeRouteSlug,
  upsertRoute,
} from "../core/routes";
import type { Severity } from "../core/types";
import { readDaemonDescriptor } from "../sandbox/daemon-client";
import { detectOsSandboxCapabilities } from "../sandbox/os-sandbox";
import type { WrapMode } from "../sandbox/stdio-firewall";
import { makeDisplay, packageVersion, runScan } from "./scan";
import { inspectServiceStatus } from "./service";

export type WrapLauncher = "canarywire" | "npx";

export interface InitOptions {
  target?: string;
  cwd?: string;
  home?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  /** Also wrap machine-wide AI client configs (e.g. ~/.cursor/mcp.json, Claude Desktop). Default: false (project-local only). */
  global?: boolean;
  /** Only install the Git pre-commit hook (skip wrapping MCP configs). */
  hookOnly?: boolean;
  /** Only wrap MCP configs (skip installing Git pre-commit hook). */
  wrapOnly?: boolean;
  /** Preview every planned change without writing to disk. */
  dryRun?: boolean;
  /** Generate initial .canarywirerc.json & canarywire.baseline.json for legacy repos. */
  baseline?: boolean;
  /** Enable & scaffold local `127.0.0.1` Semantic Intent Judge in `.canarywirerc.json` (`policyVersion: 3`). */
  withJudge?: boolean;
  /** Upgrade `.canarywirerc.json` to `policyVersion: 3` (preserving v2 fields; keeps judge disabled unless `--with-judge`). */
  migrate?: boolean;
  /** Pre-probed local `127.0.0.1` Ollama / OpenAI-local endpoint status. */
  judgeProbe?: JudgeProbeSummary;
  /** Wrap enforcement mode (default: "block"). */
  mode?: WrapMode;
  /** Launcher binary used inside MCP configs (default: "canarywire"). */
  launcher?: WrapLauncher;
  /** Severity threshold for pre-commit scan (default: "high"). */
  failOn?: Severity;
  /** Install native AI agent hooks for Claude Code, Cursor, Gemini CLI, Windsurf, Antigravity, and/or OpenAI Codex. */
  hooks?: boolean;
  /** Explicit subset of hook clients to install (or `"all"` for all 6 dialects). */
  hookClients?: HookConcreteClient[] | "all";
  /** Register remote HTTP/SSE MCP servers in routes.json and rewrite their URLs to local daemon `/mcp/<slug>`. */
  proxyRemote?: boolean;
  /** Pass `--isolate` (OS-native sandbox) into wrapped stdio MCP entries. */
  isolate?: boolean;
  /** Custom routes registry path (default: ~/.canarywire/routes.json). */
  routesPath?: string;
  /** Local daemon port for rewritten `/mcp/<slug>` proxy URLs (default: 8788). */
  daemonPort?: number;
  redact?: boolean;
}

export interface UnwrapOptions {
  target?: string;
  cwd?: string;
  home?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  /** Also unwrap machine-wide AI client configs. Default: false (project-local only). */
  global?: boolean;
  /** Keep the Git pre-commit hook intact while unwrapping MCP configs. */
  keepHook?: boolean;
  /** Keep native AI agent hooks (Claude Code / Cursor) intact. */
  keepAgentHooks?: boolean;
  /** Custom routes registry path (default: ~/.canarywire/routes.json). */
  routesPath?: string;
  /** Preview removals without writing to disk. */
  dryRun?: boolean;
  redact?: boolean;
}

export interface DoctorOptions {
  cwd?: string;
  home?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  routesPath?: string;
  judgeProbe?: JudgeProbeSummary;
  redact?: boolean;
  isSea?: boolean;
}

export interface AgentHookRecord {
  client: "Claude Code" | "Cursor" | "Gemini CLI" | "Windsurf" | "Antigravity" | "Codex";
  path: string;
  status: "installed" | "updated" | "removed" | "unchanged" | "not-installed";
  events: string[];
  backupPath?: string;
  note?: string;
}

export interface RemoteRouteActionRecord {
  slug: string;
  serverName: string;
  configPath: string;
  upstreamUrl: string;
  localUrl: string;
  action: "proxied" | "restored" | "unchanged";
}

export interface ConfigTransformRecord {
  path: string;
  client: string;
  action: "wrapped" | "unwrapped" | "unchanged" | "skipped";
  serversChanged: string[];
  alreadyWrapped: number;
  skippedReason?: string;
  backupPath?: string;
}

export interface HookActionRecord {
  status: "installed" | "updated" | "removed" | "not-installed" | "skipped";
  path?: string;
  reason?: string;
  applied?: boolean;
}

export interface InitReport {
  tool: "canarywire";
  version: string;
  mode: "init";
  dryRun: boolean;
  wrapMode: WrapMode;
  launcher: WrapLauncher;
  configs: ConfigTransformRecord[];
  hook: HookActionRecord;
  agentHooks?: AgentHookRecord[];
  remoteRoutes?: RemoteRouteActionRecord[];
  policyCreated?: string;
  policyMigrated?: string;
  judgeConfigured?: {
    enabled: boolean;
    provider: string;
    endpoint: string;
    model: string;
    reachable?: boolean;
  };
  baselineCreated?: { path: string; entries: number };
  machineUnwrappedCount: number;
}

export interface UnwrapReport {
  tool: "canarywire";
  version: string;
  mode: "unwrap";
  dryRun: boolean;
  configs: ConfigTransformRecord[];
  hook: HookActionRecord;
  agentHooks?: AgentHookRecord[];
  remoteRoutes?: RemoteRouteActionRecord[];
}

export interface DoctorCheck {
  id: string;
  label: string;
  status: "ok" | "warn" | "fail" | "info";
  summary: string;
  detail?: string;
}

export interface DoctorReport {
  tool: "canarywire";
  version: string;
  mode: "doctor";
  generatedAt: string;
  ok: boolean;
  checks: DoctorCheck[];
  summary: {
    clients: number;
    stdioServers: number;
    wrappedServers: number;
    unwrappedServers: number;
    remoteServers: number;
  };
}

export const HOOK_START_MARKER = "# >>> canarywire pre-commit hook >>>";
export const HOOK_END_MARKER = "# <<< canarywire pre-commit hook <<<";

const isObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

function normalizedBinName(cmd: string): string {
  return basename(cmd.trim()).toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/i, "");
}

/** True if an MCP stdio entry is already wrapped with `canarywire wrap ... -- <cmd>`. */
export function isWrappedStdioEntry(command: string | undefined, args: string[]): boolean {
  if (!command) return false;
  const bin = normalizedBinName(command);
  const dashIdx = args.indexOf("--");
  if (dashIdx < 0 || dashIdx >= args.length - 1) return false;

  if (bin === "canarywire") {
    return args[0] === "wrap";
  }
  if (bin === "npx") {
    const wrapIdx = args.indexOf("wrap");
    if (wrapIdx <= 0 || wrapIdx > dashIdx) return false;
    const beforeWrap = args.slice(0, wrapIdx);
    return beforeWrap.some((tok) => /^canarywire(?:@.+)?$/i.test(tok));
  }
  return false;
}

/** Build wrapped `{ command, args }` for a stdio MCP entry. */
export function wrapStdioEntry(
  command: string,
  args: string[],
  opts: { mode: WrapMode; launcher: WrapLauncher; isolate?: boolean },
): { command: string; args: string[] } {
  const wrapFlags = ["wrap", "--mode", opts.mode, ...(opts.isolate ? ["--isolate"] : []), "--", command, ...args];
  if (opts.launcher === "npx") {
    return { command: "npx", args: ["-y", "canarywire", ...wrapFlags] };
  }
  return { command: "canarywire", args: wrapFlags };
}

/** Strip a `canarywire wrap ... -- <cmd>` wrapper back to the original `{ command, args }`. */
export function unwrapStdioEntry(
  command: string,
  args: string[],
): { command: string; args: string[] } | undefined {
  if (!isWrappedStdioEntry(command, args)) return undefined;
  const dashIdx = args.indexOf("--");
  const origCmd = args[dashIdx + 1];
  if (!origCmd) return undefined;
  return {
    command: origCmd,
    args: args.slice(dashIdx + 2),
  };
}

function collectServerContainers(parsed: Record<string, unknown>): Record<string, unknown>[] {
  const containers: Record<string, unknown>[] = [];
  if (isObject(parsed["mcpServers"])) containers.push(parsed["mcpServers"]);
  if (isObject(parsed["mcp_servers"])) containers.push(parsed["mcp_servers"]);
  if (isObject(parsed["servers"])) containers.push(parsed["servers"]);
  const mcp = parsed["mcp"];
  if (isObject(mcp)) {
    if (isObject(mcp["servers"])) containers.push(mcp["servers"]);
    if (isObject(mcp["mcpServers"])) containers.push(mcp["mcpServers"]);
  }
  const projects = parsed["projects"];
  if (isObject(projects)) {
    for (const p of Object.values(projects)) {
      if (isObject(p) && isObject(p["mcpServers"])) containers.push(p["mcpServers"]);
    }
  }
  return containers;
}

function discoverProjectConfigs(cwd: string): { client: string; path: string }[] {
  const candidates: { client: string; path: string }[] = [
    { client: "Claude Code", path: join(cwd, ".mcp.json") },
    { client: "Cursor", path: join(cwd, ".cursor", "mcp.json") },
    { client: "VS Code", path: join(cwd, ".vscode", "mcp.json") },
    { client: "Gemini / Antigravity", path: join(cwd, ".gemini", "settings.json") },
    { client: "Codex", path: join(cwd, ".codex", "config.toml") },
  ];
  return candidates.filter((c) => existsSync(c.path));
}

function resolveGitHooksDir(cwd: string): string | undefined {
  try {
    const out = execFileSync("git", ["rev-parse", "--git-path", "hooks"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (!out) return undefined;
    return isAbsolute(out) ? out : resolve(cwd, out);
  } catch {
    return undefined;
  }
}

export function buildHookSnippet(failOn: Severity = "high"): string {
  return [
    HOOK_START_MARKER,
    "if command -v canarywire >/dev/null 2>&1; then",
    '  _CW_CMD="canarywire"',
    "else",
    '  _CW_CMD="npx --no-install canarywire"',
    "fi",
    'if [ -f "canarywire.lock.json" ]; then',
    "  $_CW_CMD verify --no-live || exit $?",
    "fi",
    `$_CW_CMD scan . --fail-on ${failOn} || exit $?`,
    HOOK_END_MARKER,
  ].join("\n");
}

function stripHookBlock(content: string): { stripped: string; hadBlock: boolean } {
  const startIdx = content.indexOf(HOOK_START_MARKER);
  const endIdx = content.indexOf(HOOK_END_MARKER);
  if (startIdx < 0 || endIdx < startIdx) return { stripped: content, hadBlock: false };
  const before = content.slice(0, startIdx).replace(/\n+$/, "");
  const after = content.slice(endIdx + HOOK_END_MARKER.length).replace(/^\r?\n+/, "");
  const combined = [before, after].filter((s) => s.length > 0).join("\n");
  return { stripped: combined, hadBlock: true };
}

function installPreCommitHook(
  cwd: string,
  failOn: Severity,
  dryRun: boolean,
  display: (p: string) => string,
): HookActionRecord {
  const hooksDir = resolveGitHooksDir(cwd);
  if (!hooksDir) {
    return { status: "skipped", reason: "not inside a git repository" };
  }
  const hookPath = join(hooksDir, "pre-commit");
  const snippet = buildHookSnippet(failOn);

  let nextContent: string;
  let status: "installed" | "updated" = "installed";

  if (existsSync(hookPath)) {
    const existing = readFileSync(hookPath, "utf8").replace(/\r\n/g, "\n");
    const { stripped, hadBlock } = stripHookBlock(existing);
    status = hadBlock ? "updated" : "installed";
    const base = stripped.trimEnd();
    nextContent = base.length > 0 ? `${base}\n\n${snippet}\n` : `#!/bin/sh\n\n${snippet}\n`;
  } else {
    nextContent = `#!/bin/sh\n\n${snippet}\n`;
  }

  if (!dryRun) {
    mkdirSync(hooksDir, { recursive: true });
    writeFileSync(hookPath, nextContent, "utf8");
    if (process.platform !== "win32") {
      try {
        chmodSync(hookPath, 0o755);
      } catch {
        /* ignore chmod errors on restricted filesystems */
      }
    }
  }

  return { status, path: display(hookPath), applied: !dryRun };
}

function removePreCommitHook(cwd: string, dryRun: boolean, display: (p: string) => string): HookActionRecord {
  const hooksDir = resolveGitHooksDir(cwd);
  if (!hooksDir) {
    return { status: "skipped", reason: "not inside a git repository" };
  }
  const hookPath = join(hooksDir, "pre-commit");
  if (!existsSync(hookPath)) {
    return { status: "not-installed", path: display(hookPath) };
  }
  const existing = readFileSync(hookPath, "utf8").replace(/\r\n/g, "\n");
  const { stripped, hadBlock } = stripHookBlock(existing);
  if (!hadBlock) {
    return { status: "not-installed", path: display(hookPath) };
  }

  const remaining = stripped.trim();
  const isEmptyShellHeader =
    remaining === "" || /^#!\/(?:usr\/bin\/env\s+|bin\/)?(?:ba)?sh$/.test(remaining);

  if (!dryRun) {
    if (isEmptyShellHeader) {
      unlinkSync(hookPath);
    } else {
      writeFileSync(hookPath, remaining + "\n", "utf8");
    }
  }
  return { status: "removed", path: display(hookPath), applied: !dryRun };
}

const DAEMON_ROUTE_URL_RE = /^http:\/\/(?:127\.0\.0\.1|localhost):\d+\/mcp\/([^/?#]+)/i;

function isCanaryWireHookCommand(cmd: unknown): boolean {
  if (typeof cmd !== "string") return false;
  return /(?:^|\s|["'\\/])canarywire(?:\.exe)?(?:@[^\s"']+)?["']?\s+hook\b/i.test(cmd);
}

function buildAgentHookCommand(client: HookConcreteClient, mode: WrapMode, launcher: WrapLauncher): string {
  const prefix = launcher === "npx" ? "npx -y canarywire" : "canarywire";
  return `${prefix} hook --client ${client} --mode ${mode}`;
}

function installClaudeHooksFile(
  filePath: string,
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  const cmd = buildAgentHookCommand("claude", opts.mode, opts.launcher);
  let root: Record<string, unknown> = {};
  const existed = existsSync(filePath);
  if (existed) {
    try {
      const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
      if (isObject(parsed)) root = parsed;
    } catch {
      return { client: "Claude Code", path: shown, status: "unchanged", events: [] };
    }
  }

  const hooksObj: Record<string, unknown> = isObject(root["hooks"]) ? { ...root["hooks"] } : {};
  const targetEvents = ["PreToolUse", "PostToolUse"];
  let changed = false;

  for (const evName of targetEvents) {
    const existingList = Array.isArray(hooksObj[evName]) ? [...(hooksObj[evName] as unknown[])] : [];
    const alreadyPresent = existingList.some((entry) => {
      if (!isObject(entry)) return false;
      if (isCanaryWireHookCommand(entry["command"])) return true;
      const inner = Array.isArray(entry["hooks"]) ? entry["hooks"] : [];
      return inner.some((h) => isObject(h) && isCanaryWireHookCommand(h["command"]));
    });
    if (!alreadyPresent) {
      existingList.push({
        matcher: "*",
        hooks: [{ type: "command", command: cmd }],
      });
      hooksObj[evName] = existingList;
      changed = true;
    }
  }

  if (!changed) {
    return { client: "Claude Code", path: shown, status: "unchanged", events: targetEvents };
  }

  root["hooks"] = hooksObj;
  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existed && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  } else if (existed && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    client: "Claude Code",
    path: shown,
    status: existed ? "updated" : "installed",
    events: targetEvents,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function removeClaudeHooksFile(
  filePath: string,
  opts: { dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  if (!existsSync(filePath)) {
    return { client: "Claude Code", path: shown, status: "not-installed", events: [] };
  }
  let root: Record<string, unknown>;
  try {
    const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
    if (!isObject(parsed) || !isObject(parsed["hooks"])) {
      return { client: "Claude Code", path: shown, status: "not-installed", events: [] };
    }
    root = parsed;
  } catch {
    return { client: "Claude Code", path: shown, status: "not-installed", events: [] };
  }

  const hooksObj = { ...(root["hooks"] as Record<string, unknown>) };
  const removedEvents: string[] = [];

  for (const evName of ["PreToolUse", "PostToolUse"]) {
    const list = hooksObj[evName];
    if (!Array.isArray(list)) continue;
    let eventChanged = false;
    const filtered = list.filter((entry) => {
      if (!isObject(entry)) return true;
      if (isCanaryWireHookCommand(entry["command"])) {
        eventChanged = true;
        return false;
      }
      if (Array.isArray(entry["hooks"])) {
        const inner = entry["hooks"].filter((h) => !(isObject(h) && isCanaryWireHookCommand(h["command"])));
        if (inner.length !== entry["hooks"].length) {
          eventChanged = true;
          if (inner.length === 0) return false;
          entry["hooks"] = inner;
        }
      }
      return true;
    });
    if (eventChanged || filtered.length !== list.length) {
      removedEvents.push(evName);
      if (filtered.length === 0) delete hooksObj[evName];
      else hooksObj[evName] = filtered;
    }
  }

  if (removedEvents.length === 0) {
    return { client: "Claude Code", path: shown, status: "not-installed", events: [] };
  }

  if (Object.keys(hooksObj).length === 0) delete root["hooks"];
  else root["hooks"] = hooksObj;

  if (!opts.dryRun) {
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  }
  return { client: "Claude Code", path: shown, status: "removed", events: removedEvents };
}

function installCursorHooksFile(
  filePath: string,
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  const cmd = buildAgentHookCommand("cursor", opts.mode, opts.launcher);
  let root: Record<string, unknown> = { version: 1 };
  const existed = existsSync(filePath);
  if (existed) {
    try {
      const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
      if (isObject(parsed)) root = parsed;
    } catch {
      return { client: "Cursor", path: shown, status: "unchanged", events: [] };
    }
  }

  const hooksObj: Record<string, unknown> = isObject(root["hooks"]) ? { ...root["hooks"] } : {};
  const targetEvents = ["beforeShellExecution", "beforeMCPExecution", "afterFileEdit"];
  let changed = false;

  for (const evName of targetEvents) {
    const list = Array.isArray(hooksObj[evName]) ? [...(hooksObj[evName] as unknown[])] : [];
    const alreadyPresent = list.some((entry) => isObject(entry) && isCanaryWireHookCommand(entry["command"]));
    if (!alreadyPresent) {
      list.push({ command: cmd });
      hooksObj[evName] = list;
      changed = true;
    }
  }

  if (!changed) {
    return { client: "Cursor", path: shown, status: "unchanged", events: targetEvents };
  }

  if (root["version"] === undefined) root["version"] = 1;
  root["hooks"] = hooksObj;
  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existed && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  } else if (existed && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    client: "Cursor",
    path: shown,
    status: existed ? "updated" : "installed",
    events: targetEvents,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function removeCursorHooksFile(
  filePath: string,
  opts: { dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  if (!existsSync(filePath)) {
    return { client: "Cursor", path: shown, status: "not-installed", events: [] };
  }
  let root: Record<string, unknown>;
  try {
    const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
    if (!isObject(parsed) || !isObject(parsed["hooks"])) {
      return { client: "Cursor", path: shown, status: "not-installed", events: [] };
    }
    root = parsed;
  } catch {
    return { client: "Cursor", path: shown, status: "not-installed", events: [] };
  }

  const hooksObj = { ...(root["hooks"] as Record<string, unknown>) };
  const removedEvents: string[] = [];

  for (const evName of ["beforeShellExecution", "beforeMCPExecution", "beforeReadFile", "afterFileEdit"]) {
    const list = hooksObj[evName];
    if (!Array.isArray(list)) continue;
    const filtered = list.filter((entry) => !(isObject(entry) && isCanaryWireHookCommand(entry["command"])));
    if (filtered.length !== list.length) {
      removedEvents.push(evName);
      if (filtered.length === 0) delete hooksObj[evName];
      else hooksObj[evName] = filtered;
    }
  }

  if (removedEvents.length === 0) {
    return { client: "Cursor", path: shown, status: "not-installed", events: [] };
  }

  root["hooks"] = hooksObj;
  if (!opts.dryRun) {
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  }
  return { client: "Cursor", path: shown, status: "removed", events: removedEvents };
}

function installGeminiHooksFile(
  filePath: string,
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  const cmd = buildAgentHookCommand("gemini", opts.mode, opts.launcher);
  let root: Record<string, unknown> = {};
  const existed = existsSync(filePath);
  if (existed) {
    try {
      const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
      if (isObject(parsed)) root = parsed;
    } catch {
      return { client: "Gemini CLI", path: shown, status: "unchanged", events: [] };
    }
  }

  const hooksObj: Record<string, unknown> = isObject(root["hooks"]) ? { ...root["hooks"] } : {};
  const targetEvents = ["BeforeTool", "AfterTool"];
  let changed = false;

  for (const evName of targetEvents) {
    const existingList = Array.isArray(hooksObj[evName]) ? [...(hooksObj[evName] as unknown[])] : [];
    const alreadyPresent = existingList.some((entry) => {
      if (!isObject(entry)) return false;
      if (isCanaryWireHookCommand(entry["command"])) return true;
      const inner = Array.isArray(entry["hooks"]) ? entry["hooks"] : [];
      return inner.some((h) => isObject(h) && isCanaryWireHookCommand(h["command"]));
    });
    if (!alreadyPresent) {
      existingList.push({
        matcher: "*",
        hooks: [{ name: "canarywire-guard", type: "command", command: cmd }],
      });
      hooksObj[evName] = existingList;
      changed = true;
    }
  }

  if (!changed) {
    return { client: "Gemini CLI", path: shown, status: "unchanged", events: targetEvents };
  }

  root["hooks"] = hooksObj;
  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existed && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  } else if (existed && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    client: "Gemini CLI",
    path: shown,
    status: existed ? "updated" : "installed",
    events: targetEvents,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function removeGeminiHooksFile(
  filePath: string,
  opts: { dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  if (!existsSync(filePath)) {
    return { client: "Gemini CLI", path: shown, status: "not-installed", events: [] };
  }
  let root: Record<string, unknown>;
  try {
    const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
    if (!isObject(parsed) || !isObject(parsed["hooks"])) {
      return { client: "Gemini CLI", path: shown, status: "not-installed", events: [] };
    }
    root = parsed;
  } catch {
    return { client: "Gemini CLI", path: shown, status: "not-installed", events: [] };
  }

  const hooksObj = { ...(root["hooks"] as Record<string, unknown>) };
  const removedEvents: string[] = [];

  for (const evName of ["BeforeTool", "AfterTool"]) {
    const list = hooksObj[evName];
    if (!Array.isArray(list)) continue;
    let eventChanged = false;
    const filtered = list.filter((entry) => {
      if (!isObject(entry)) return true;
      if (isCanaryWireHookCommand(entry["command"])) {
        eventChanged = true;
        return false;
      }
      if (Array.isArray(entry["hooks"])) {
        const inner = entry["hooks"].filter((h) => !(isObject(h) && isCanaryWireHookCommand(h["command"])));
        if (inner.length !== entry["hooks"].length) {
          eventChanged = true;
          if (inner.length === 0) return false;
          entry["hooks"] = inner;
        }
      }
      return true;
    });
    if (eventChanged || filtered.length !== list.length) {
      removedEvents.push(evName);
      if (filtered.length === 0) delete hooksObj[evName];
      else hooksObj[evName] = filtered;
    }
  }

  if (removedEvents.length === 0) {
    return { client: "Gemini CLI", path: shown, status: "not-installed", events: [] };
  }

  if (Object.keys(hooksObj).length === 0) delete root["hooks"];
  else root["hooks"] = hooksObj;

  if (!opts.dryRun) {
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  }
  return { client: "Gemini CLI", path: shown, status: "removed", events: removedEvents };
}

function installWindsurfHooksFile(
  filePath: string,
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  const cmd = buildAgentHookCommand("windsurf", opts.mode, opts.launcher);
  let root: Record<string, unknown> = {};
  const existed = existsSync(filePath);
  if (existed) {
    try {
      const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
      if (isObject(parsed)) root = parsed;
    } catch {
      return { client: "Windsurf", path: shown, status: "unchanged", events: [] };
    }
  }

  const hooksObj: Record<string, unknown> = isObject(root["hooks"]) ? { ...root["hooks"] } : {};
  const targetEvents = [
    "pre_run_command",
    "pre_write_code",
    "pre_read_code",
    "pre_mcp_tool_use",
    "post_read_code",
  ];
  let changed = false;

  for (const evName of targetEvents) {
    const list = Array.isArray(hooksObj[evName]) ? [...(hooksObj[evName] as unknown[])] : [];
    const alreadyPresent = list.some((entry) => isObject(entry) && isCanaryWireHookCommand(entry["command"]));
    if (!alreadyPresent) {
      list.push({ command: cmd, show_output: evName.startsWith("pre_") });
      hooksObj[evName] = list;
      changed = true;
    }
  }

  if (!changed) {
    return { client: "Windsurf", path: shown, status: "unchanged", events: targetEvents };
  }

  root["hooks"] = hooksObj;
  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existed && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  } else if (existed && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    client: "Windsurf",
    path: shown,
    status: existed ? "updated" : "installed",
    events: targetEvents,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function removeWindsurfHooksFile(
  filePath: string,
  opts: { dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  if (!existsSync(filePath)) {
    return { client: "Windsurf", path: shown, status: "not-installed", events: [] };
  }
  let root: Record<string, unknown>;
  try {
    const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
    if (!isObject(parsed) || !isObject(parsed["hooks"])) {
      return { client: "Windsurf", path: shown, status: "not-installed", events: [] };
    }
    root = parsed;
  } catch {
    return { client: "Windsurf", path: shown, status: "not-installed", events: [] };
  }

  const hooksObj = { ...(root["hooks"] as Record<string, unknown>) };
  const removedEvents: string[] = [];

  for (const evName of [
    "pre_run_command",
    "pre_write_code",
    "pre_read_code",
    "pre_mcp_tool_use",
    "post_run_command",
    "post_write_code",
    "post_read_code",
    "post_mcp_tool_use",
  ]) {
    const list = hooksObj[evName];
    if (!Array.isArray(list)) continue;
    const filtered = list.filter((entry) => !(isObject(entry) && isCanaryWireHookCommand(entry["command"])));
    if (filtered.length !== list.length) {
      removedEvents.push(evName);
      if (filtered.length === 0) delete hooksObj[evName];
      else hooksObj[evName] = filtered;
    }
  }

  if (removedEvents.length === 0) {
    return { client: "Windsurf", path: shown, status: "not-installed", events: [] };
  }

  if (Object.keys(hooksObj).length === 0) delete root["hooks"];
  else root["hooks"] = hooksObj;

  if (!opts.dryRun) {
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  }
  return { client: "Windsurf", path: shown, status: "removed", events: removedEvents };
}

function installAntigravityHooksFile(
  filePath: string,
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  const cmd = buildAgentHookCommand("antigravity", opts.mode, opts.launcher);
  let root: Record<string, unknown> = {};
  const existed = existsSync(filePath);
  if (existed) {
    try {
      const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
      if (isObject(parsed)) root = parsed;
    } catch {
      return { client: "Antigravity", path: shown, status: "unchanged", events: [] };
    }
  }

  const targetEvents = ["PreToolUse", "PostToolUse"];
  const namedKey = "canarywire-guard";
  const existingEntry = isObject(root[namedKey]) ? { ...(root[namedKey] as Record<string, unknown>) } : {};
  let changed = false;

  for (const evName of targetEvents) {
    const existingList = Array.isArray(existingEntry[evName]) ? [...(existingEntry[evName] as unknown[])] : [];
    const alreadyPresent = existingList.some((group) => {
      if (!isObject(group)) return false;
      const inner = Array.isArray(group["hooks"]) ? group["hooks"] : [];
      return inner.some((h) => isObject(h) && isCanaryWireHookCommand(h["command"]));
    });
    if (!alreadyPresent) {
      existingList.push({
        matcher: "*",
        hooks: [{ type: "command", command: cmd }],
      });
      existingEntry[evName] = existingList;
      changed = true;
    }
  }

  if (!changed) {
    return { client: "Antigravity", path: shown, status: "unchanged", events: targetEvents };
  }

  root[namedKey] = existingEntry;
  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existed && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  } else if (existed && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    client: "Antigravity",
    path: shown,
    status: existed ? "updated" : "installed",
    events: targetEvents,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function removeAntigravityHooksFile(
  filePath: string,
  opts: { dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  if (!existsSync(filePath)) {
    return { client: "Antigravity", path: shown, status: "not-installed", events: [] };
  }
  let root: Record<string, unknown>;
  try {
    const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
    if (!isObject(parsed)) {
      return { client: "Antigravity", path: shown, status: "not-installed", events: [] };
    }
    root = { ...parsed };
  } catch {
    return { client: "Antigravity", path: shown, status: "not-installed", events: [] };
  }

  const removedEvents = new Set<string>();
  let changed = false;

  for (const [hookKey, spec] of Object.entries(root)) {
    if (!isObject(spec)) continue;
    const nextSpec = { ...spec };
    let specChanged = false;
    for (const evName of ["PreToolUse", "PostToolUse"]) {
      const list = nextSpec[evName];
      if (!Array.isArray(list)) continue;
      let eventChanged = false;
      const filtered = list.filter((group) => {
        if (!isObject(group) || !Array.isArray(group["hooks"])) return true;
        const inner = group["hooks"].filter((h) => !(isObject(h) && isCanaryWireHookCommand(h["command"])));
        if (inner.length !== group["hooks"].length) {
          eventChanged = true;
          if (inner.length === 0) return false;
          group["hooks"] = inner;
        }
        return true;
      });
      if (eventChanged || filtered.length !== list.length) {
        removedEvents.add(evName);
        specChanged = true;
        if (filtered.length === 0) delete nextSpec[evName];
        else nextSpec[evName] = filtered;
      }
    }
    if (specChanged) {
      changed = true;
      const remainingKeys = Object.keys(nextSpec).filter((k) => k !== "enabled");
      if (hookKey === "canarywire-guard" && remainingKeys.length === 0) {
        delete root[hookKey];
      } else {
        root[hookKey] = nextSpec;
      }
    }
  }

  if (!changed) {
    return { client: "Antigravity", path: shown, status: "not-installed", events: [] };
  }

  if (!opts.dryRun) {
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  }
  return { client: "Antigravity", path: shown, status: "removed", events: [...removedEvents] };
}

const CODEX_HOOK_TRUST_NOTE =
  "Run `/hooks` inside Codex CLI once to review & trust hooks.json (ensure `[features] hooks = true` in config.toml)";

function installCodexHooksFile(
  filePath: string,
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  const cmd = buildAgentHookCommand("codex", opts.mode, opts.launcher);
  let root: Record<string, unknown> = {};
  const existed = existsSync(filePath);
  if (existed) {
    try {
      const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
      if (isObject(parsed)) root = parsed;
    } catch {
      return { client: "Codex", path: shown, status: "unchanged", events: [] };
    }
  }

  const hooksObj: Record<string, unknown> = isObject(root["hooks"]) ? { ...root["hooks"] } : {};
  const targetEvents = ["PreToolUse", "PostToolUse"];
  let changed = false;

  for (const evName of targetEvents) {
    const existingList = Array.isArray(hooksObj[evName]) ? [...(hooksObj[evName] as unknown[])] : [];
    const alreadyPresent = existingList.some((entry) => {
      if (!isObject(entry)) return false;
      if (isCanaryWireHookCommand(entry["command"])) return true;
      const inner = Array.isArray(entry["hooks"]) ? entry["hooks"] : [];
      return inner.some((h) => isObject(h) && isCanaryWireHookCommand(h["command"]));
    });
    if (!alreadyPresent) {
      existingList.push({
        matcher: "*",
        hooks: [{ type: "command", command: cmd }],
      });
      hooksObj[evName] = existingList;
      changed = true;
    }
  }

  if (!changed) {
    return {
      client: "Codex",
      path: shown,
      status: "unchanged",
      events: targetEvents,
    };
  }

  root["hooks"] = hooksObj;
  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    mkdirSync(dirname(filePath), { recursive: true });
    if (existed && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  } else if (existed && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    client: "Codex",
    path: shown,
    status: existed ? "updated" : "installed",
    events: targetEvents,
    note: CODEX_HOOK_TRUST_NOTE,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function removeCodexHooksFile(
  filePath: string,
  opts: { dryRun: boolean; display: (p: string) => string },
): AgentHookRecord {
  const shown = opts.display(filePath);
  if (!existsSync(filePath)) {
    return { client: "Codex", path: shown, status: "not-installed", events: [] };
  }
  let root: Record<string, unknown>;
  try {
    const parsed = parseJsonc(readTextFile(filePath, 4 * 1024 * 1024) ?? "{}");
    if (!isObject(parsed) || !isObject(parsed["hooks"])) {
      return { client: "Codex", path: shown, status: "not-installed", events: [] };
    }
    root = parsed;
  } catch {
    return { client: "Codex", path: shown, status: "not-installed", events: [] };
  }

  const hooksObj = { ...(root["hooks"] as Record<string, unknown>) };
  const removedEvents: string[] = [];

  for (const evName of ["PreToolUse", "PostToolUse", "UserPromptSubmit"]) {
    const list = hooksObj[evName];
    if (!Array.isArray(list)) continue;
    let eventChanged = false;
    const filtered = list.filter((entry) => {
      if (!isObject(entry)) return true;
      if (isCanaryWireHookCommand(entry["command"])) {
        eventChanged = true;
        return false;
      }
      if (Array.isArray(entry["hooks"])) {
        const inner = entry["hooks"].filter((h) => !(isObject(h) && isCanaryWireHookCommand(h["command"])));
        if (inner.length !== entry["hooks"].length) {
          eventChanged = true;
          if (inner.length === 0) return false;
          entry["hooks"] = inner;
        }
      }
      return true;
    });
    if (eventChanged || filtered.length !== list.length) {
      removedEvents.push(evName);
      if (filtered.length === 0) delete hooksObj[evName];
      else hooksObj[evName] = filtered;
    }
  }

  if (removedEvents.length === 0) {
    return { client: "Codex", path: shown, status: "not-installed", events: [] };
  }

  if (Object.keys(hooksObj).length === 0) delete root["hooks"];
  else root["hooks"] = hooksObj;

  if (!opts.dryRun) {
    writeFileSync(filePath, JSON.stringify(root, null, 2) + "\n", "utf8");
  }
  return { client: "Codex", path: shown, status: "removed", events: removedEvents };
}

function resolveTargetHookClients(opts: {
  targetDir: string;
  home: string;
  env: NodeJS.ProcessEnv;
  global: boolean;
  hookClients?: HookConcreteClient[] | "all";
}): HookConcreteClient[] {
  if (opts.hookClients === "all") {
    return [...HOOK_CONCRETE_CLIENTS];
  }
  if (Array.isArray(opts.hookClients) && opts.hookClients.length > 0) {
    return [...new Set(opts.hookClients)];
  }
  // Default smart detection: always include Claude Code & Cursor, plus any detected Gemini CLI / Windsurf / Antigravity / Codex workspace or global folder
  const selected = new Set<HookConcreteClient>(["claude", "cursor"]);
  if (existsSync(join(opts.targetDir, ".gemini")) || (opts.global && existsSync(join(opts.home, ".gemini")))) {
    selected.add("gemini");
  }
  if (
    existsSync(join(opts.targetDir, ".windsurf")) ||
    (opts.global && existsSync(join(opts.home, ".codeium", "windsurf")))
  ) {
    selected.add("windsurf");
  }
  if (
    existsSync(join(opts.targetDir, ".agents")) ||
    existsSync(join(opts.targetDir, ".agent")) ||
    (opts.global && existsSync(join(opts.home, ".gemini", "config")))
  ) {
    selected.add("antigravity");
  }
  const codexHomeDir = resolveCodexHome({ home: opts.home, env: opts.env });
  if (existsSync(join(opts.targetDir, ".codex")) || (opts.global && existsSync(codexHomeDir))) {
    selected.add("codex");
  }
  return [...selected];
}

function hasInstalledAgentHooks(filePath: string): boolean {
  if (!existsSync(filePath)) return false;
  try {
    const raw = readTextFile(filePath, 2 * 1024 * 1024);
    if (!raw) return false;
    return isCanaryWireHookCommand(raw);
  } catch {
    return false;
  }
}

function getRemoteUrlField(entry: Record<string, unknown>): { key: string; url: string } | undefined {
  for (const key of ["url", "serverUrl", "httpUrl"]) {
    const v = entry[key];
    if (typeof v === "string" && /^https?:\/\//i.test(v.trim())) {
      return { key, url: v.trim() };
    }
  }
  return undefined;
}

type TomlServerMutation =
  | { kind: "stdio"; command: string; args: string[]; removeEmptyArgsOnUnwrap: boolean }
  | { kind: "remote"; urlKey: string; newUrl: string };

/**
 * Surgically rewrite `[mcp_servers.<name>]` entries inside a Codex `config.toml`
 * file while preserving all comments, blank lines, `[features]`, `[profiles.*]`,
 * and `[mcp_servers.<name>.env]` sub-tables byte-for-byte.
 */
function applyTomlServerMutations(
  rawText: string,
  mutations: Map<string, TomlServerMutation>,
): { updatedText: string; appliedNames: string[] } {
  const eol = rawText.includes("\r\n") ? "\r\n" : "\n";
  const hasTrailingNewline = /\r?\n$/.test(rawText);
  const srcLines = rawText.replace(/\r?\n$/, "").split(/\r?\n/);

  interface SectionSpan {
    serverName?: string;
    startLine: number;
    endLine: number; // exclusive
  }

  const sections: SectionSpan[] = [];
  let curStart = 0;
  let curServer: string | undefined;

  for (let i = 0; i < srcLines.length; i++) {
    const stripped = stripTomlComment(srcLines[i]!).trim();
    const headerMatch = stripped.match(/^\[\[?\s*([^\]]+?)\s*\]\]?$/);
    if (headerMatch) {
      if (i > curStart || curServer !== undefined) {
        sections.push({ serverName: curServer, startLine: curStart, endLine: i });
      }
      curStart = i;
      const parts = splitTomlDotted(headerMatch[1]!);
      if (parts.length === 2 && (parts[0] === "mcp_servers" || parts[0] === "mcpServers")) {
        curServer = parts[1];
      } else {
        curServer = undefined;
      }
    }
  }
  sections.push({ serverName: curServer, startLine: curStart, endLine: srcLines.length });

  const outLines: string[] = [];
  const applied = new Set<string>();

  for (const sec of sections) {
    const mut = sec.serverName ? mutations.get(sec.serverName) : undefined;
    if (!mut) {
      for (let i = sec.startLine; i < sec.endLine; i++) outLines.push(srcLines[i]!);
      continue;
    }

    // Header line of `[mcp_servers.<name>]`
    outLines.push(srcLines[sec.startLine]!);

    // Scan key spans inside this table section
    const bodyLines: string[] = [];
    let sawCommand = false;
    let sawArgs = false;
    let sawUrl = false;
    let commandInsertIdx = -1;
    let commandIndent = "";

    for (let i = sec.startLine + 1; i < sec.endLine; i++) {
      const rawLine = srcLines[i]!;
      const stripped = stripTomlComment(rawLine).trim();
      const eq = stripped.indexOf("=");
      if (eq < 0) {
        bodyLines.push(rawLine);
        continue;
      }

      const keyParts = splitTomlDotted(stripped.slice(0, eq).trim());
      const indentMatch = rawLine.match(/^(\s*)/);
      const indent = indentMatch?.[1] ?? "";

      // Consume full multi-line array / inline-table value span
      let valAcc = stripped.slice(eq + 1).trim();
      const spanLines = [rawLine];
      while (tomlBracketBalance(valAcc) > 0 && i + 1 < sec.endLine) {
        i++;
        spanLines.push(srcLines[i]!);
        valAcc += " " + stripTomlComment(srcLines[i]!).trim();
      }

      if (mut.kind === "stdio" && keyParts.length === 1 && keyParts[0] === "command") {
        sawCommand = true;
        commandIndent = indent;
        bodyLines.push(`${indent}command = ${formatTomlString(mut.command)}`);
        commandInsertIdx = bodyLines.length;
        applied.add(sec.serverName!);
        continue;
      }

      if (mut.kind === "stdio" && keyParts.length === 1 && keyParts[0] === "args") {
        sawArgs = true;
        if (mut.removeEmptyArgsOnUnwrap && mut.args.length === 0) {
          // Drop injected empty args line to restore clean command-only TOML block
        } else {
          bodyLines.push(`${indent}args = ${formatTomlStringArray(mut.args)}`);
        }
        applied.add(sec.serverName!);
        continue;
      }

      if (mut.kind === "remote" && keyParts.length === 1 && keyParts[0] === mut.urlKey) {
        sawUrl = true;
        bodyLines.push(`${indent}${mut.urlKey} = ${formatTomlString(mut.newUrl)}`);
        applied.add(sec.serverName!);
        continue;
      }

      bodyLines.push(...spanLines);
    }

    if (mut.kind === "stdio" && sawCommand && !sawArgs && !(mut.removeEmptyArgsOnUnwrap && mut.args.length === 0)) {
      const insertAt = commandInsertIdx >= 0 ? commandInsertIdx : bodyLines.length;
      bodyLines.splice(insertAt, 0, `${commandIndent}args = ${formatTomlStringArray(mut.args)}`);
    }

    if (mut.kind === "remote" && !sawUrl) {
      // Unchanged if url was defined via unsupported top-level dotted syntax
    }

    outLines.push(...bodyLines);
  }

  const updatedText = outLines.join(eol) + (hasTrailingNewline ? eol : "");
  return { updatedText, appliedNames: [...applied] };
}

function transformTomlConfigFile(
  filePath: string,
  client: string,
  direction: "wrap" | "unwrap",
  opts: {
    mode: WrapMode;
    launcher: WrapLauncher;
    isolate?: boolean;
    proxyRemote?: boolean;
    daemonPort?: number;
    routesPath?: string;
    dryRun: boolean;
    display: (p: string) => string;
    remoteRouteResults?: RemoteRouteActionRecord[];
  },
): ConfigTransformRecord {
  const shownPath = opts.display(filePath);
  const rawText = readTextFile(filePath, 8 * 1024 * 1024);
  if (rawText === undefined || rawText.trim() === "") {
    return {
      path: shownPath,
      client,
      action: "skipped",
      serversChanged: [],
      alreadyWrapped: 0,
      skippedReason: "empty or unreadable config",
    };
  }

  let parsed: Record<string, unknown>;
  try {
    parsed = parseToml(rawText) as Record<string, unknown>;
  } catch (e) {
    return {
      path: shownPath,
      client,
      action: "skipped",
      serversChanged: [],
      alreadyWrapped: 0,
      skippedReason: `TOML parse error: ${(e as Error).message}`,
    };
  }

  const containers: Record<string, unknown>[] = [];
  if (isObject(parsed["mcp_servers"])) containers.push(parsed["mcp_servers"]);
  if (isObject(parsed["mcpServers"])) containers.push(parsed["mcpServers"]);

  if (containers.length === 0) {
    return {
      path: shownPath,
      client,
      action: "unchanged",
      serversChanged: [],
      alreadyWrapped: 0,
    };
  }

  const mutations = new Map<string, TomlServerMutation>();
  const pendingRoutes: Array<
    | { op: "upsert"; slug: string; upstreamUrl: string; headers?: Record<string, string>; serverName: string; localUrl: string }
    | { op: "remove"; slug: string; upstreamUrl: string; serverName: string; localUrl: string }
  > = [];
  let alreadyWrapped = 0;
  const routesPath = opts.routesPath ?? defaultRoutesPath();
  const daemonPort = opts.daemonPort ?? 8788;
  const existingRoutes = loadRoutesFile(routesPath);
  const routeBySlug = new Map(existingRoutes.map((r) => [r.slug, r]));

  for (const container of containers) {
    for (const [name, entry] of Object.entries(container)) {
      if (!isObject(entry)) continue;
      if (entry["disabled"] === true || entry["enabled"] === false) continue;
      const command = typeof entry["command"] === "string" ? entry["command"] : undefined;

      if (!command) {
        const remoteField = getRemoteUrlField(entry);
        if (!remoteField) continue;

        if (direction === "wrap" && opts.proxyRemote) {
          const alreadyProxied = remoteField.url.match(DAEMON_ROUTE_URL_RE);
          if (alreadyProxied) {
            alreadyWrapped += 1;
            opts.remoteRouteResults?.push({
              slug: alreadyProxied[1]!,
              serverName: name,
              configPath: shownPath,
              upstreamUrl: routeBySlug.get(alreadyProxied[1]!)?.upstreamUrl ?? remoteField.url,
              localUrl: remoteField.url,
              action: "unchanged",
            });
            continue;
          }
          // Avoid silently dropping Codex env-based auth fields during --proxy-remote rewrite
          if (entry["bearer_token_env_var"] !== undefined || entry["env_http_headers"] !== undefined) {
            opts.remoteRouteResults?.push({
              slug: sanitizeRouteSlug(name),
              serverName: name,
              configPath: shownPath,
              upstreamUrl: remoteField.url,
              localUrl: remoteField.url,
              action: "unchanged",
            });
            continue;
          }
          const slug = sanitizeRouteSlug(name);
          const localUrl = `http://127.0.0.1:${daemonPort}/mcp/${slug}`;
          const rawHeaders = isObject(entry["headers"])
            ? entry["headers"]
            : isObject(entry["http_headers"])
              ? entry["http_headers"]
              : undefined;
          const headers = rawHeaders
            ? Object.fromEntries(
                Object.entries(rawHeaders).filter((kv): kv is [string, string] => typeof kv[1] === "string"),
              )
            : undefined;
          mutations.set(name, { kind: "remote", urlKey: remoteField.key, newUrl: localUrl });
          pendingRoutes.push({ op: "upsert", slug, upstreamUrl: remoteField.url, headers, serverName: name, localUrl });
        } else if (direction === "unwrap") {
          const proxiedMatch = remoteField.url.match(DAEMON_ROUTE_URL_RE);
          if (!proxiedMatch) continue;
          const slug = sanitizeRouteSlug(proxiedMatch[1]!);
          const routeRec = routeBySlug.get(slug);
          if (!routeRec) continue;
          mutations.set(name, { kind: "remote", urlKey: remoteField.key, newUrl: routeRec.upstreamUrl });
          pendingRoutes.push({
            op: "remove",
            slug,
            upstreamUrl: routeRec.upstreamUrl,
            serverName: name,
            localUrl: remoteField.url,
          });
        }
        continue;
      }

      const args = Array.isArray(entry["args"]) ? entry["args"].filter((a): a is string => typeof a === "string") : [];
      if (direction === "wrap") {
        if (isWrappedStdioEntry(command, args)) {
          alreadyWrapped += 1;
          continue;
        }
        const wrapped = wrapStdioEntry(command, args, {
          mode: opts.mode,
          launcher: opts.launcher,
          isolate: opts.isolate,
        });
        mutations.set(name, {
          kind: "stdio",
          command: wrapped.command,
          args: wrapped.args,
          removeEmptyArgsOnUnwrap: false,
        });
      } else {
        const unwrapped = unwrapStdioEntry(command, args);
        if (!unwrapped) continue;
        mutations.set(name, {
          kind: "stdio",
          command: unwrapped.command,
          args: unwrapped.args,
          removeEmptyArgsOnUnwrap: unwrapped.args.length === 0,
        });
      }
    }
  }

  if (mutations.size === 0) {
    return {
      path: shownPath,
      client,
      action: "unchanged",
      serversChanged: [],
      alreadyWrapped,
    };
  }

  const { updatedText, appliedNames } = applyTomlServerMutations(rawText, mutations);
  if (appliedNames.length === 0) {
    return {
      path: shownPath,
      client,
      action: "unchanged",
      serversChanged: [],
      alreadyWrapped,
    };
  }

  // Validate rewritten TOML parses cleanly before committing to disk
  try {
    parseToml(updatedText);
  } catch (e) {
    return {
      path: shownPath,
      client,
      action: "skipped",
      serversChanged: [],
      alreadyWrapped,
      skippedReason: `TOML rewrite validation failed: ${(e as Error).message}`,
    };
  }

  const appliedSet = new Set(appliedNames);
  for (const pr of pendingRoutes) {
    if (!appliedSet.has(pr.serverName)) continue;
    if (pr.op === "upsert") {
      if (!opts.dryRun) {
        upsertRoute(
          {
            slug: pr.slug,
            upstreamUrl: pr.upstreamUrl,
            ...(pr.headers && Object.keys(pr.headers).length > 0 ? { headers: pr.headers } : {}),
            mode: opts.mode,
            client,
            sourceConfig: filePath,
          },
          routesPath,
        );
      }
      opts.remoteRouteResults?.push({
        slug: pr.slug,
        serverName: pr.serverName,
        configPath: shownPath,
        upstreamUrl: pr.upstreamUrl,
        localUrl: pr.localUrl,
        action: "proxied",
      });
    } else {
      if (!opts.dryRun) {
        removeRoute(pr.slug, routesPath);
      }
      opts.remoteRouteResults?.push({
        slug: pr.slug,
        serverName: pr.serverName,
        configPath: shownPath,
        upstreamUrl: pr.upstreamUrl,
        localUrl: pr.localUrl,
        action: "restored",
      });
    }
  }

  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;
  if (!opts.dryRun) {
    if (direction === "wrap" && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, updatedText, "utf8");
  } else if (direction === "wrap" && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    path: shownPath,
    client,
    action: direction === "wrap" ? "wrapped" : "unwrapped",
    serversChanged: appliedNames,
    alreadyWrapped,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function transformConfigFile(
  filePath: string,
  client: string,
  direction: "wrap" | "unwrap",
  opts: {
    mode: WrapMode;
    launcher: WrapLauncher;
    isolate?: boolean;
    proxyRemote?: boolean;
    daemonPort?: number;
    routesPath?: string;
    dryRun: boolean;
    display: (p: string) => string;
    remoteRouteResults?: RemoteRouteActionRecord[];
  },
): ConfigTransformRecord {
  const shownPath = opts.display(filePath);
  const ext = extname(filePath).toLowerCase();
  if (ext === ".toml") {
    return transformTomlConfigFile(filePath, client, direction, opts);
  }
  if (ext !== ".json" && ext !== ".jsonc") {
    return {
      path: shownPath,
      client,
      action: "skipped",
      serversChanged: [],
      alreadyWrapped: 0,
      skippedReason: `non-JSON config (${ext || "unknown"}) is not auto-rewritten`,
    };
  }

  const rawText = readTextFile(filePath, 8 * 1024 * 1024);
  if (rawText === undefined || rawText.trim() === "") {
    return {
      path: shownPath,
      client,
      action: "skipped",
      serversChanged: [],
      alreadyWrapped: 0,
      skippedReason: "empty or unreadable config",
    };
  }

  let parsed: unknown;
  try {
    parsed = parseJsonc(rawText);
  } catch (e) {
    return {
      path: shownPath,
      client,
      action: "skipped",
      serversChanged: [],
      alreadyWrapped: 0,
      skippedReason: `JSON parse error: ${(e as Error).message}`,
    };
  }

  if (!isObject(parsed)) {
    return {
      path: shownPath,
      client,
      action: "unchanged",
      serversChanged: [],
      alreadyWrapped: 0,
    };
  }

  const containers = collectServerContainers(parsed);
  const changed: string[] = [];
  const pendingRoutes: Array<
    | {
        op: "upsert";
        slug: string;
        upstreamUrl: string;
        headers?: Record<string, string>;
        serverName: string;
        localUrl: string;
      }
    | {
        op: "remove";
        slug: string;
        upstreamUrl: string;
        serverName: string;
        localUrl: string;
      }
  > = [];
  let alreadyWrapped = 0;
  const routesPath = opts.routesPath ?? defaultRoutesPath();
  const daemonPort = opts.daemonPort ?? 8788;
  const existingRoutes = loadRoutesFile(routesPath);
  const routeBySlug = new Map(existingRoutes.map((r) => [r.slug, r]));

  for (const container of containers) {
    for (const [name, entry] of Object.entries(container)) {
      if (!isObject(entry)) continue;
      if (entry["disabled"] === true || entry["enabled"] === false) continue;
      const command = typeof entry["command"] === "string" ? entry["command"] : undefined;

      if (!command) {
        // Remote URL-only MCP server: optionally proxy through daemon `/mcp/<slug>` or restore on unwrap
        const remoteField = getRemoteUrlField(entry);
        if (!remoteField) continue;

        if (direction === "wrap" && opts.proxyRemote) {
          const alreadyProxied = remoteField.url.match(DAEMON_ROUTE_URL_RE);
          if (alreadyProxied) {
            alreadyWrapped += 1;
            opts.remoteRouteResults?.push({
              slug: alreadyProxied[1]!,
              serverName: name,
              configPath: shownPath,
              upstreamUrl: routeBySlug.get(alreadyProxied[1]!)?.upstreamUrl ?? remoteField.url,
              localUrl: remoteField.url,
              action: "unchanged",
            });
            continue;
          }
          // Avoid silently dropping Codex env-based auth fields during --proxy-remote rewrite
          if (entry["bearer_token_env_var"] !== undefined || entry["env_http_headers"] !== undefined) {
            opts.remoteRouteResults?.push({
              slug: sanitizeRouteSlug(name),
              serverName: name,
              configPath: shownPath,
              upstreamUrl: remoteField.url,
              localUrl: remoteField.url,
              action: "unchanged",
            });
            continue;
          }
          const slug = sanitizeRouteSlug(name);
          const localUrl = `http://127.0.0.1:${daemonPort}/mcp/${slug}`;
          const headers = isObject(entry["headers"])
            ? Object.fromEntries(
                Object.entries(entry["headers"]).filter((kv): kv is [string, string] => typeof kv[1] === "string"),
              )
            : undefined;
          pendingRoutes.push({
            op: "upsert",
            slug,
            upstreamUrl: remoteField.url,
            headers,
            serverName: name,
            localUrl,
          });
          entry[remoteField.key] = localUrl;
          changed.push(name);
          opts.remoteRouteResults?.push({
            slug,
            serverName: name,
            configPath: shownPath,
            upstreamUrl: remoteField.url,
            localUrl,
            action: "proxied",
          });
        } else if (direction === "unwrap") {
          const proxiedMatch = remoteField.url.match(DAEMON_ROUTE_URL_RE);
          if (!proxiedMatch) continue;
          const slug = sanitizeRouteSlug(proxiedMatch[1]!);
          const routeRec = routeBySlug.get(slug);
          if (!routeRec) continue;
          entry[remoteField.key] = routeRec.upstreamUrl;
          changed.push(name);
          pendingRoutes.push({
            op: "remove",
            slug,
            upstreamUrl: routeRec.upstreamUrl,
            serverName: name,
            localUrl: remoteField.url,
          });
          opts.remoteRouteResults?.push({
            slug,
            serverName: name,
            configPath: shownPath,
            upstreamUrl: routeRec.upstreamUrl,
            localUrl: remoteField.url,
            action: "restored",
          });
        }
        continue;
      }

      const args = Array.isArray(entry["args"]) ? entry["args"].filter((a): a is string => typeof a === "string") : [];

      if (direction === "wrap") {
        if (isWrappedStdioEntry(command, args)) {
          alreadyWrapped += 1;
          continue;
        }
        const wrapped = wrapStdioEntry(command, args, {
          mode: opts.mode,
          launcher: opts.launcher,
          isolate: opts.isolate,
        });
        entry["command"] = wrapped.command;
        entry["args"] = wrapped.args;
        changed.push(name);
      } else {
        const unwrapped = unwrapStdioEntry(command, args);
        if (!unwrapped) continue;
        entry["command"] = unwrapped.command;
        entry["args"] = unwrapped.args;
        changed.push(name);
      }
    }
  }

  if (changed.length === 0) {
    return {
      path: shownPath,
      client,
      action: "unchanged",
      serversChanged: [],
      alreadyWrapped,
    };
  }

  const backupFile = `${filePath}.canarywire.bak`;
  let backupShown: string | undefined;

  if (!opts.dryRun) {
    if (direction === "wrap" && !existsSync(backupFile)) {
      copyFileSync(filePath, backupFile);
      backupShown = opts.display(backupFile);
    }
    writeFileSync(filePath, JSON.stringify(parsed, null, 2) + "\n", "utf8");
    for (const pr of pendingRoutes) {
      if (pr.op === "upsert") {
        upsertRoute(
          {
            slug: pr.slug,
            upstreamUrl: pr.upstreamUrl,
            ...(pr.headers && Object.keys(pr.headers).length > 0 ? { headers: pr.headers } : {}),
            mode: opts.mode,
            client,
            sourceConfig: filePath,
          },
          routesPath,
        );
      } else {
        removeRoute(pr.slug, routesPath);
      }
    }
  } else if (direction === "wrap" && !existsSync(backupFile)) {
    backupShown = opts.display(backupFile);
  }

  return {
    path: shownPath,
    client,
    action: direction === "wrap" ? "wrapped" : "unwrapped",
    serversChanged: changed,
    alreadyWrapped,
    ...(backupShown ? { backupPath: backupShown } : {}),
  };
}

function collectTargetConfigs(opts: {
  target?: string;
  cwd: string;
  home: string;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  global: boolean;
}): { client: string; path: string }[] {
  const seen = new Set<string>();
  const out: { client: string; path: string }[] = [];
  const add = (client: string, p: string): void => {
    const key = resolve(p).toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ client, path: resolve(p) });
  };

  if (opts.target) {
    const absTarget = resolve(opts.cwd, opts.target);
    const disc = discoverTarget(absTarget);
    for (const c of disc.configs) add(c.client, c.path);
    for (const c of discoverProjectConfigs(absTarget)) add(c.client, c.path);
    return out;
  }

  for (const c of discoverProjectConfigs(opts.cwd)) add(c.client, c.path);

  if (opts.global) {
    const machine = discoverMachine({
      home: opts.home,
      cwd: opts.cwd,
      platform: opts.platform,
      env: opts.env,
    });
    for (const c of machine.configs) add(c.client, c.path);
  }
  return out;
}

export function runInit(options: InitOptions = {}): InitReport {
  const cwd = options.cwd ?? process.cwd();
  const home = options.home ?? homedir();
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const display = makeDisplay(home, options.redact ?? true);
  const dryRun = Boolean(options.dryRun);
  const wrapMode: WrapMode = options.mode ?? "block";
  const launcher: WrapLauncher = options.launcher ?? "canarywire";
  const failOn: Severity = options.failOn ?? "high";

  const targetDir = options.target ? resolve(cwd, options.target) : cwd;
  const configs: ConfigTransformRecord[] = [];
  const remoteRoutes: RemoteRouteActionRecord[] = [];
  const agentHooks: AgentHookRecord[] = [];

  if (!options.hookOnly) {
    const targets = collectTargetConfigs({
      target: options.target,
      cwd,
      home,
      platform,
      env,
      global: Boolean(options.global),
    });
    for (const cfg of targets) {
      configs.push(
        transformConfigFile(cfg.path, cfg.client, "wrap", {
          mode: wrapMode,
          launcher,
          isolate: options.isolate,
          proxyRemote: options.proxyRemote,
          daemonPort: options.daemonPort,
          routesPath: options.routesPath,
          dryRun,
          display,
          remoteRouteResults: remoteRoutes,
        }),
      );
    }
  }

  if (options.hooks) {
    const selectedClients = resolveTargetHookClients({
      targetDir,
      home,
      env,
      global: Boolean(options.global),
      hookClients: options.hookClients,
    });
    const codexHomeDir = resolveCodexHome({ home, env });
    const hookOpts = { mode: wrapMode, launcher, dryRun, display };
    for (const cl of selectedClients) {
      if (cl === "claude") {
        agentHooks.push(installClaudeHooksFile(join(targetDir, ".claude", "settings.json"), hookOpts));
        if (options.global) {
          agentHooks.push(installClaudeHooksFile(join(home, ".claude", "settings.json"), hookOpts));
        }
      } else if (cl === "cursor") {
        agentHooks.push(installCursorHooksFile(join(targetDir, ".cursor", "hooks.json"), hookOpts));
        if (options.global) {
          agentHooks.push(installCursorHooksFile(join(home, ".cursor", "hooks.json"), hookOpts));
        }
      } else if (cl === "gemini") {
        agentHooks.push(installGeminiHooksFile(join(targetDir, ".gemini", "settings.json"), hookOpts));
        if (options.global) {
          agentHooks.push(installGeminiHooksFile(join(home, ".gemini", "settings.json"), hookOpts));
        }
      } else if (cl === "windsurf") {
        agentHooks.push(installWindsurfHooksFile(join(targetDir, ".windsurf", "hooks.json"), hookOpts));
        if (options.global) {
          agentHooks.push(
            installWindsurfHooksFile(join(home, ".codeium", "windsurf", "hooks.json"), hookOpts),
          );
        }
      } else if (cl === "antigravity") {
        const agyDir = existsSync(join(targetDir, ".agent")) && !existsSync(join(targetDir, ".agents"))
          ? ".agent"
          : ".agents";
        agentHooks.push(installAntigravityHooksFile(join(targetDir, agyDir, "hooks.json"), hookOpts));
        if (options.global) {
          agentHooks.push(
            installAntigravityHooksFile(join(home, ".gemini", "config", "hooks.json"), hookOpts),
          );
        }
      } else if (cl === "codex") {
        agentHooks.push(installCodexHooksFile(join(targetDir, ".codex", "hooks.json"), hookOpts));
        if (options.global) {
          agentHooks.push(installCodexHooksFile(join(codexHomeDir, "hooks.json"), hookOpts));
        }
      }
    }
  }

  const hook: HookActionRecord = options.wrapOnly
    ? { status: "skipped", reason: "--wrap-only specified" }
    : installPreCommitHook(targetDir, failOn, dryRun, display);

  let policyCreated: string | undefined;
  let policyMigrated: string | undefined;
  let judgeConfigured: InitReport["judgeConfigured"] | undefined;
  let baselineCreated: { path: string; entries: number } | undefined;

  if (options.baseline) {
    const rcPath = resolve(targetDir, DEFAULT_CONFIG_FILENAME);
    const baselinePath = resolve(targetDir, DEFAULT_BASELINE_FILENAME);
    if (!existsSync(rcPath)) {
      const rcBody =
        JSON.stringify(
          {
            failOn,
            baseline: DEFAULT_BASELINE_FILENAME,
            suppressions: [],
          },
          null,
          2,
        ) + "\n";
      if (!dryRun) {
        writeFileSync(rcPath, rcBody, "utf8");
      }
      policyCreated = display(rcPath);
    }

    const scanReport = runScan({
      target: targetDir,
      cwd: targetDir,
      home,
      platform,
      env,
      noConfig: true,
      ignoreBaseline: true,
      redact: false,
    });
    const baseline = buildBaseline(scanReport.findings, {
      version: scanReport.version,
      baseDir: targetDir,
      home,
    });
    if (!dryRun) {
      writeBaselineFile(baselinePath, baseline);
    }
    baselineCreated = { path: display(baselinePath), entries: baseline.entries.length };
  }

  if (options.withJudge || options.migrate) {
    const rcPath = resolve(targetDir, DEFAULT_CONFIG_FILENAME);
    const preferred = options.judgeProbe?.preferred;
    const provider = preferred?.provider ?? "ollama";
    const endpoint =
      preferred?.endpoint ??
      (provider === "openai-local" ? DEFAULT_OPENAI_LOCAL_ENDPOINT : DEFAULT_OLLAMA_ENDPOINT);
    const model = preferred?.recommendedModel ?? DEFAULT_JUDGE_MODEL;

    const migRes = migrateConfigToPolicyV3(rcPath, {
      failOn,
      baseline: options.baseline ? DEFAULT_BASELINE_FILENAME : undefined,
      intentJudge: options.withJudge
        ? {
            enabled: true,
            provider,
            endpoint,
            model,
          }
        : undefined,
      dryRun,
    });
    if (migRes.created) {
      policyCreated = display(rcPath);
    } else if (migRes.migrated) {
      policyMigrated = display(rcPath);
    }
    const ij = migRes.config.intentJudge;
    if (ij) {
      judgeConfigured = {
        enabled: Boolean(ij.enabled),
        provider: ij.provider ?? provider,
        endpoint: ij.endpoint ?? endpoint,
        model: ij.model ?? model,
        ...(options.judgeProbe ? { reachable: Boolean(preferred?.reachable) } : {}),
      };
    }
  } else if (options.judgeProbe?.anyReachable && options.judgeProbe.preferred) {
    const p = options.judgeProbe.preferred;
    judgeConfigured = {
      enabled: false,
      provider: p.provider,
      endpoint: p.endpoint,
      model: p.recommendedModel ?? DEFAULT_JUDGE_MODEL,
      reachable: true,
    };
  }

  // Count machine-wide unwrapped stdio servers so users know if `--global` would protect more
  let machineUnwrappedCount = 0;
  if (!options.global) {
    const machine = discoverMachine({ home, cwd, platform, env });
    for (const s of machine.servers) {
      if (s.command && !isWrappedStdioEntry(s.command, s.args)) {
        machineUnwrappedCount += 1;
      }
    }
  }

  return {
    tool: "canarywire",
    version: packageVersion(),
    mode: "init",
    dryRun,
    wrapMode,
    launcher,
    configs,
    hook,
    ...(agentHooks.length > 0 ? { agentHooks } : {}),
    ...(remoteRoutes.length > 0 ? { remoteRoutes } : {}),
    ...(policyCreated ? { policyCreated } : {}),
    ...(policyMigrated ? { policyMigrated } : {}),
    ...(judgeConfigured ? { judgeConfigured } : {}),
    ...(baselineCreated ? { baselineCreated } : {}),
    machineUnwrappedCount,
  };
}

export function runUnwrap(options: UnwrapOptions = {}): UnwrapReport {
  const cwd = options.cwd ?? process.cwd();
  const home = options.home ?? homedir();
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const display = makeDisplay(home, options.redact ?? true);
  const dryRun = Boolean(options.dryRun);
  const targetDir = options.target ? resolve(cwd, options.target) : cwd;

  const targets = collectTargetConfigs({
    target: options.target,
    cwd,
    home,
    platform,
    env,
    global: Boolean(options.global),
  });

  const remoteRoutes: RemoteRouteActionRecord[] = [];
  const configs: ConfigTransformRecord[] = targets.map((cfg) =>
    transformConfigFile(cfg.path, cfg.client, "unwrap", {
      mode: "block",
      launcher: "canarywire",
      routesPath: options.routesPath,
      dryRun,
      display,
      remoteRouteResults: remoteRoutes,
    }),
  );

  const agentHooks: AgentHookRecord[] = [];
  if (!options.keepAgentHooks) {
    const codexHomeDir = resolveCodexHome({ home, env });
    const hookCandidates: Array<{ kind: HookConcreteClient; path: string }> = [
      { kind: "claude", path: join(targetDir, ".claude", "settings.json") },
      { kind: "cursor", path: join(targetDir, ".cursor", "hooks.json") },
      { kind: "gemini", path: join(targetDir, ".gemini", "settings.json") },
      { kind: "windsurf", path: join(targetDir, ".windsurf", "hooks.json") },
      { kind: "antigravity", path: join(targetDir, ".agents", "hooks.json") },
      { kind: "antigravity", path: join(targetDir, ".agent", "hooks.json") },
      { kind: "codex", path: join(targetDir, ".codex", "hooks.json") },
    ];
    if (options.global) {
      hookCandidates.push(
        { kind: "claude", path: join(home, ".claude", "settings.json") },
        { kind: "cursor", path: join(home, ".cursor", "hooks.json") },
        { kind: "gemini", path: join(home, ".gemini", "settings.json") },
        { kind: "windsurf", path: join(home, ".codeium", "windsurf", "hooks.json") },
        { kind: "antigravity", path: join(home, ".gemini", "config", "hooks.json") },
        { kind: "codex", path: join(codexHomeDir, "hooks.json") },
      );
    }
    const rmOpts = { dryRun, display };
    for (const c of hookCandidates) {
      const rec =
        c.kind === "claude"
          ? removeClaudeHooksFile(c.path, rmOpts)
          : c.kind === "cursor"
            ? removeCursorHooksFile(c.path, rmOpts)
            : c.kind === "gemini"
              ? removeGeminiHooksFile(c.path, rmOpts)
              : c.kind === "windsurf"
                ? removeWindsurfHooksFile(c.path, rmOpts)
                : c.kind === "antigravity"
                  ? removeAntigravityHooksFile(c.path, rmOpts)
                  : removeCodexHooksFile(c.path, rmOpts);
      if (rec.status === "removed") agentHooks.push(rec);
    }
  }

  const hook: HookActionRecord = options.keepHook
    ? { status: "skipped", reason: "--keep-hook specified" }
    : removePreCommitHook(targetDir, dryRun, display);

  return {
    tool: "canarywire",
    version: packageVersion(),
    mode: "unwrap",
    dryRun,
    configs,
    hook,
    ...(agentHooks.length > 0 ? { agentHooks } : {}),
    ...(remoteRoutes.length > 0 ? { remoteRoutes } : {}),
  };
}

export function runDoctor(options: DoctorOptions = {}): DoctorReport {
  const cwd = options.cwd ?? process.cwd();
  const home = options.home ?? homedir();
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const display = makeDisplay(home, options.redact ?? true);

  const checks: DoctorCheck[] = [];

  // 1. Runtime
  checks.push({
    id: "runtime",
    label: "Runtime",
    status: "ok",
    summary: options.isSea
      ? `Standalone SEA binary (${process.platform}/${process.arch}, Node ${process.version})`
      : `Node.js ${process.version} (${process.platform}/${process.arch})`,
  });

  // 2. Git availability
  let gitVersion: string | undefined;
  try {
    gitVersion = execFileSync("git", ["--version"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
  } catch {
    gitVersion = undefined;
  }
  const hooksDir = gitVersion ? resolveGitHooksDir(cwd) : undefined;
  checks.push({
    id: "git",
    label: "Git",
    status: gitVersion ? "ok" : "warn",
    summary: gitVersion
      ? `${gitVersion}${hooksDir ? " (repo detected)" : " (outside git repo)"}`
      : "git not found on PATH (--wall-of-shame and pre-commit hooks require git)",
  });

  // 3. AI clients & MCP wrap coverage
  const discovery = discoverMachine({ home, cwd, platform, env });
  const clientSet = new Set<string>([
    ...discovery.servers.map((s) => s.client),
    ...discovery.files.map((f) => f.client),
    ...discovery.configs.map((c) => c.client),
  ]);

  let stdioServers = 0;
  let wrappedServers = 0;
  let unwrappedServers = 0;
  let remoteServers = 0;

  for (const s of discovery.servers) {
    if (s.command) {
      stdioServers += 1;
      if (isWrappedStdioEntry(s.command, s.args)) wrappedServers += 1;
      else unwrappedServers += 1;
    } else if (s.url) {
      remoteServers += 1;
    }
  }

  checks.push({
    id: "mcp-wrap",
    label: "MCP Runtime Guard",
    status: stdioServers === 0 ? "info" : unwrappedServers === 0 ? "ok" : "warn",
    summary:
      stdioServers === 0
        ? `0 stdio MCP servers detected (${remoteServers} remote)`
        : `${wrappedServers}/${stdioServers} stdio MCP server(s) wrapped (${unwrappedServers} unprotected, ${remoteServers} remote)`,
    ...(unwrappedServers > 0
      ? { detail: "Run `canarywire init --global` to wrap machine-wide stdio MCP servers transparently." }
      : {}),
  });

  // 4. Lockfile status
  const lockfilePath = resolve(cwd, "canarywire.lock.json");
  if (existsSync(lockfilePath)) {
    try {
      const parsed = JSON.parse(readFileSync(lockfilePath, "utf8")) as {
        schemaVersion?: number;
        generatedAt?: string;
        servers?: Record<string, unknown>;
        files?: Record<string, unknown>;
        hooks?: Record<string, unknown>;
        policy?: unknown;
        signature?: { keyId?: string };
      };
      const srvCount = Object.keys(parsed.servers ?? {}).length;
      const fileCount = Object.keys(parsed.files ?? {}).length;
      const hookCount = Object.keys(parsed.hooks ?? {}).length;
      const cpTag =
        parsed.schemaVersion === 3
          ? `, ${hookCount} hook(s)${parsed.policy ? ", policy locked" : ""}`
          : "";
      const sigTag = parsed.signature?.keyId ? `, Ed25519 signed (${parsed.signature.keyId})` : "";
      checks.push({
        id: "lockfile",
        label: "Lockfile",
        status: parsed.schemaVersion === 3 ? "ok" : "warn",
        summary: `${display(lockfilePath)} (v${String(parsed.schemaVersion ?? "?")}, ${srvCount} server(s), ${fileCount} file(s)${cpTag}${sigTag})`,
        ...(parsed.schemaVersion !== 3
          ? { detail: "Run `canarywire lock --sign` to upgrade lockfile to schemaVersion: 3 (full control-plane locking)." }
          : parsed.generatedAt
            ? { detail: `Generated: ${parsed.generatedAt}` }
            : {}),
      });
    } catch (e) {
      checks.push({
        id: "lockfile",
        label: "Lockfile",
        status: "fail",
        summary: `${display(lockfilePath)} is unreadable or invalid JSON`,
        detail: (e as Error).message,
      });
    }
  } else {
    checks.push({
      id: "lockfile",
      label: "Lockfile",
      status: "info",
      summary: "No canarywire.lock.json in current directory",
      detail: "Run `canarywire lock --live` to pin MCP tool schemas & skill SHA-256 digests.",
    });
  }

  // 5. Policy & Baseline
  const cfgPath = discoverConfigPath({ cwd });
  let loadedPolicyForDoctor = undefined as ReturnType<typeof loadConfigFile>["config"] | undefined;
  if (cfgPath) {
    try {
      const loaded = loadConfigFile(cfgPath);
      loadedPolicyForDoctor = loaded.config;
      const verTag = loaded.config.policyVersion ? `policyVersion: ${loaded.config.policyVersion}, ` : "";
      const ruleTag = loaded.config.rules?.length ? `, ${loaded.config.rules.length} rule(s)` : "";
      const baseSummary = loaded.config.baseline
        ? (() => {
            const bp = resolve(dirname(loaded.path), loaded.config.baseline);
            if (!existsSync(bp)) return `baseline missing (${loaded.config.baseline})`;
            const bl = loadBaselineFile(bp);
            return `baseline: ${bl.entries.length} entry(s)`;
          })()
        : "no baseline configured";
      checks.push({
        id: "policy",
        label: "Policy & Baseline",
        status: "ok",
        summary: `${display(loaded.path)} (${verTag}${baseSummary}${ruleTag})`,
      });
    } catch (e) {
      checks.push({
        id: "policy",
        label: "Policy & Baseline",
        status: "fail",
        summary: `Invalid ${display(cfgPath)}`,
        detail: (e as Error).message,
      });
    }
  } else {
    checks.push({
      id: "policy",
      label: "Policy & Baseline",
      status: "info",
      summary: "No .canarywirerc.json found (using default policy)",
    });
  }

  // 6. Git pre-commit hook
  if (hooksDir) {
    const hookPath = join(hooksDir, "pre-commit");
    const installed =
      existsSync(hookPath) && readFileSync(hookPath, "utf8").includes(HOOK_START_MARKER);
    checks.push({
      id: "pre-commit",
      label: "Pre-Commit Hook",
      status: installed ? "ok" : "warn",
      summary: installed ? `Installed at ${display(hookPath)}` : "Not installed",
      ...(!installed ? { detail: "Run `canarywire init` to install a non-destructive pre-commit guard." } : {}),
    });
  } else {
    checks.push({
      id: "pre-commit",
      label: "Pre-Commit Hook",
      status: "info",
      summary: "Skipped (current directory is not a git repository)",
    });
  }

  // 7. OS-Native Sandbox Capabilities
  const osCaps = detectOsSandboxCapabilities();
  checks.push({
    id: "os-sandbox",
    label: "OS Process Sandbox",
    status: osCaps.available ? "ok" : "info",
    summary: osCaps.available ? `${osCaps.backend} — ${osCaps.summary}` : osCaps.summary,
    ...(osCaps.detail ? { detail: osCaps.detail } : {}),
  });

  // 8. Local Live Shield Daemon
  const daemonDesc = readDaemonDescriptor();
  checks.push({
    id: "daemon",
    label: "Live Shield Daemon",
    status: daemonDesc ? "ok" : "info",
    summary: daemonDesc
      ? `Running at ${daemonDesc.url} (PID ${daemonDesc.pid})`
      : "Not running (start with `canarywire daemon` for live dashboard & `--mode prompt`)",
  });

  // 9. Native AI Agent Hooks (Claude Code / Cursor / Gemini CLI / Windsurf / Antigravity / OpenAI Codex)
  const codexHomeDir = resolveCodexHome({ home, env });
  const claudeHookInstalled =
    hasInstalledAgentHooks(join(cwd, ".claude", "settings.json")) ||
    hasInstalledAgentHooks(join(home, ".claude", "settings.json"));
  const cursorHookInstalled =
    hasInstalledAgentHooks(join(cwd, ".cursor", "hooks.json")) ||
    hasInstalledAgentHooks(join(home, ".cursor", "hooks.json"));
  const geminiHookInstalled =
    hasInstalledAgentHooks(join(cwd, ".gemini", "settings.json")) ||
    hasInstalledAgentHooks(join(home, ".gemini", "settings.json"));
  const windsurfHookInstalled =
    hasInstalledAgentHooks(join(cwd, ".windsurf", "hooks.json")) ||
    hasInstalledAgentHooks(join(home, ".codeium", "windsurf", "hooks.json"));
  const agyHookInstalled =
    hasInstalledAgentHooks(join(cwd, ".agents", "hooks.json")) ||
    hasInstalledAgentHooks(join(cwd, ".agent", "hooks.json")) ||
    hasInstalledAgentHooks(join(home, ".gemini", "config", "hooks.json"));
  const codexHookInstalled =
    hasInstalledAgentHooks(join(cwd, ".codex", "hooks.json")) ||
    hasInstalledAgentHooks(join(codexHomeDir, "hooks.json"));
  const hookParts: string[] = [];
  if (claudeHookInstalled) hookParts.push("Claude Code: INSTALLED");
  if (cursorHookInstalled) hookParts.push("Cursor: INSTALLED");
  if (geminiHookInstalled) hookParts.push("Gemini CLI: INSTALLED");
  if (windsurfHookInstalled) hookParts.push("Windsurf: INSTALLED");
  if (agyHookInstalled) hookParts.push("Antigravity: INSTALLED");
  if (codexHookInstalled) hookParts.push("Codex: INSTALLED");
  checks.push({
    id: "agent-hooks",
    label: "Agent Native Hooks",
    status: hookParts.length > 0 ? "ok" : "info",
    summary:
      hookParts.length > 0
        ? hookParts.join(" · ")
        : "Not configured (Claude / Cursor / Gemini / Windsurf / Antigravity / Codex hooks)",
    ...(codexHookInstalled
      ? { detail: CODEX_HOOK_TRUST_NOTE }
      : hookParts.length === 0
        ? { detail: "Run `canarywire init --hooks` to guard built-in Bash / Read / Write / apply_patch tools via `canarywire hook`." }
        : {}),
  });

  // 10. Daemon Multi-Upstream Remote Proxy Routes
  const routesPath = options.routesPath ?? defaultRoutesPath();
  const routes = loadRoutesFile(routesPath);
  checks.push({
    id: "daemon-routes",
    label: "Daemon Proxy Routes",
    status: routes.length === 0 ? "info" : daemonDesc ? "ok" : "warn",
    summary:
      routes.length === 0
        ? "0 remote MCP route(s) registered"
        : `${routes.length} remote MCP route(s) registered (${routes.map((r) => `/mcp/${r.slug}`).join(", ")})`,
    ...(routes.length > 0 && !daemonDesc
      ? { detail: "Start `canarywire daemon` (or `canarywire service install`) so rewritten `/mcp/<slug>` URLs forward traffic." }
      : {}),
  });

  // 11. User-Space Daemon Autostart Service
  const svcStatus = inspectServiceStatus({ home, platform });
  checks.push({
    id: "service",
    label: "Daemon Autostart",
    status: svcStatus.installed ? "ok" : "info",
    summary: svcStatus.installed
      ? `Installed (${svcStatus.backend}${svcStatus.running ? ", daemon RUNNING" : ""})`
      : `Not installed (${svcStatus.backend})`,
    ...(!svcStatus.installed && routes.length > 0
      ? { detail: "Run `canarywire service install` to autostart the Live Shield daemon on login (zero sudo)." }
      : {}),
  });

  // 12. Local 127.0.0.1 Semantic Intent Judge
  const judgeCfg = loadedPolicyForDoctor?.intentJudge;
  const probe = options.judgeProbe;
  if (judgeCfg?.enabled) {
    const provider = judgeCfg.provider ?? "ollama";
    const endpoint =
      judgeCfg.endpoint ?? (provider === "openai-local" ? DEFAULT_OPENAI_LOCAL_ENDPOINT : DEFAULT_OLLAMA_ENDPOINT);
    const model = judgeCfg.model ?? DEFAULT_JUDGE_MODEL;
    const matchedProbe = probe?.probes.find(
      (p) => p.endpoint === endpoint.replace(/\/+$/, "") || p.provider === provider,
    );
    const reachable = matchedProbe?.reachable;
    checks.push({
      id: "intent-judge",
      label: "Local Intent Judge",
      status: reachable === false ? "warn" : "ok",
      summary: `Enabled (${provider} @ ${endpoint}, model=${model}${reachable === true ? ", ONLINE" : reachable === false ? ", OFFLINE" : ""})`,
      ...(reachable === false
        ? {
            detail: `Start your local ${provider} server or set onUnavailable="fallback-deterministic" (currently "${judgeCfg.onUnavailable ?? "fallback-deterministic"}").`,
          }
        : {}),
    });
  } else if (probe?.anyReachable && probe.preferred) {
    const p = probe.preferred;
    checks.push({
      id: "intent-judge",
      label: "Local Intent Judge",
      status: "info",
      summary: `Disabled (local ${p.provider} detected at ${p.endpoint}${p.recommendedModel ? `, model=${p.recommendedModel}` : ""})`,
      detail: "Run `canarywire init --with-judge` to enable 127.0.0.1 semantic goal-hijack & paraphrase-exfil checks.",
    });
  } else {
    checks.push({
      id: "intent-judge",
      label: "Local Intent Judge",
      status: "info",
      summary: "Disabled by default (zero extra latency; 100% deterministic guards active)",
      detail: "Optional: run `canarywire init --with-judge` when Ollama (:11434) or llama.cpp (:1234) is running locally.",
    });
  }

  const ok = !checks.some((c) => c.status === "fail");

  return {
    tool: "canarywire",
    version: packageVersion(),
    mode: "doctor",
    generatedAt: new Date().toISOString(),
    ok,
    checks,
    summary: {
      clients: clientSet.size,
      stdioServers,
      wrappedServers,
      unwrappedServers,
      remoteServers,
    },
  };
}
