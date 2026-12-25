import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, extname, isAbsolute, join, resolve } from "node:path";
import { discoverMachine, discoverTarget, readTextFile } from "../adapters/discover";
import { parseJsonc } from "../adapters/parsers";
import {
  buildBaseline,
  DEFAULT_BASELINE_FILENAME,
  DEFAULT_CONFIG_FILENAME,
  discoverConfigPath,
  loadBaselineFile,
  loadConfigFile,
  writeBaselineFile,
} from "../core/policy";
import type { Severity } from "../core/types";
import { readDaemonDescriptor } from "../sandbox/daemon-client";
import { detectOsSandboxCapabilities } from "../sandbox/os-sandbox";
import type { WrapMode } from "../sandbox/stdio-firewall";
import { makeDisplay, packageVersion, runScan } from "./scan";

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
  /** Wrap enforcement mode (default: "block"). */
  mode?: WrapMode;
  /** Launcher binary used inside MCP configs (default: "canarywire"). */
  launcher?: WrapLauncher;
  /** Severity threshold for pre-commit scan (default: "high"). */
  failOn?: Severity;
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
  /** Preview removals without writing to disk. */
  dryRun?: boolean;
  redact?: boolean;
}

export interface DoctorOptions {
  cwd?: string;
  home?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  redact?: boolean;
  isSea?: boolean;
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
  policyCreated?: string;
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
  opts: { mode: WrapMode; launcher: WrapLauncher },
): { command: string; args: string[] } {
  const wrapFlags = ["wrap", "--mode", opts.mode, "--", command, ...args];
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

  return { status, path: display(hookPath) };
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
  return { status: "removed", path: display(hookPath) };
}

function transformConfigFile(
  filePath: string,
  client: string,
  direction: "wrap" | "unwrap",
  opts: { mode: WrapMode; launcher: WrapLauncher; dryRun: boolean; display: (p: string) => string },
): ConfigTransformRecord {
  const shownPath = opts.display(filePath);
  const ext = extname(filePath).toLowerCase();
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
  let alreadyWrapped = 0;

  for (const container of containers) {
    for (const [name, entry] of Object.entries(container)) {
      if (!isObject(entry)) continue;
      if (entry["disabled"] === true || entry["enabled"] === false) continue;
      const command = typeof entry["command"] === "string" ? entry["command"] : undefined;
      if (!command) continue; // remote URL-only MCP server
      const args = Array.isArray(entry["args"]) ? entry["args"].filter((a): a is string => typeof a === "string") : [];

      if (direction === "wrap") {
        if (isWrappedStdioEntry(command, args)) {
          alreadyWrapped += 1;
          continue;
        }
        const wrapped = wrapStdioEntry(command, args, { mode: opts.mode, launcher: opts.launcher });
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
          dryRun,
          display,
        }),
      );
    }
  }

  const hook: HookActionRecord = options.wrapOnly
    ? { status: "skipped", reason: "--wrap-only specified" }
    : installPreCommitHook(targetDir, failOn, dryRun, display);

  let policyCreated: string | undefined;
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
    ...(policyCreated ? { policyCreated } : {}),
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

  const configs: ConfigTransformRecord[] = targets.map((cfg) =>
    transformConfigFile(cfg.path, cfg.client, "unwrap", {
      mode: "block",
      launcher: "canarywire",
      dryRun,
      display,
    }),
  );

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
        signature?: { keyId?: string };
      };
      const srvCount = Object.keys(parsed.servers ?? {}).length;
      const fileCount = Object.keys(parsed.files ?? {}).length;
      const sigTag = parsed.signature?.keyId ? `, Ed25519 signed (${parsed.signature.keyId})` : "";
      checks.push({
        id: "lockfile",
        label: "Lockfile",
        status: parsed.schemaVersion === 1 || parsed.schemaVersion === 2 ? "ok" : "warn",
        summary: `${display(lockfilePath)} (v${String(parsed.schemaVersion ?? "?")}, ${srvCount} server(s), ${fileCount} file(s)${sigTag})`,
        ...(parsed.generatedAt ? { detail: `Generated: ${parsed.generatedAt}` } : {}),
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
  if (cfgPath) {
    try {
      const loaded = loadConfigFile(cfgPath);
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
        summary: `${display(loaded.path)} (${baseSummary})`,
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
