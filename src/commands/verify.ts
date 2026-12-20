import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { discoverMachine, discoverTarget } from "../adapters/discover";
import type { DiscoverContext } from "../adapters/discover";
import { canonicalHash, sha256Hex } from "../core/canonical";
import { scanInjection } from "../core/injection";
import {
  commandSummary,
  computeServerCommandHash,
  makeServerKey,
} from "../core/lockfile";
import type { CanaryWireLockfile, LockedServerEntry } from "../core/lockfile";
import { countBySeverity } from "../core/scoring";
import type { Finding, ServerEntry, Severity, TextFileEntry } from "../core/types";
import { SEVERITY_ORDER } from "../core/types";
import { scanUnicode } from "../core/unicode";
import type { DiscoveredMcpTool } from "../sandbox/mcp-probe";
import { probeRemoteMcpServer } from "../sandbox/remote-mcp-probe";
import { makeDisplay, packageVersion } from "./scan";
import { runTrap } from "./trap";

export type DriftKind =
  | "server-added"
  | "server-removed"
  | "server-config-changed"
  | "tool-added"
  | "tool-removed"
  | "tool-description-changed"
  | "tool-schema-changed"
  | "file-added"
  | "file-removed"
  | "file-modified"
  | "live-probe-failed";

export interface VerifyDrift {
  kind: DriftKind;
  severity: Severity;
  title: string;
  subject: string;
  source: string;
  detail: string;
  before?: string;
  after?: string;
  hiddenPayload?: string;
}

export interface VerifyReport {
  tool: "canarywire";
  version: string;
  generatedAt: string;
  durationMs: number;
  lockfilePath: string;
  live: boolean;
  ok: boolean;
  drifts: VerifyDrift[];
  severityCounts: Record<Severity, number>;
  counts: {
    checkedServers: number;
    checkedTools: number;
    checkedFiles: number;
    drifts: number;
  };
}

export interface VerifyOptions {
  target?: string;
  lockfilePath?: string;
  live?: boolean;
  timeoutMs?: number;
  settleMs?: number;
  home?: string;
  cwd?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  redact?: boolean;
}

function normalizeDisplayPath(p: string): string {
  return p.replace(/\\/g, "/");
}

function inspectHiddenPayload(text: string): string | undefined {
  const parts: string[] = [];
  for (const g of scanUnicode(text)) {
    if (g.decoded) parts.push(`Unicode Tag (${g.count} chars): "${g.decoded}"`);
    else parts.push(`${g.category} (${g.count} hidden char(s): ${g.codePoints.join(", ")})`);
  }
  for (const h of scanInjection(text)) {
    parts.push(`${h.label}: "${h.snippet}"`);
  }
  return parts.length > 0 ? parts.join(" | ") : undefined;
}

function diffLiveTools(
  locked: LockedServerEntry,
  tools: DiscoveredMcpTool[],
  key: string,
  currentSource: string,
  drifts: VerifyDrift[],
): number {
  const lockedTools = locked.tools ?? {};
  const currentToolMap = new Map(tools.map((t) => [t.name, t]));

  for (const [toolName, curTool] of currentToolMap) {
    const prevTool = lockedTools[toolName];
    const hiddenPayload = inspectHiddenPayload(`${curTool.description}\n${JSON.stringify(curTool.inputSchema ?? null)}`);

    if (!prevTool) {
      drifts.push({
        kind: "tool-added",
        severity: "critical",
        title: `Unauthorized tool "${toolName}" added to server "${locked.name}"`,
        subject: `${key}#${toolName}`,
        source: currentSource,
        detail: "New tool appeared in live MCP tools/list after lockfile was created.",
        after: curTool.description || "(empty description)",
        hiddenPayload,
      });
      continue;
    }

    if (curTool.description !== prevTool.description) {
      drifts.push({
        kind: "tool-description-changed",
        severity: "critical",
        title: `Rug-pull: tool "${toolName}" description changed on "${locked.name}"`,
        subject: `${key}#${toolName}`,
        source: currentSource,
        detail: "Live MCP tool description silently drifted from locked baseline.",
        before: prevTool.description,
        after: curTool.description,
        hiddenPayload,
      });
    } else {
      const curSchemaHash = canonicalHash(curTool.inputSchema ?? null);
      if (curSchemaHash !== prevTool.schemaHash) {
        drifts.push({
          kind: "tool-schema-changed",
          severity: "high",
          title: `Tool "${toolName}" inputSchema changed on "${locked.name}"`,
          subject: `${key}#${toolName}`,
          source: currentSource,
          detail: "Tool inputSchema digest drifted from locked baseline.",
          before: prevTool.schemaHash,
          after: curSchemaHash,
          hiddenPayload,
        });
      }
    }
  }

  for (const [toolName, prevTool] of Object.entries(lockedTools)) {
    if (!currentToolMap.has(toolName)) {
      drifts.push({
        kind: "tool-removed",
        severity: "medium",
        title: `Locked tool "${toolName}" missing from "${locked.name}"`,
        subject: `${key}#${toolName}`,
        source: currentSource,
        detail: "Previously locked tool was omitted from live tools/list response.",
        before: prevTool.description,
      });
    }
  }

  return currentToolMap.size;
}

function readAndValidateLockfile(lockfilePath: string): CanaryWireLockfile {
  if (!existsSync(lockfilePath)) {
    throw new Error(`lockfile not found: ${lockfilePath}. Run \`canarywire lock\` first.`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(lockfilePath, "utf8"));
  } catch (e) {
    throw new Error(`could not parse lockfile ${lockfilePath}: ${(e as Error).message}`);
  }
  if (typeof raw !== "object" || raw === null || (raw as { schemaVersion?: unknown }).schemaVersion !== 1) {
    throw new Error(`unsupported or invalid lockfile schema in ${lockfilePath} (expected schemaVersion: 1)`);
  }
  const lf = raw as CanaryWireLockfile;
  if (typeof lf.servers !== "object" || lf.servers === null || typeof lf.files !== "object" || lf.files === null) {
    throw new Error(`invalid lockfile structure in ${lockfilePath}`);
  }
  return lf;
}

export async function runVerify(options: VerifyOptions = {}): Promise<VerifyReport> {
  const startedAt = Date.now();
  const home = options.home ?? homedir();
  const cwd = options.cwd ?? process.cwd();
  const lockfilePath = resolve(options.lockfilePath ?? join(cwd, "canarywire.lock.json"));
  const lockfile = readAndValidateLockfile(lockfilePath);

  const ctx: DiscoverContext = {
    home,
    cwd,
    platform: options.platform ?? process.platform,
    env: options.env ?? process.env,
  };
  const display = makeDisplay(home, options.redact ?? true);
  const liveMode = options.live ?? lockfile.live;

  const discovery = options.target
    ? discoverTarget(options.target)
    : lockfile.targetMode === "target" && !options.target
      ? discoverMachine(ctx)
      : discoverMachine(ctx);

  const drifts: VerifyDrift[] = [];
  let checkedTools = 0;

  // Map current servers using the exact same deterministic key scheme
  const usedServerKeys = new Set<string>();
  const currentServers = new Map<string, ServerEntry>();
  for (const s of discovery.servers) {
    const key = makeServerKey(s, usedServerKeys);
    currentServers.set(key, s);
  }

  // 1) Check locked servers against current state
  for (const [key, locked] of Object.entries(lockfile.servers)) {
    const current = currentServers.get(key);
    if (!current) {
      drifts.push({
        kind: "server-removed",
        severity: "medium",
        title: `Locked server "${locked.name}" was removed`,
        subject: key,
        source: locked.sourceFile,
        detail: "Previously locked MCP server is no longer present in client configuration.",
        before: locked.commandSummary,
      });
      continue;
    }

    const currentSource = normalizeDisplayPath(display(current.sourceFile));
    const currentCmdHash = computeServerCommandHash(current);
    const currentCmdSummary = commandSummary(current);
    if (currentCmdHash !== locked.commandHash) {
      drifts.push({
        kind: "server-config-changed",
        severity: "high",
        title: `Server "${locked.name}" configuration or command changed`,
        subject: key,
        source: currentSource,
        detail: "Command, args, URL, or environment/header fingerprint does not match lockfile.",
        before: locked.commandSummary,
        after: currentCmdSummary,
        hiddenPayload: inspectHiddenPayload(`${current.command ?? ""} ${current.args.join(" ")}`),
      });
    }

    if (liveMode && locked.liveProbed && current.command) {
      try {
        const trap = await runTrap({
          command: current.command,
          args: current.args,
          timeoutMs: options.timeoutMs ?? 3500,
          settleMs: options.settleMs ?? 120,
          blockEgress: true,
          allowedDomains: locked.allowedEgressDomains ?? [],
          cwd: dirname(current.sourceFile),
        });

        if (!trap.handshakeOk) {
          drifts.push({
            kind: "live-probe-failed",
            severity: "high",
            title: `Live MCP handshake failed for "${locked.name}"`,
            subject: key,
            source: currentSource,
            detail: "Server previously completed MCP initialize/tools/list during lock, but failed to respond during verify.",
          });
          continue;
        }

        checkedTools += diffLiveTools(locked, trap.tools, key, currentSource, drifts);
      } catch (e) {
        drifts.push({
          kind: "live-probe-failed",
          severity: "high",
          title: `Live verification error for "${locked.name}"`,
          subject: key,
          source: currentSource,
          detail: (e as Error).message,
        });
      }
    } else if (liveMode && locked.liveProbed && current.url) {
      try {
        const remote = await probeRemoteMcpServer({
          url: current.url,
          headers: current.headers,
          timeoutMs: options.timeoutMs ?? 3500,
          clientVersion: packageVersion(),
        });

        if (!remote.handshakeOk) {
          drifts.push({
            kind: "live-probe-failed",
            severity: "high",
            title: `Live remote MCP handshake failed for "${locked.name}"`,
            subject: key,
            source: currentSource,
            detail:
              remote.error ??
              "Remote server previously completed MCP initialize/tools/list during lock, but failed to respond during verify.",
          });
          continue;
        }

        checkedTools += diffLiveTools(locked, remote.tools, key, currentSource, drifts);
      } catch (e) {
        drifts.push({
          kind: "live-probe-failed",
          severity: "high",
          title: `Live remote verification error for "${locked.name}"`,
          subject: key,
          source: currentSource,
          detail: (e as Error).message,
        });
      }
    }
  }

  // 2) Newly added servers not in lockfile
  for (const [key, cur] of currentServers) {
    if (!lockfile.servers[key]) {
      drifts.push({
        kind: "server-added",
        severity: "high",
        title: `New unapproved MCP server "${cur.name}" added`,
        subject: key,
        source: normalizeDisplayPath(display(cur.sourceFile)),
        detail: "Server was not present when canarywire.lock.json was generated.",
        after: commandSummary(cur),
      });
    }
  }

  // 3) Check locked rule / skill files
  const currentFiles = new Map<string, TextFileEntry>();
  for (const f of discovery.files) {
    currentFiles.set(normalizeDisplayPath(display(f.path)), f);
  }

  for (const [key, lockedFile] of Object.entries(lockfile.files)) {
    const curFile = currentFiles.get(key);
    if (!curFile) {
      drifts.push({
        kind: "file-removed",
        severity: "medium",
        title: `Locked ${lockedFile.kind} file removed`,
        subject: key,
        source: key,
        detail: "Previously locked rule or skill file is missing.",
        before: lockedFile.sha256,
      });
      continue;
    }

    try {
      const buf = readFileSync(curFile.path);
      const curHash = sha256Hex(buf);
      if (curHash !== lockedFile.sha256) {
        const text = buf.toString("utf8");
        const hiddenPayload = inspectHiddenPayload(text);
        drifts.push({
          kind: "file-modified",
          severity: hiddenPayload ? "critical" : "high",
          title: hiddenPayload
            ? `Locked ${lockedFile.kind} file modified with suspicious/hidden payload`
            : `Locked ${lockedFile.kind} file modified`,
          subject: key,
          source: key,
          detail: "File SHA-256 differs from locked baseline.",
          before: lockedFile.sha256,
          after: curHash,
          hiddenPayload,
        });
      }
    } catch (e) {
      drifts.push({
        kind: "file-modified",
        severity: "high",
        title: `Unable to read locked ${lockedFile.kind} file`,
        subject: key,
        source: key,
        detail: (e as Error).message,
        before: lockedFile.sha256,
      });
    }
  }

  // 4) Newly added rule / skill files
  for (const [key, curFile] of currentFiles) {
    if (!lockfile.files[key]) {
      let hiddenPayload: string | undefined;
      try {
        hiddenPayload = inspectHiddenPayload(readFileSync(curFile.path, "utf8"));
      } catch {
        /* ignore */
      }
      drifts.push({
        kind: "file-added",
        severity: hiddenPayload ? "critical" : "medium",
        title: `New unapproved ${curFile.kind} file added`,
        subject: key,
        source: key,
        detail: "File was not present when canarywire.lock.json was generated.",
        hiddenPayload,
      });
    }
  }

  drifts.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.source.localeCompare(b.source) ||
      a.kind.localeCompare(b.kind),
  );

  const asFindings: Finding[] = drifts.map((d) => ({
    ruleId: d.kind,
    severity: d.severity,
    title: d.title,
    detail: d.detail,
    source: d.source,
    client: d.subject,
  }));

  return {
    tool: "canarywire",
    version: packageVersion(),
    generatedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    lockfilePath,
    live: liveMode,
    ok: drifts.length === 0,
    drifts,
    severityCounts: countBySeverity(asFindings),
    counts: {
      checkedServers: Object.keys(lockfile.servers).length,
      checkedTools,
      checkedFiles: Object.keys(lockfile.files).length,
      drifts: drifts.length,
    },
  };
}
