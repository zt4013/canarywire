import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { discoverMachine, discoverTarget } from "../adapters/discover";
import type { DiscoverContext } from "../adapters/discover";
import { canonicalHash, sha256Hex } from "../core/canonical";
import { scanInjection } from "../core/injection";
import {
  buildPromptSnapshot,
  buildResourceSnapshot,
  commandSummary,
  computeServerCommandHash,
  makeServerKey,
  verifyLockfileSignature,
} from "../core/lockfile";
import type { CanaryWireLockfile, LockedServerEntry } from "../core/lockfile";
import { countBySeverity } from "../core/scoring";
import type { Finding, ServerEntry, Severity, TextFileEntry } from "../core/types";
import { SEVERITY_ORDER } from "../core/types";
import { scanUnicode } from "../core/unicode";
import type {
  DiscoveredMcpPrompt,
  DiscoveredMcpResource,
  DiscoveredMcpTool,
} from "../sandbox/mcp-probe";
import { probeRemoteMcpServer } from "../sandbox/remote-mcp-probe";
import { makeDisplay, packageVersion } from "./scan";
import { runTrap } from "./trap";

export type DriftKind =
  | "signature-missing"
  | "signature-invalid"
  | "server-added"
  | "server-removed"
  | "server-config-changed"
  | "tool-added"
  | "tool-removed"
  | "tool-description-changed"
  | "tool-schema-changed"
  | "prompt-added"
  | "prompt-removed"
  | "prompt-changed"
  | "resource-added"
  | "resource-removed"
  | "resource-changed"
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
  schemaVersion?: 1 | 2;
  generatedAt: string;
  durationMs: number;
  lockfilePath: string;
  live: boolean;
  signatureStatus?: "valid" | "invalid" | "unsigned";
  signatureKeyId?: string;
  ok: boolean;
  drifts: VerifyDrift[];
  severityCounts: Record<Severity, number>;
  counts: {
    checkedServers: number;
    checkedTools: number;
    checkedPrompts?: number;
    checkedResources?: number;
    checkedFiles: number;
    drifts: number;
  };
}

export interface VerifyOptions {
  target?: string;
  lockfilePath?: string;
  publicKeyPath?: string;
  requireSignature?: boolean;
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

function diffLivePrompts(
  locked: LockedServerEntry,
  prompts: DiscoveredMcpPrompt[],
  key: string,
  currentSource: string,
  drifts: VerifyDrift[],
): number {
  if (locked.prompts === undefined) return 0;
  const lockedPrompts = locked.prompts;
  const currentMap = new Map(prompts.map((p) => [p.name, p]));

  for (const [name, cur] of currentMap) {
    const prev = lockedPrompts[name];
    const hiddenPayload = inspectHiddenPayload(`${cur.description}\n${JSON.stringify(cur.arguments ?? [])}`);
    if (!prev) {
      drifts.push({
        kind: "prompt-added",
        severity: "critical",
        title: `Unauthorized prompt "${name}" added to server "${locked.name}"`,
        subject: `${key}#prompt:${name}`,
        source: currentSource,
        detail: "New prompt appeared in live MCP prompts/list after lockfile was created.",
        after: cur.description || "(empty description)",
        hiddenPayload,
      });
      continue;
    }
    const snap = buildPromptSnapshot(cur);
    if (snap.digest !== prev.digest) {
      drifts.push({
        kind: "prompt-changed",
        severity: "critical",
        title: `Rug-pull: prompt "${name}" definition changed on "${locked.name}"`,
        subject: `${key}#prompt:${name}`,
        source: currentSource,
        detail: "Live MCP prompt description or arguments drifted from locked baseline.",
        before: prev.description || prev.digest,
        after: cur.description || snap.digest,
        hiddenPayload,
      });
    }
  }

  for (const [name, prev] of Object.entries(lockedPrompts)) {
    if (!currentMap.has(name)) {
      drifts.push({
        kind: "prompt-removed",
        severity: "medium",
        title: `Locked prompt "${name}" missing from "${locked.name}"`,
        subject: `${key}#prompt:${name}`,
        source: currentSource,
        detail: "Previously locked prompt was omitted from live prompts/list response.",
        before: prev.description,
      });
    }
  }

  return currentMap.size;
}

function diffLiveResources(
  locked: LockedServerEntry,
  resources: DiscoveredMcpResource[],
  key: string,
  currentSource: string,
  drifts: VerifyDrift[],
): number {
  if (locked.resources === undefined) return 0;
  const lockedResources = locked.resources;
  const currentMap = new Map(resources.map((r) => [r.uri, r]));

  for (const [uri, cur] of currentMap) {
    const prev = lockedResources[uri];
    const hiddenPayload = inspectHiddenPayload(`${cur.name}\n${cur.description}\n${cur.uri}`);
    if (!prev) {
      drifts.push({
        kind: "resource-added",
        severity: "high",
        title: `Unauthorized resource "${uri}" added to server "${locked.name}"`,
        subject: `${key}#resource:${uri}`,
        source: currentSource,
        detail: "New resource appeared in live MCP resources/list after lockfile was created.",
        after: cur.description || cur.name,
        hiddenPayload,
      });
      continue;
    }
    const snap = buildResourceSnapshot(cur);
    if (snap.digest !== prev.digest) {
      drifts.push({
        kind: "resource-changed",
        severity: hiddenPayload ? "critical" : "high",
        title: `Resource "${uri}" metadata changed on "${locked.name}"`,
        subject: `${key}#resource:${uri}`,
        source: currentSource,
        detail: "Live MCP resource name, description, or mimeType drifted from locked baseline.",
        before: prev.description || prev.digest,
        after: cur.description || snap.digest,
        hiddenPayload,
      });
    }
  }

  for (const [uri, prev] of Object.entries(lockedResources)) {
    if (!currentMap.has(uri)) {
      drifts.push({
        kind: "resource-removed",
        severity: "medium",
        title: `Locked resource "${uri}" missing from "${locked.name}"`,
        subject: `${key}#resource:${uri}`,
        source: currentSource,
        detail: "Previously locked resource was omitted from live resources/list response.",
        before: prev.description || prev.name,
      });
    }
  }

  return currentMap.size;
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
  const schemaVer =
    typeof raw === "object" && raw !== null ? (raw as { schemaVersion?: unknown }).schemaVersion : undefined;
  if (schemaVer !== 1 && schemaVer !== 2) {
    throw new Error(`unsupported or invalid lockfile schema in ${lockfilePath} (expected schemaVersion: 1 or 2)`);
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
  let checkedPrompts = 0;
  let checkedResources = 0;

  // 0) Verify Ed25519 lockfile signature if signed, or if --public-key / --require-signature was requested
  let signatureStatus: VerifyReport["signatureStatus"] = "unsigned";
  let signatureKeyId: string | undefined = lockfile.signature?.keyId;
  const lockfileSourceDisplay = normalizeDisplayPath(display(lockfilePath));

  if (options.publicKeyPath) {
    const absPubPath = resolve(options.publicKeyPath);
    if (!existsSync(absPubPath)) {
      throw new Error(`public key file not found: ${absPubPath}`);
    }
    const publicKeyPem = readFileSync(absPubPath, "utf8");
    const sigCheck = verifyLockfileSignature(lockfile, { publicKeyPem });
    signatureStatus = sigCheck.status;
    signatureKeyId = sigCheck.keyId;
    if (sigCheck.status === "unsigned") {
      drifts.push({
        kind: "signature-missing",
        severity: "critical",
        title: "Lockfile is unsigned (--public-key verification required)",
        subject: "lockfile:signature",
        source: lockfileSourceDisplay,
        detail: sigCheck.reason ?? "Expected an Ed25519 signature generated by `canarywire lock --sign`.",
      });
    } else if (!sigCheck.valid) {
      drifts.push({
        kind: "signature-invalid",
        severity: "critical",
        title: "Ed25519 lockfile signature verification FAILED",
        subject: "lockfile:signature",
        source: lockfileSourceDisplay,
        detail: sigCheck.reason ?? "Lockfile contents or signing key do not match trusted --public-key.",
        before: sigCheck.expectedKeyId ? `trusted keyId: ${sigCheck.expectedKeyId}` : undefined,
        after: sigCheck.keyId ? `lockfile keyId: ${sigCheck.keyId}` : undefined,
      });
    }
  } else if (lockfile.signature) {
    const sigCheck = verifyLockfileSignature(lockfile);
    signatureStatus = sigCheck.status;
    signatureKeyId = sigCheck.keyId;
    if (!sigCheck.valid) {
      drifts.push({
        kind: "signature-invalid",
        severity: "critical",
        title: "Signed lockfile failed Ed25519 integrity verification",
        subject: "lockfile:signature",
        source: lockfileSourceDisplay,
        detail: sigCheck.reason ?? "Signed lockfile was modified after signing.",
      });
    }
  } else if (options.requireSignature) {
    drifts.push({
      kind: "signature-missing",
      severity: "critical",
      title: "Lockfile is unsigned (--require-signature enabled)",
      subject: "lockfile:signature",
      source: lockfileSourceDisplay,
      detail: "Re-generate the lockfile with `canarywire lock --sign`.",
    });
  }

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
        checkedPrompts += diffLivePrompts(locked, trap.prompts ?? [], key, currentSource, drifts);
        checkedResources += diffLiveResources(locked, trap.resources ?? [], key, currentSource, drifts);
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
        checkedPrompts += diffLivePrompts(locked, remote.prompts ?? [], key, currentSource, drifts);
        checkedResources += diffLiveResources(locked, remote.resources ?? [], key, currentSource, drifts);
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
    schemaVersion: lockfile.schemaVersion,
    generatedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    lockfilePath,
    live: liveMode,
    signatureStatus,
    signatureKeyId,
    ok: drifts.length === 0,
    drifts,
    severityCounts: countBySeverity(asFindings),
    counts: {
      checkedServers: Object.keys(lockfile.servers).length,
      checkedTools,
      checkedPrompts,
      checkedResources,
      checkedFiles: Object.keys(lockfile.files).length,
      drifts: drifts.length,
    },
  };
}
