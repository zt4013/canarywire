import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { discoverMachine, discoverTarget } from "../adapters/discover";
import type { DiscoverContext } from "../adapters/discover";
import { canonicalHash, sha256Hex } from "../core/canonical";
import {
  buildPromptSnapshot,
  buildResourceSnapshot,
  buildToolSnapshot,
  collectControlPlaneHooks,
  collectControlPlanePolicy,
  collectControlPlaneRoutes,
  commandSummary,
  computeServerCommandHash,
  ensureSigningKeyPair,
  makeServerKey,
  signLockfile,
} from "../core/lockfile";
import type {
  CanaryWireLockfile,
  LockedFileEntry,
  LockedPromptSnapshot,
  LockedResourceSnapshot,
  LockedServerEntry,
  LockedToolSnapshot,
} from "../core/lockfile";
import type { Severity } from "../core/types";
import type {
  DiscoveredMcpPrompt,
  DiscoveredMcpResource,
  DiscoveredMcpTool,
} from "../sandbox/mcp-probe";
import { probeRemoteMcpServer } from "../sandbox/remote-mcp-probe";
import { makeDisplay, packageVersion } from "./scan";
import { runTrap } from "./trap";

export interface LockOptions {
  target?: string;
  outputPath?: string;
  live?: boolean;
  sign?: boolean;
  signingKeyPath?: string;
  publicKeyPath?: string;
  timeoutMs?: number;
  settleMs?: number;
  allowedDomains?: string[];
  routesPath?: string;
  home?: string;
  cwd?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  redact?: boolean;
  write?: boolean;
}

export interface LockWarning {
  severity: Severity;
  subject: string;
  message: string;
}

export interface LockResult {
  tool: "canarywire";
  version: string;
  outputPath: string;
  written: boolean;
  signed: boolean;
  signatureKeyId?: string;
  publicKeyPath?: string;
  durationMs: number;
  lockfile: CanaryWireLockfile;
  counts: {
    servers: number;
    liveProbedServers: number;
    tools: number;
    prompts: number;
    resources: number;
    files: number;
    hooks?: number;
    policyLocked?: boolean;
    routes?: number;
  };
  warnings: LockWarning[];
}

const cmpCodeUnits = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function normalizeDisplayPath(p: string): string {
  return p.replace(/\\/g, "/");
}

function attachLockedTools(entry: LockedServerEntry, tools: DiscoveredMcpTool[]): number {
  const sortedTools = [...tools].sort((a, b) => cmpCodeUnits(a.name, b.name));
  const toolMap: Record<string, LockedToolSnapshot> = {};
  for (const t of sortedTools) {
    toolMap[t.name] = buildToolSnapshot(t);
  }
  entry.tools = toolMap;
  entry.liveToolsHash = canonicalHash(
    sortedTools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema ?? null,
    })),
  );
  return sortedTools.length;
}

function attachLockedPrompts(entry: LockedServerEntry, prompts: DiscoveredMcpPrompt[]): number {
  const sorted = [...prompts].sort((a, b) => cmpCodeUnits(a.name, b.name));
  const map: Record<string, LockedPromptSnapshot> = {};
  for (const p of sorted) {
    map[p.name] = buildPromptSnapshot(p);
  }
  entry.prompts = map;
  entry.livePromptsHash = canonicalHash(
    sorted.map((p) => ({
      name: p.name,
      description: p.description,
      arguments: p.arguments ?? [],
    })),
  );
  return sorted.length;
}

function attachLockedResources(entry: LockedServerEntry, resources: DiscoveredMcpResource[]): number {
  const sorted = [...resources].sort((a, b) => cmpCodeUnits(a.uri, b.uri));
  const map: Record<string, LockedResourceSnapshot> = {};
  for (const r of sorted) {
    map[r.uri] = buildResourceSnapshot(r);
  }
  entry.resources = map;
  entry.liveResourcesHash = canonicalHash(
    sorted.map((r) => ({
      uri: r.uri,
      name: r.name,
      description: r.description,
      mimeType: r.mimeType ?? null,
    })),
  );
  return sorted.length;
}

export async function runLock(options: LockOptions = {}): Promise<LockResult> {
  const startedAt = Date.now();
  const home = options.home ?? homedir();
  const cwd = options.cwd ?? process.cwd();
  const ctx: DiscoverContext = {
    home,
    cwd,
    platform: options.platform ?? process.platform,
    env: options.env ?? process.env,
  };
  const display = makeDisplay(home, options.redact ?? true);
  const live = Boolean(options.live);
  const targetMode: CanaryWireLockfile["targetMode"] = options.target ? "target" : "machine";
  const discovery = options.target ? discoverTarget(options.target) : discoverMachine(ctx);
  const outputPath = resolve(options.outputPath ?? join(cwd, "canarywire.lock.json"));

  const warnings: LockWarning[] = discovery.errors.map((e) => ({
    severity: "medium",
    subject: normalizeDisplayPath(display(e.path)),
    message: e.message,
  }));

  const usedServerKeys = new Set<string>();
  const serverEntries: LockedServerEntry[] = [];
  let liveProbedServers = 0;
  let totalTools = 0;
  let totalPrompts = 0;
  let totalResources = 0;

  for (const server of discovery.servers) {
    const key = makeServerKey(server, usedServerKeys);
    const entry: LockedServerEntry = {
      key,
      client: server.client,
      name: server.name,
      sourceFile: normalizeDisplayPath(display(server.sourceFile)),
      commandHash: computeServerCommandHash(server),
      commandSummary: commandSummary(server),
      allowedEgressDomains: [...(options.allowedDomains ?? [])],
      liveProbed: false,
    };

    if (live && server.command) {
      try {
        const trap = await runTrap({
          command: server.command,
          args: server.args,
          timeoutMs: options.timeoutMs ?? 3500,
          settleMs: options.settleMs ?? 120,
          blockEgress: true,
          allowedDomains: options.allowedDomains ?? [],
          cwd: dirname(server.sourceFile),
        });

        entry.liveProbed = trap.handshakeOk;
        if (trap.handshakeOk) {
          entry.probeTransport = "stdio";
          liveProbedServers++;
          totalTools += attachLockedTools(entry, trap.tools);
          totalPrompts += attachLockedPrompts(entry, trap.prompts ?? []);
          totalResources += attachLockedResources(entry, trap.resources ?? []);
        } else {
          warnings.push({
            severity: "medium",
            subject: key,
            message: "MCP live handshake did not complete; locked static command config only.",
          });
        }

        for (const item of trap.timeline) {
          if (item.severity === "critical" || item.severity === "high" || (item.canaryHits?.length ?? 0) > 0) {
            warnings.push({
              severity: item.severity,
              subject: key,
              message: `${item.summary} — ${item.detail}`,
            });
          }
        }
      } catch (e) {
        warnings.push({
          severity: "high",
          subject: key,
          message: `Live sandbox probe failed: ${(e as Error).message}`,
        });
      }
    } else if (live && server.url) {
      try {
        const remote = await probeRemoteMcpServer({
          url: server.url,
          headers: server.headers,
          timeoutMs: options.timeoutMs ?? 3500,
          clientVersion: packageVersion(),
        });

        entry.liveProbed = remote.handshakeOk;
        if (remote.handshakeOk) {
          if (remote.transport === "streamable-http" || remote.transport === "sse") {
            entry.probeTransport = remote.transport;
          }
          liveProbedServers++;
          totalTools += attachLockedTools(entry, remote.tools);
          totalPrompts += attachLockedPrompts(entry, remote.prompts ?? []);
          totalResources += attachLockedResources(entry, remote.resources ?? []);
        } else {
          warnings.push({
            severity: "medium",
            subject: key,
            message: remote.error
              ? `Remote MCP live handshake failed (${remote.error}); locked static URL config only.`
              : "Remote MCP live handshake did not complete; locked static URL config only.",
          });
        }

        for (const f of remote.toolFindings) {
          if (f.severity === "critical" || f.severity === "high") {
            const detail = f.decoded
              ? `Decoded hidden text: "${f.decoded}"`
              : f.evidence ?? `Rule ${f.ruleId}`;
            warnings.push({
              severity: f.severity,
              subject: key,
              message: `${f.summary} — ${detail}`,
            });
          }
        }
      } catch (e) {
        warnings.push({
          severity: "high",
          subject: key,
          message: `Remote MCP live probe failed: ${(e as Error).message}`,
        });
      }
    }

    serverEntries.push(entry);
  }

  serverEntries.sort((a, b) => cmpCodeUnits(a.key, b.key));
  const servers: Record<string, LockedServerEntry> = {};
  for (const s of serverEntries) servers[s.key] = s;

  const fileEntries: LockedFileEntry[] = [];
  for (const f of discovery.files) {
    try {
      const buf = readFileSync(f.path);
      const text = buf.toString("utf8");
      const key = normalizeDisplayPath(display(f.path));
      fileEntries.push({
        key,
        client: f.client,
        kind: f.kind,
        sha256: sha256Hex(buf),
        bytes: buf.byteLength,
        lines: text === "" ? 0 : text.split(/\r\n|\n|\r/).length,
      });
    } catch (e) {
      warnings.push({
        severity: "medium",
        subject: normalizeDisplayPath(display(f.path)),
        message: `Skipped unreadable file: ${(e as Error).message}`,
      });
    }
  }

  fileEntries.sort((a, b) => cmpCodeUnits(a.key, b.key));
  const files: Record<string, LockedFileEntry> = {};
  for (const f of fileEntries) files[f.key] = f;

  // v3 Full-Control-Plane snapshots: 6-client native agent hooks, `.canarywirerc.json`, and routes
  const controlBaseDir = (() => {
    if (!options.target) return cwd;
    const absT = resolve(options.target);
    try {
      return existsSync(absT) && statSync(absT).isDirectory() ? absT : dirname(absT);
    } catch {
      return cwd;
    }
  })();

  const hooks = collectControlPlaneHooks({
    baseDir: controlBaseDir,
    home,
    env: ctx.env,
    targetMode,
    display,
  });
  const policy = collectControlPlanePolicy({
    baseDir: controlBaseDir,
    display,
  });
  const routes = collectControlPlaneRoutes({
    baseDir: controlBaseDir,
    routesPath: options.routesPath,
    targetMode,
  });

  const hooksCount = Object.keys(hooks).length;
  const routesCount = Object.keys(routes).length;

  let lockfile: CanaryWireLockfile = {
    schemaVersion: 3,
    tool: "canarywire",
    version: packageVersion(),
    generatedAt: new Date().toISOString(),
    targetMode,
    live,
    servers,
    files,
    ...(hooksCount > 0 ? { hooks } : {}),
    ...(policy ? { policy } : {}),
    ...(routesCount > 0 ? { routes } : {}),
  };

  let signed = false;
  let signatureKeyId: string | undefined;
  let publicKeyPath: string | undefined;
  if (options.sign) {
    const keyPair = ensureSigningKeyPair(options.signingKeyPath, options.publicKeyPath, home);
    lockfile = signLockfile(lockfile, keyPair.privateKeyPem);
    signed = true;
    signatureKeyId = lockfile.signature?.keyId;
    publicKeyPath = keyPair.publicKeyPath;
  }

  const shouldWrite = options.write !== false;
  if (shouldWrite) {
    mkdirSync(dirname(outputPath), { recursive: true });
    writeFileSync(outputPath, JSON.stringify(lockfile, null, 2) + "\n", "utf8");
  }

  return {
    tool: "canarywire",
    version: lockfile.version,
    outputPath,
    written: shouldWrite,
    signed,
    signatureKeyId,
    publicKeyPath,
    durationMs: Date.now() - startedAt,
    lockfile,
    counts: {
      servers: serverEntries.length,
      liveProbedServers,
      tools: totalTools,
      prompts: totalPrompts,
      resources: totalResources,
      files: fileEntries.length,
      hooks: hooksCount,
      policyLocked: Boolean(policy),
      routes: routesCount,
    },
    warnings,
  };
}
