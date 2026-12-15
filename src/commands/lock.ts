import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { discoverMachine, discoverTarget } from "../adapters/discover";
import type { DiscoverContext } from "../adapters/discover";
import { canonicalHash, sha256Hex } from "../core/canonical";
import {
  buildToolSnapshot,
  commandSummary,
  computeServerCommandHash,
  makeServerKey,
} from "../core/lockfile";
import type {
  CanaryWireLockfile,
  LockedFileEntry,
  LockedServerEntry,
  LockedToolSnapshot,
} from "../core/lockfile";
import type { Severity } from "../core/types";
import { makeDisplay, packageVersion } from "./scan";
import { runTrap } from "./trap";

export interface LockOptions {
  target?: string;
  outputPath?: string;
  live?: boolean;
  timeoutMs?: number;
  settleMs?: number;
  allowedDomains?: string[];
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
  durationMs: number;
  lockfile: CanaryWireLockfile;
  counts: {
    servers: number;
    liveProbedServers: number;
    tools: number;
    files: number;
  };
  warnings: LockWarning[];
}

const cmpCodeUnits = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

function normalizeDisplayPath(p: string): string {
  return p.replace(/\\/g, "/");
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
          liveProbedServers++;
          const sortedTools = [...trap.tools].sort((a, b) => cmpCodeUnits(a.name, b.name));
          const toolMap: Record<string, LockedToolSnapshot> = {};
          for (const t of sortedTools) {
            toolMap[t.name] = buildToolSnapshot(t);
            totalTools++;
          }
          entry.tools = toolMap;
          entry.liveToolsHash = canonicalHash(
            sortedTools.map((t) => ({
              name: t.name,
              description: t.description,
              inputSchema: t.inputSchema ?? null,
            })),
          );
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

  const lockfile: CanaryWireLockfile = {
    schemaVersion: 1,
    tool: "canarywire",
    version: packageVersion(),
    generatedAt: new Date().toISOString(),
    targetMode,
    live,
    servers,
    files,
  };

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
    durationMs: Date.now() - startedAt,
    lockfile,
    counts: {
      servers: serverEntries.length,
      liveProbedServers,
      tools: totalTools,
      files: fileEntries.length,
    },
    warnings,
  };
}
