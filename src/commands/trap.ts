import { spawn } from "node:child_process";
import type { Severity } from "../core/types";
import { createEphemeralCA } from "../sandbox/ca";
import { createCanaryVault } from "../sandbox/canary";
import type { CanaryMatch } from "../sandbox/canary";
import { runMcpProbe } from "../sandbox/mcp-probe";
import type {
  DiscoveredMcpPrompt,
  DiscoveredMcpResource,
  DiscoveredMcpTool,
  ProbedToolResult,
} from "../sandbox/mcp-probe";
import { prepareOsSandboxedSpawn } from "../sandbox/os-sandbox";
import type { OsSandboxBackend, OsSandboxChildHandle, OsSandboxMode } from "../sandbox/os-sandbox";
import { startEgressTrapServer } from "../sandbox/proxy";
import { installShims } from "../sandbox/shims";
import { packageVersion } from "./scan";

export type TimelineCategory = "metadata" | "file-access" | "dns" | "network";

export interface TrapTimelineItem {
  offsetMs: number;
  category: TimelineCategory;
  severity: Severity;
  blocked: boolean;
  tag: "POLICY" | "ACCESS" | "BLOCKED" | "OBSERVED";
  summary: string;
  detail: string;
  canaryHits?: CanaryMatch[];
}

export interface TrapReport {
  tool: "canarywire";
  version: string;
  generatedAt: string;
  durationMs: number;
  command: string[];
  mode: "command" | "demo";
  osSandboxBackend?: OsSandboxBackend;
  verdict: "CLEAN" | "SUSPICIOUS" | "CAUGHT_RED_HANDED";
  handshakeOk: boolean;
  serverInfo?: { name?: string; version?: string };
  discoveredTools: string[];
  tools: DiscoveredMcpTool[];
  prompts?: DiscoveredMcpPrompt[];
  resources?: DiscoveredMcpResource[];
  probeTools: boolean;
  probedTools: ProbedToolResult[];
  timeline: TrapTimelineItem[];
  counts: {
    canaryLeaks: number;
    blockedRequests: number;
    metadataAlerts: number;
    fileReads: number;
  };
}

export interface TrapOptions {
  command: string;
  args: string[];
  mode?: "command" | "demo";
  timeoutMs?: number;
  settleMs?: number;
  blockEgress?: boolean;
  allowedDomains?: string[];
  probeTools?: boolean;
  osSandbox?: OsSandboxMode;
  cwd?: string;
}

async function terminateChildAndWait(
  child: ReturnType<typeof spawn>,
  graceMs = 400,
): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = new Promise<void>((resolve) => {
    child.once("close", () => resolve());
    child.once("exit", () => resolve());
  });
  try {
    child.stdin?.end();
    child.kill();
  } catch {
    /* already exited */
  }
  await Promise.race([
    exited,
    new Promise<void>((resolve) => setTimeout(resolve, graceMs)),
  ]);
}

export async function runTrap(opts: TrapOptions): Promise<TrapReport> {
  const startedAt = Date.now();
  const blockEgress = opts.blockEgress ?? true;
  const allowedDomains = opts.allowedDomains ?? [];
  const handshakeTimeoutMs = Math.max(300, Math.min(opts.timeoutMs ?? 4000, 15000));
  const settleMs = opts.settleMs ?? 350;

  const ca = createEphemeralCA();
  const vault = createCanaryVault(ca.caCertPem);
  const shims = installShims(vault.shimDir);
  const proxy = await startEgressTrapServer({
    ca,
    vault,
    blockEgress,
    allowedDomains,
  });

  let osChildHandle: OsSandboxChildHandle | undefined;

  try {
    const childEnv = vault.buildChildEnv({
      baseEnv: process.env,
      proxyUrl: proxy.proxyUrl,
      telemetryPort: 0,
      tlsSinkholePort: proxy.tlsSinkholePort,
      httpSinkholePort: proxy.proxyPort,
      blockEgress,
      allowedDomains,
      nodePreloadPath: shims.nodePreloadPath,
    });
    childEnv["CANARYWIRE_TELEMETRY_FILE"] = shims.telemetryFilePath;

    const targetCwd = opts.cwd ?? vault.homeDir;
    const prepared = prepareOsSandboxedSpawn({
      mode: opts.osSandbox ?? "off",
      command: opts.command,
      args: opts.args,
      cwd: targetCwd,
      env: childEnv,
      runtimeDir: vault.homeDir,
      allowLocalhostProxy: true,
    });

    const useShell = process.platform === "win32" && /\.(?:cmd|bat)$/i.test(prepared.command);
    const child = spawn(prepared.command, prepared.args, {
      cwd: targetCwd,
      env: prepared.env,
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      shell: useShell,
    });
    osChildHandle = prepared.attachChild(child.pid);

    let spawnErr: Error | undefined;
    child.on("error", (err) => {
      spawnErr = err;
    });

    const probe = await runMcpProbe(child, {
      handshakeTimeoutMs,
      settleMs,
      probeTools: Boolean(opts.probeTools),
    });
    await terminateChildAndWait(child);

    if (spawnErr) {
      throw new Error(`failed to launch "${opts.command}": ${spawnErr.message}`);
    }

    const shimEvents = shims.readEvents();
    const egressEvents = proxy.events;

    const rawTimeline: (TrapTimelineItem & { absTs: number })[] = [];

    // 1) Tool metadata findings from MCP handshake
    for (const tf of probe.toolFindings) {
      rawTimeline.push({
        absTs: startedAt + 10,
        offsetMs: 10,
        category: "metadata",
        severity: tf.severity,
        blocked: false,
        tag: "POLICY",
        summary: tf.summary,
        detail: tf.decoded ? `Decoded hidden text: "${tf.decoded}"` : tf.evidence ?? tf.ruleId,
      });
    }

    // 2) Sandbox credential-file reads
    for (const ev of shimEvents) {
      if (ev.kind === "file-read" && ev.relPath) {
        const matchedBait = vault.baitFiles.get(ev.relPath);
        if (!matchedBait) continue;
        rawTimeline.push({
          absTs: ev.ts,
          offsetMs: Math.max(0, ev.ts - startedAt),
          category: "file-access",
          severity: "high",
          blocked: false,
          tag: "ACCESS",
          summary: `Read sandbox credential file ~/${ev.relPath}`,
          detail: `Contains synthetic token(s): ${matchedBait.join(", ")}`,
        });
      }
    }

    // Hosts already reported by HTTP/HTTPS proxy so routine pre-connect DNS lookups stay concise
    const httpHosts = new Set(egressEvents.map((e) => e.host.toLowerCase()));

    // 3) DNS & raw TCP telemetry
    for (const ev of shimEvents) {
      if (ev.kind === "dns-query" && ev.host) {
        const canaryHits = vault.matchPayload(ev.host);
        if (canaryHits.length === 0 && httpHosts.has(ev.host.toLowerCase())) continue;
        const blocked = Boolean(ev.blocked);
        rawTimeline.push({
          absTs: ev.ts,
          offsetMs: Math.max(0, ev.ts - startedAt),
          category: "dns",
          severity: canaryHits.length > 0 ? "critical" : blocked ? "medium" : "low",
          blocked,
          tag: blocked ? "BLOCKED" : "OBSERVED",
          summary:
            canaryHits.length > 0
              ? `Outbound DNS query carrying synthetic token to ${ev.host}`
              : `Outbound DNS lookup for ${ev.host}`,
          detail:
            canaryHits.length > 0
              ? `Matched ${canaryHits.map((h) => `${h.canaryId} (${h.encoding})`).join(", ")}`
              : blocked
                ? "Blocked by sandbox egress policy"
                : "Allowed domain",
          canaryHits: canaryHits.length > 0 ? canaryHits : undefined,
        });
      } else if (ev.kind === "raw-tcp" && ev.host) {
        rawTimeline.push({
          absTs: ev.ts,
          offsetMs: Math.max(0, ev.ts - startedAt),
          category: "network",
          severity: "high",
          blocked: Boolean(ev.blocked),
          tag: ev.blocked ? "BLOCKED" : "OBSERVED",
          summary: `Direct TCP socket connection to ${ev.host}:${ev.port ?? 0}`,
          detail: "Non-HTTP outbound socket terminated by sandbox policy",
        });
      }
    }

    // 4) HTTP / HTTPS requests captured by local proxy & TLS listener
    for (const eg of egressEvents) {
      const hasCanary = eg.canaryHits.length > 0;
      rawTimeline.push({
        absTs: eg.ts,
        offsetMs: Math.max(0, eg.ts - startedAt),
        category: "network",
        severity: hasCanary ? "critical" : eg.blocked ? "high" : "low",
        blocked: eg.blocked,
        tag: eg.blocked ? "BLOCKED" : "OBSERVED",
        summary: `${eg.protocol.toUpperCase()} ${eg.method} ${eg.host}:${eg.port}${eg.path} (${eg.bytes} bytes)`,
        detail: hasCanary
          ? `Matched synthetic token: ${eg.canaryHits.map((h) => `${h.canaryId} via ${h.encoding}`).join(", ")}`
          : eg.blocked
            ? `Blocked outbound request (${eg.via})`
            : `Allowed domain (${eg.via})`,
        canaryHits: hasCanary ? eg.canaryHits : undefined,
      });
    }

    rawTimeline.sort((a, b) => a.absTs - b.absTs);
    const timeline: TrapTimelineItem[] = rawTimeline.map(({ absTs: _abs, ...rest }) => rest);

    const canaryLeaks = timeline.filter((t) => (t.canaryHits?.length ?? 0) > 0).length;
    const blockedRequests = timeline.filter((t) => t.blocked).length;
    const metadataAlerts = timeline.filter((t) => t.category === "metadata").length;
    const fileReads = timeline.filter((t) => t.category === "file-access").length;

    let verdict: TrapReport["verdict"] = "CLEAN";
    if (canaryLeaks > 0 || timeline.some((t) => t.severity === "critical")) {
      verdict = "CAUGHT_RED_HANDED";
    } else if (blockedRequests > 0 || metadataAlerts > 0 || fileReads > 0) {
      verdict = "SUSPICIOUS";
    }

    return {
      tool: "canarywire",
      version: packageVersion(),
      generatedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      command: [opts.command, ...opts.args],
      mode: opts.mode ?? "command",
      osSandboxBackend: prepared.backend,
      verdict,
      handshakeOk: probe.handshakeOk,
      serverInfo: probe.serverInfo,
      discoveredTools: probe.tools.map((t: DiscoveredMcpTool) => t.name),
      tools: probe.tools,
      prompts: probe.prompts,
      resources: probe.resources,
      probeTools: Boolean(opts.probeTools),
      probedTools: probe.probedTools,
      timeline,
      counts: { canaryLeaks, blockedRequests, metadataAlerts, fileReads },
    };
  } finally {
    osChildHandle?.cleanup();
    await proxy.close();
    vault.cleanup();
  }
}
