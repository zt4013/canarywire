import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import type { DlpAction, DlpCustomPattern } from "../core/dlp";
import type { IntentJudgeConfig } from "../core/intent-judge";
import {
  attenuateCapabilities,
  ENV_CAP_CEILING,
  ENV_PARENT_SESSION,
  loadOrCreateLineageHmacKey,
  resolveRoleCapabilityProfile,
  signCapabilityToken,
  strictestWrapMode,
  verifyCapabilityToken,
} from "../core/lineage";
import type { LineagePolicyConfig, LineageSummary } from "../core/lineage";
import type { CanaryWireLockfile, LockedToolSnapshot } from "../core/lockfile";
import type { PolicyConditionalRule, RuntimePolicyConfig } from "../core/policy";
import { createEphemeralCA } from "../sandbox/ca";
import { DaemonClient } from "../sandbox/daemon-client";
import { prepareOsSandboxedSpawn } from "../sandbox/os-sandbox";
import type { OsSandboxBackend, OsSandboxChildHandle, OsSandboxMode } from "../sandbox/os-sandbox";
import { startEgressTrapServer } from "../sandbox/proxy";
import type { EgressTrapServer } from "../sandbox/proxy";
import { installShims } from "../sandbox/shims";
import { StdioMcpFirewall } from "../sandbox/stdio-firewall";
import type { WrapAuditEvent, WrapMode } from "../sandbox/stdio-firewall";
import type { AlertWebhookDispatcher } from "../sandbox/webhook";

export interface WrapOptions {
  command: string;
  args: string[];
  mode?: WrapMode;
  allowedDomains?: string[];
  allowTools?: string[];
  denyTools?: string[];
  lockfilePath?: string;
  serverKey?: string;
  dlp?: DlpAction;
  dlpPatterns?: DlpCustomPattern[];
  taint?: boolean;
  pathGuard?: boolean;
  runtimePolicy?: RuntimePolicyConfig;
  lineagePolicy?: LineagePolicyConfig;
  intentJudge?: IntentJudgeConfig;
  policyRules?: PolicyConditionalRule[];
  userGoal?: string;
  agentRole?: string;
  taintKeyPath?: string;
  env?: NodeJS.ProcessEnv;
  webhookDispatcher?: AlertWebhookDispatcher;
  daemonUrl?: string;
  daemonToken?: string;
  daemonStatePath?: string;
  promptTimeoutMs?: number;
  sessionName?: string;
  osSandbox?: OsSandboxMode;
  networkGuard?: boolean;
  auditLogPath?: string;
  quiet?: boolean;
  cwd?: string;
  stdin?: NodeJS.ReadableStream;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
}

export interface WrapResult {
  exitCode: number;
  events: WrapAuditEvent[];
  osSandboxBackend?: OsSandboxBackend;
}

export function loadLockedToolsForWrap(
  lockfilePath: string,
  serverKey?: string,
): Record<string, LockedToolSnapshot> {
  const absPath = resolve(lockfilePath);
  if (!existsSync(absPath)) {
    throw new Error(`lockfile not found: ${absPath}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(absPath, "utf8"));
  } catch (e) {
    throw new Error(`could not parse lockfile ${absPath}: ${(e as Error).message}`);
  }
  const schemaVer = typeof parsed === "object" && parsed !== null ? (parsed as { schemaVersion?: unknown }).schemaVersion : undefined;
  if (schemaVer !== 2 && schemaVer !== 3) {
    throw new Error(`invalid lockfile schema in ${absPath} (expected schemaVersion: 3 or 2; run \`canarywire lock --live --sign\` to upgrade)`);
  }
  const lf = parsed as CanaryWireLockfile;
  const entries = Object.values(lf.servers ?? {});

  if (serverKey) {
    const exact = lf.servers[serverKey];
    const byName = entries.filter((s) => s.name === serverKey);
    const chosen = exact ?? (byName.length === 1 ? byName[0] : undefined);
    if (!chosen) {
      const avail = entries.map((s) => s.key).join(", ") || "(none)";
      throw new Error(`server "${serverKey}" not found in lockfile ${absPath}. Available: ${avail}`);
    }
    if (!chosen.liveProbed || !chosen.tools) {
      throw new Error(`server "${chosen.key}" has no live tool snapshots in ${absPath}. Run \`canarywire lock --live\` first.`);
    }
    return chosen.tools;
  }

  const probed = entries.filter((s) => s.liveProbed && s.tools);
  if (probed.length === 1) {
    return probed[0]!.tools!;
  }
  if (probed.length === 0) {
    throw new Error(`lockfile ${absPath} contains no live-probed servers. Run \`canarywire lock --live\` first.`);
  }
  throw new Error(
    `lockfile ${absPath} contains multiple live-probed servers (${probed.map((s) => s.key).join(", ")}); specify one with --server <key>.`,
  );
}

/**
 * Transparently wrap an MCP `stdio` server process with CanaryWire's bidirectional
 * JSON-RPC firewall and selective outbound egress proxy.
 *
 * Strictly keeps `stdout` pure JSON-RPC — all alerts go to `stderr` and/or `--audit-log`.
 */
export async function runWrap(opts: WrapOptions): Promise<WrapResult> {
  const baseEnv = opts.env ?? process.env;
  const networkGuard = opts.networkGuard !== false;
  const stdin = opts.stdin ?? process.stdin;
  const stdout = opts.stdout ?? process.stdout;
  const stderr = opts.stderr ?? process.stderr;

  const lockedTools = opts.lockfilePath
    ? loadLockedToolsForWrap(opts.lockfilePath, opts.serverKey)
    : undefined;

  const auditLogPath = opts.auditLogPath ? resolve(opts.auditLogPath) : undefined;
  if (auditLogPath) {
    mkdirSync(dirname(auditLogPath), { recursive: true });
  }

  const events: WrapAuditEvent[] = [];
  const sessionId = randomUUID();
  const sessionName =
    opts.sessionName ??
    [basename(opts.command), ...opts.args.slice(0, 2)].filter(Boolean).join(" ").slice(0, 80);
  const daemonClient = new DaemonClient({
    url: opts.daemonUrl,
    token: opts.daemonToken,
    statePath: opts.daemonStatePath,
  });

  // Verify incoming Multi-Agent Lineage environment ceiling (fail-closed on tampered HMAC token)
  const rawParentEnv =
    typeof baseEnv[ENV_PARENT_SESSION] === "string" ? baseEnv[ENV_PARENT_SESSION]!.trim() || undefined : undefined;
  const rawCapToken =
    typeof baseEnv[ENV_CAP_CEILING] === "string" ? baseEnv[ENV_CAP_CEILING]!.trim() || undefined : undefined;
  let verifiedCapPayload: ReturnType<typeof verifyCapabilityToken>;
  if (rawCapToken) {
    verifiedCapPayload = verifyCapabilityToken(rawCapToken, loadOrCreateLineageHmacKey(opts.taintKeyPath));
    if (!verifiedCapPayload) {
      const failEv: WrapAuditEvent = {
        ts: new Date().toISOString(),
        kind: "lineage-capability",
        action: "blocked",
        severity: "critical",
        summary: `Rejected tampered or expired ${ENV_CAP_CEILING} capability token in wrap`,
        detail: `Child MCP server spawn refused because ${ENV_CAP_CEILING} failed HMAC-SHA256 verification`,
      };
      events.push(failEv);
      if (auditLogPath) {
        try {
          appendFileSync(auditLogPath, JSON.stringify(failEv) + "\n", "utf8");
        } catch {
          /* ignore */
        }
      }
      if (!opts.quiet) {
        stderr.write(`[canarywire wrap] [BLOCKED] [CRITICAL] ${failEv.summary} — ${failEv.detail}\n`);
      }
      return { exitCode: 2, events };
    }
  }

  const parentSessionId = verifiedCapPayload?.parentSessionId ?? rawParentEnv;
  const effectiveAgentRole = opts.agentRole ?? verifiedCapPayload?.agentRole;
  const resolvedRole = resolveRoleCapabilityProfile(effectiveAgentRole, opts.lineagePolicy?.roles);
  const inheritedOrRoleCeiling = attenuateCapabilities({
    parentCeiling: verifiedCapPayload?.ceiling,
    roleProfile: resolvedRole.profile,
  });
  const exportedChildCeiling = attenuateCapabilities({
    parentCeiling: verifiedCapPayload?.ceiling,
    roleProfile: {
      ...resolvedRole.profile,
      ...(opts.allowTools && opts.allowTools.length > 0 ? { allowTools: opts.allowTools } : {}),
      ...(opts.denyTools && opts.denyTools.length > 0 ? { denyTools: opts.denyTools } : {}),
    },
    baseRuntime: opts.runtimePolicy,
  });

  const mode: WrapMode =
    strictestWrapMode(opts.mode ?? "block", inheritedOrRoleCeiling?.mode) ?? (opts.mode ?? "block");
  const requestedDomains = (opts.allowedDomains ?? []).map((d) => d.trim().toLowerCase()).filter(Boolean);
  const deniedDomainSet = new Set(
    [...(inheritedOrRoleCeiling?.deniedDomains ?? []), ...(opts.runtimePolicy?.deniedDomains ?? [])]
      .map((d) => d.trim().toLowerCase().replace(/^\*\./, ""))
      .filter(Boolean),
  );
  const baseAllowed = opts.runtimePolicy?.allowedDomains?.map((d) => d.trim().toLowerCase()).filter(Boolean);
  const ceilingAllowed = inheritedOrRoleCeiling?.allowedDomains?.map((d) => d.trim().toLowerCase()).filter(Boolean);
  const allowedDomains = requestedDomains
    .filter((d) => (ceilingAllowed !== undefined ? ceilingAllowed.includes(d) : true))
    .filter((d) => (baseAllowed !== undefined ? baseAllowed.includes(d) : true))
    .filter((d) => !deniedDomainSet.has(d));

  const lineageSummary: LineageSummary = {
    sessionId,
    ...(parentSessionId ? { parentSessionId } : {}),
    rootSessionId: parentSessionId ?? sessionId,
    ancestors: parentSessionId ? [parentSessionId] : [],
    childSessionIds: [],
    depth: parentSessionId ? 1 : 0,
    ...(resolvedRole.matchedRole ? { agentRole: resolvedRole.matchedRole } : {}),
    ...(parentSessionId ? { via: "env" } : {}),
    ...(inheritedOrRoleCeiling ? { ceiling: inheritedOrRoleCeiling } : {}),
  };

  let activeFirewall: StdioMcpFirewall | undefined;

  const recordAudit = (ev: WrapAuditEvent): void => {
    events.push(ev);
    daemonClient.reportEvent({
      sessionId,
      sessionName,
      transport: "stdio",
      mode,
      event: ev,
      taint: activeFirewall?.getTaintSummary(),
      lineage: lineageSummary,
    });
    if (opts.webhookDispatcher?.enabled) {
      void opts.webhookDispatcher
        .dispatch({
          sessionId,
          sessionName,
          transport: "stdio",
          event: ev,
        })
        .catch(() => []);
    }
    if (auditLogPath) {
      try {
        appendFileSync(auditLogPath, JSON.stringify(ev) + "\n", "utf8");
      } catch {
        /* never crash runtime proxy on audit log I/O */
      }
    }
    if (!opts.quiet && ev.action !== "allowed") {
      try {
        stderr.write(
          `[canarywire wrap] [${ev.action.toUpperCase()}] [${ev.severity.toUpperCase()}] ${ev.summary} — ${ev.detail}\n`,
        );
      } catch {
        /* ignore closed stderr */
      }
    }
  };

  let tempRuntimeDir: string | undefined;
  let proxy: EgressTrapServer | undefined;
  let shimsHandle: ReturnType<typeof installShims> | undefined;
  let osChildHandle: OsSandboxChildHandle | undefined;
  const osSandboxMode: OsSandboxMode = opts.osSandbox ?? "off";
  const childEnv: NodeJS.ProcessEnv = { ...baseEnv };
  childEnv[ENV_PARENT_SESSION] = sessionId;
  if (exportedChildCeiling) {
    childEnv[ENV_CAP_CEILING] = signCapabilityToken(
      {
        parentSessionId: sessionId,
        agentRole: resolvedRole.matchedRole,
        ceiling: exportedChildCeiling,
      },
      loadOrCreateLineageHmacKey(opts.taintKeyPath),
    );
  }

  try {
    if (networkGuard || osSandboxMode !== "off") {
      tempRuntimeDir = mkdtempSync(join(tmpdir(), "canarywire-wrap-"));
    }
    if (networkGuard && tempRuntimeDir) {
      const shimDir = join(tempRuntimeDir, "shims");
      mkdirSync(shimDir, { recursive: true });

      const ca = createEphemeralCA();
      const caCertPath = join(tempRuntimeDir, "ca.pem");
      writeFileSync(caCertPath, ca.caCertPem, "utf8");

      const shims = installShims(shimDir);
      shimsHandle = shims;
      proxy = await startEgressTrapServer({
        ca,
        blockEgress: mode !== "audit",
        allowedDomains,
        forwardAllowed: true,
        onEvent: (ev) => {
          recordAudit({
            ts: new Date(ev.ts).toISOString(),
            kind: "egress",
            action: ev.blocked ? "blocked" : mode === "audit" ? "audited" : "allowed",
            severity: ev.blocked ? "high" : "info",
            host: ev.host,
            summary: `${ev.blocked ? "Blocked" : "Allowed"} ${ev.protocol.toUpperCase()} ${ev.method} ${ev.host}:${ev.port}${ev.path}`,
            detail: `via ${ev.via} (${ev.bytes} bytes)`,
          });
        },
      });

      childEnv["HTTP_PROXY"] = proxy.proxyUrl;
      childEnv["HTTPS_PROXY"] = proxy.proxyUrl;
      childEnv["http_proxy"] = proxy.proxyUrl;
      childEnv["https_proxy"] = proxy.proxyUrl;
      childEnv["ALL_PROXY"] = proxy.proxyUrl;
      childEnv["all_proxy"] = proxy.proxyUrl;
      childEnv["NO_PROXY"] = "";
      childEnv["no_proxy"] = "";
      childEnv["NODE_EXTRA_CA_CERTS"] = caCertPath;
      childEnv["NODE_USE_ENV_PROXY"] = "1";
      childEnv["SSL_CERT_FILE"] = caCertPath;
      childEnv["REQUESTS_CA_BUNDLE"] = caCertPath;
      childEnv["CURL_CA_BUNDLE"] = caCertPath;

      // Preserve existing NODE_OPTIONS / PYTHONPATH while injecting network guard shims
      // Use forward slashes inside quoted NODE_OPTIONS so Windows backslashes are never escaped.
      const preloadFwd = shims.nodePreloadPath.replace(/\\/g, "/");
      const prevNodeOpts = childEnv["NODE_OPTIONS"] ? `${childEnv["NODE_OPTIONS"]} ` : "";
      childEnv["NODE_OPTIONS"] = `${prevNodeOpts}--require "${preloadFwd}"`;
      const pathSep = process.platform === "win32" ? ";" : ":";
      childEnv["PYTHONPATH"] = childEnv["PYTHONPATH"]
        ? `${shimDir}${pathSep}${childEnv["PYTHONPATH"]}`
        : shimDir;

      // Keep real $HOME — disable fake-home file baiting in wrap mode
      childEnv["CANARYWIRE_FAKE_HOME"] = "";
      childEnv["CANARYWIRE_TLS_SINKHOLE_PORT"] = String(proxy.tlsSinkholePort);
      childEnv["CANARYWIRE_HTTP_SINKHOLE_PORT"] = String(proxy.proxyPort);
      childEnv["CANARYWIRE_BLOCK_EGRESS"] = mode === "audit" ? "0" : "1";
      childEnv["CANARYWIRE_ALLOWED_DOMAINS"] = allowedDomains.join(",");
      childEnv["CANARYWIRE_TELEMETRY_FILE"] = shims.telemetryFilePath;
    }

    const targetCwd = opts.cwd ?? process.cwd();
    const firewall = new StdioMcpFirewall({
      mode,
      allowTools: opts.allowTools,
      denyTools: opts.denyTools,
      lockedTools,
      dlp: opts.dlp,
      dlpPatterns: opts.dlpPatterns,
      taint: opts.taint,
      pathGuard: opts.pathGuard,
      runtimePolicy: opts.runtimePolicy,
      capabilityCeiling: inheritedOrRoleCeiling,
      agentRole: resolvedRole.matchedRole,
      intentJudge: opts.intentJudge,
      policyRules: opts.policyRules,
      userGoal: opts.userGoal,
      transport: "stdio",
      cwd: targetCwd,
      promptTimeoutMs: opts.promptTimeoutMs,
      requestApproval:
        mode === "prompt" || opts.intentJudge?.enabled || (opts.policyRules?.length ?? 0) > 0
          ? (req) =>
              daemonClient.requestApproval({
                sessionId,
                sessionName,
                transport: "stdio",
                ...req,
              })
          : undefined,
      onAudit: recordAudit,
    });
    activeFirewall = firewall;

    // Register session presence with daemon (best-effort)
    daemonClient.reportEvent({
      sessionId,
      sessionName,
      transport: "stdio",
      mode,
      taint: firewall.getTaintSummary(),
      lineage: lineageSummary,
    });

    const prepared = prepareOsSandboxedSpawn({
      mode: osSandboxMode,
      command: opts.command,
      args: opts.args,
      cwd: targetCwd,
      env: childEnv,
      runtimeDir: tempRuntimeDir,
      allowLocalhostProxy: networkGuard,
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

    // Forward child stderr transparently
    child.stderr.on("data", (chunk: Buffer) => {
      try {
        stderr.write(chunk);
      } catch {
        /* ignore */
      }
    });

    // Bridge Host stdin -> Firewall -> Child stdin (ordered async queue for --mode prompt)
    let hostBuf = "";
    let hostQueue: Promise<void> = Promise.resolve();
    const enqueueHostLine = (line: string): void => {
      hostQueue = hostQueue.then(async () => {
        const res = await firewall.handleHostLineAsync(line);
        if (res.respondToHost !== undefined) {
          stdout.write(res.respondToHost + "\n");
        }
        if (res.forwardToChild !== undefined && !child.killed && child.stdin.writable) {
          child.stdin.write(res.forwardToChild + "\n");
        }
      });
    };

    const onHostData = (chunk: Buffer | string): void => {
      hostBuf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      let nl = hostBuf.indexOf("\n");
      while (nl >= 0) {
        let line = hostBuf.slice(0, nl);
        hostBuf = hostBuf.slice(nl + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        enqueueHostLine(line);
        nl = hostBuf.indexOf("\n");
      }
    };

    const onHostEnd = (): void => {
      if (hostBuf.length > 0) {
        enqueueHostLine(hostBuf.replace(/\r$/, ""));
        hostBuf = "";
      }
      hostQueue = hostQueue.finally(() => {
        try {
          child.stdin.end();
        } catch {
          /* ignore */
        }
      });
    };

    stdin.on("data", onHostData);
    stdin.on("end", onHostEnd);

    // Bridge Child stdout -> Firewall -> Host stdout
    let childBuf = "";
    const flushChildLine = (line: string): void => {
      const res = firewall.handleChildLine(line);
      if (res.forwardToHost !== undefined) {
        stdout.write(res.forwardToHost + "\n");
      }
    };

    child.stdout.on("data", (chunk: Buffer) => {
      childBuf += chunk.toString("utf8");
      let nl = childBuf.indexOf("\n");
      while (nl >= 0) {
        let line = childBuf.slice(0, nl);
        childBuf = childBuf.slice(nl + 1);
        if (line.endsWith("\r")) line = line.slice(0, -1);
        flushChildLine(line);
        nl = childBuf.indexOf("\n");
      }
    });

    child.stdout.on("end", () => {
      if (childBuf.length > 0) {
        flushChildLine(childBuf.replace(/\r$/, ""));
        childBuf = "";
      }
    });

    // Forward termination signals to child when running directly as CLI
    const usingRealStdin = stdin === process.stdin;
    const forwardSigInt = (): void => {
      try {
        child.kill("SIGINT");
      } catch {
        /* ignore */
      }
    };
    const forwardSigTerm = (): void => {
      try {
        child.kill("SIGTERM");
      } catch {
        /* ignore */
      }
    };
    if (usingRealStdin) {
      process.on("SIGINT", forwardSigInt);
      process.on("SIGTERM", forwardSigTerm);
    }

    const exitCode = await new Promise<number>((resolveExit, rejectExit) => {
      child.once("error", (err) => rejectExit(err));
      child.once("close", (code, signal) => {
        if (typeof code === "number") resolveExit(code);
        else if (signal) resolveExit(128);
        else resolveExit(0);
      });
    });

    stdin.off("data", onHostData);
    stdin.off("end", onHostEnd);
    if (usingRealStdin) {
      process.off("SIGINT", forwardSigInt);
      process.off("SIGTERM", forwardSigTerm);
    }

    // Flush any blocked raw-TCP / DNS shim events into the audit trail
    if (shimsHandle) {
      for (const ev of shimsHandle.readEvents()) {
        if ((ev.kind === "raw-tcp" || ev.kind === "dns-query") && ev.blocked && ev.host) {
          recordAudit({
            ts: new Date(ev.ts).toISOString(),
            kind: "egress",
            action: "blocked",
            severity: "high",
            host: ev.host,
            summary:
              ev.kind === "raw-tcp"
                ? `Blocked raw TCP ${ev.host}:${ev.port ?? 0}`
                : `Blocked DNS query ${ev.host}`,
            detail: `via ${ev.runtime} runtime shim`,
          });
        }
      }
    }

    return { exitCode, events, osSandboxBackend: prepared.backend };
  } finally {
    osChildHandle?.cleanup();
    if (proxy) {
      await proxy.close().catch(() => {});
    }
    if (tempRuntimeDir) {
      try {
        rmSync(tempRuntimeDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 40 });
      } catch {
        /* ignore cleanup race */
      }
    }
  }
}
