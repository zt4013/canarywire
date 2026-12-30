import { execFileSync, spawn } from "node:child_process";
import { appendFileSync, chmodSync, closeSync, existsSync, mkdirSync, openSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readDaemonDescriptor } from "../sandbox/daemon-client";
import type { WebhookFormat } from "../sandbox/webhook";
import { makeDisplay, packageVersion } from "./scan";

/**
 * Zero-Sudo User-Space Background Service Manager (`canarywire service`).
 *
 * Installs, uninstalls, and inspects user-level login autostart for `canarywire daemon`
 * so `/mcp/<slug>` remote routes, native hooks RAM taint sharing, and `--mode prompt`
 * stay online across reboots without elevated privileges or extra dependencies:
 * - macOS: `~/Library/LaunchAgents/io.github.zt4013.canarywire.daemon.plist` (`launchctl`)
 * - Linux: `~/.config/systemd/user/canarywire-daemon.service` (`systemctl --user`)
 * - Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`reg.exe`, `shell: false`,
 *   zero inline PowerShell/C# so zero Windows Defender AMSI scan latency) + detached background spawn.
 */

export type ServiceAction = "install" | "uninstall" | "status";
export type ServiceBackend = "launchd" | "systemd-user" | "win32-hkcu-run" | "unsupported";

export const LAUNCHD_LABEL = "io.github.zt4013.canarywire.daemon";
export const SYSTEMD_UNIT_NAME = "canarywire-daemon.service";
export const WIN32_RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
export const WIN32_RUN_VALUE_NAME = "CanaryWireDaemon";

export type ExecRunner = (
  cmd: string,
  args: string[],
) => { ok: boolean; stdout: string; stderr: string };

export type BackgroundSpawner = (cmd: string, args: string[], logPath: string) => number | undefined;

export interface ServiceCommandSpec {
  executable: string;
  args: string[];
}

export interface ServiceOptions {
  action: ServiceAction;
  port?: number;
  host?: string;
  auditLogPath?: string;
  routesPath?: string;
  webhookUrls?: string[];
  webhookFormat?: WebhookFormat;
  webhookSecretEnv?: string;
  dryRun?: boolean;
  redact?: boolean;
  home?: string;
  platform?: NodeJS.Platform;
  isSea?: boolean;
  execPath?: string;
  cliScriptPath?: string;
  daemonStatePath?: string;
  uid?: number;
  execRunner?: ExecRunner;
  spawner?: BackgroundSpawner;
  pidChecker?: (pid: number) => boolean;
}

export interface ServiceReport {
  tool: "canarywire";
  version: string;
  mode: "service";
  action: ServiceAction;
  dryRun: boolean;
  platform: NodeJS.Platform;
  backend: ServiceBackend;
  installed: boolean;
  running: boolean;
  pid?: number;
  daemonUrl?: string;
  definitionPath: string;
  logPath: string;
  commandLine: string;
  detail?: string;
}

function defaultExecRunner(cmd: string, args: string[]): { ok: boolean; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(cmd, args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      timeout: 8000,
    });
    return { ok: true, stdout: stdout ?? "", stderr: "" };
  } catch (e) {
    const err = e as { stdout?: Buffer | string; stderr?: Buffer | string; message?: string };
    const out = typeof err.stdout === "string" ? err.stdout : err.stdout?.toString("utf8") ?? "";
    const errOut =
      typeof err.stderr === "string"
        ? err.stderr
        : err.stderr?.toString("utf8") ?? err.message ?? "";
    return { ok: false, stdout: out, stderr: errOut };
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "EPERM";
  }
}

function defaultBackgroundSpawner(cmd: string, args: string[], logPath: string): number | undefined {
  let logFd: number | undefined;
  try {
    mkdirSync(dirname(logPath), { recursive: true, mode: 0o700 });
    logFd = openSync(logPath, "a", 0o600);
    const child = spawn(cmd, args, {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      windowsHide: true,
      shell: false,
    });
    child.on("error", (err) => {
      try {
        appendFileSync(logPath, `[canarywire service] Daemon spawn error: ${err.message}\n`, {
          encoding: "utf8",
          mode: 0o600,
        });
      } catch {
        /* ignore */
      }
    });
    child.unref();
    return child.pid;
  } catch (err) {
    try {
      appendFileSync(logPath, `[canarywire service] Failed to spawn daemon: ${(err as Error).message}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    } catch {
      /* ignore */
    }
    return undefined;
  } finally {
    if (logFd !== undefined) {
      try {
        closeSync(logFd);
      } catch {
        /* ignore */
      }
    }
  }
}

function resolveDefaultCliScriptPath(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    const candidates = [
      resolve(here, "cli.js"),
      resolve(here, "..", "cli.js"),
      resolve(here, "..", "..", "dist", "cli.js"),
    ];
    for (const candidate of candidates) {
      if (existsSync(candidate)) return candidate;
    }
    return resolve(process.argv[1] ?? "canarywire");
  } catch {
    return resolve(process.argv[1] ?? "canarywire");
  }
}

export function detectServiceBackend(platform: NodeJS.Platform): ServiceBackend {
  if (platform === "darwin") return "launchd";
  if (platform === "linux") return "systemd-user";
  if (platform === "win32") return "win32-hkcu-run";
  return "unsupported";
}

export function resolveServiceDefinitionPath(platform: NodeJS.Platform, home: string): string {
  if (platform === "darwin") {
    return join(home, "Library", "LaunchAgents", `${LAUNCHD_LABEL}.plist`);
  }
  if (platform === "linux") {
    return join(home, ".config", "systemd", "user", SYSTEMD_UNIT_NAME);
  }
  if (platform === "win32") {
    return `${WIN32_RUN_KEY}\\${WIN32_RUN_VALUE_NAME}`;
  }
  return join(home, ".canarywire", "daemon.service");
}

export function buildDaemonCommandSpec(opts: {
  isSea?: boolean;
  execPath?: string;
  cliScriptPath?: string;
  host?: string;
  port?: number;
  auditLogPath?: string;
  routesPath?: string;
  webhookUrls?: string[];
  webhookFormat?: WebhookFormat;
  webhookSecretEnv?: string;
}): ServiceCommandSpec {
  const executable = opts.execPath ?? process.execPath;
  const daemonArgs: string[] = ["daemon", "--quiet"];
  if (opts.host && opts.host !== "127.0.0.1") {
    daemonArgs.push("--host", opts.host);
  }
  if (opts.port !== undefined && opts.port !== 8788) {
    daemonArgs.push("--port", String(opts.port));
  }
  if (opts.routesPath) {
    daemonArgs.push("--routes-file", resolve(opts.routesPath));
  }
  if (opts.auditLogPath) {
    daemonArgs.push("--audit-log", resolve(opts.auditLogPath));
  }
  for (const wh of opts.webhookUrls ?? []) {
    if (wh.trim()) daemonArgs.push("--webhook", wh.trim());
  }
  if (opts.webhookFormat && opts.webhookFormat !== "auto") {
    daemonArgs.push("--webhook-format", opts.webhookFormat);
  }
  if (opts.webhookSecretEnv?.trim()) {
    daemonArgs.push("--webhook-secret-env", opts.webhookSecretEnv.trim());
  }

  if (opts.isSea) {
    return { executable, args: daemonArgs };
  }
  const script = opts.cliScriptPath ?? resolveDefaultCliScriptPath();
  return { executable, args: [script, ...daemonArgs] };
}

function escapeXml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function buildLaunchdPlist(spec: ServiceCommandSpec, logPath: string): string {
  const allArgs = [spec.executable, ...spec.args]
    .map((arg) => `      <string>${escapeXml(arg)}</string>`)
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>${escapeXml(LAUNCHD_LABEL)}</string>
    <key>ProgramArguments</key>
    <array>
${allArgs}
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${escapeXml(logPath)}</string>
    <key>StandardErrorPath</key>
    <string>${escapeXml(logPath)}</string>
    <key>ProcessType</key>
    <string>Background</string>
  </dict>
</plist>
`;
}

function quoteSystemdArg(arg: string): string {
  if (/^[A-Za-z0-9_./:@=-]+$/.test(arg)) return arg;
  return `"${arg.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

export function buildSystemdUserUnit(spec: ServiceCommandSpec, logPath: string): string {
  const execStart = [spec.executable, ...spec.args].map(quoteSystemdArg).join(" ");
  const quotedLog = quoteSystemdArg(logPath);
  return `[Unit]
Description=CanaryWire Local Live Shield & MCP Firewall Daemon
After=default.target

[Service]
Type=simple
ExecStart=${execStart}
Restart=on-failure
RestartSec=3
StandardOutput=append:${quotedLog}
StandardError=append:${quotedLog}

[Install]
WantedBy=default.target
`;
}

function quoteWindowsArg(arg: string): string {
  if (arg.length > 0 && !/[\s"&|<>^()]/.test(arg)) return arg;
  return `"${arg.replace(/"/g, '\\"')}"`;
}

export function buildWindowsRunRegistryValue(spec: ServiceCommandSpec): string {
  return [spec.executable, ...spec.args].map(quoteWindowsArg).join(" ");
}

function isWin32RegistryAutostartInstalled(execRunner: ExecRunner): boolean {
  const res = execRunner("reg.exe", ["query", WIN32_RUN_KEY, "/v", WIN32_RUN_VALUE_NAME]);
  return res.ok && res.stdout.includes(WIN32_RUN_VALUE_NAME);
}

/**
 * Lightweight status helper shared by `canarywire service status` and `canarywire doctor`.
 */
export function inspectServiceStatus(opts: {
  home?: string;
  platform?: NodeJS.Platform;
  daemonStatePath?: string;
  execRunner?: ExecRunner;
} = {}): {
  backend: ServiceBackend;
  installed: boolean;
  running: boolean;
  pid?: number;
  daemonUrl?: string;
  definitionPath: string;
} {
  const home = opts.home ?? homedir();
  const platform = opts.platform ?? process.platform;
  const backend = detectServiceBackend(platform);
  const definitionPath = resolveServiceDefinitionPath(platform, home);
  const runner = opts.execRunner ?? defaultExecRunner;

  let installed = false;
  if (backend === "launchd" || backend === "systemd-user") {
    installed = existsSync(definitionPath);
  } else if (backend === "win32-hkcu-run") {
    installed = isWin32RegistryAutostartInstalled(runner);
  }

  const desc = readDaemonDescriptor(opts.daemonStatePath ?? join(home, ".canarywire", "daemon.json"));
  return {
    backend,
    installed,
    running: Boolean(desc),
    ...(desc ? { pid: desc.pid, daemonUrl: desc.url } : {}),
    definitionPath,
  };
}

export function runService(opts: ServiceOptions): ServiceReport {
  const home = opts.home ?? homedir();
  const platform = opts.platform ?? process.platform;
  const dryRun = Boolean(opts.dryRun);
  const display = makeDisplay(home, opts.redact ?? true);
  const runner = opts.execRunner ?? defaultExecRunner;
  const spawner = opts.spawner ?? defaultBackgroundSpawner;
  const backend = detectServiceBackend(platform);
  const defPathRaw = resolveServiceDefinitionPath(platform, home);
  const shownDefPath = backend === "win32-hkcu-run" ? defPathRaw : display(defPathRaw);
  const logsDir = join(home, ".canarywire", "logs");
  const logPathRaw = join(logsDir, "daemon.log");
  const shownLogPath = display(logPathRaw);
  const statePath = opts.daemonStatePath ?? join(home, ".canarywire", "daemon.json");

  const spec = buildDaemonCommandSpec({
    isSea: opts.isSea,
    execPath: opts.execPath,
    cliScriptPath: opts.cliScriptPath,
    host: opts.host,
    port: opts.port,
    auditLogPath: opts.auditLogPath,
    routesPath: opts.routesPath,
    webhookUrls: opts.webhookUrls,
    webhookFormat: opts.webhookFormat,
    webhookSecretEnv: opts.webhookSecretEnv,
  });
  const commandLine = buildWindowsRunRegistryValue(spec);

  if (backend === "unsupported") {
    const desc = readDaemonDescriptor(statePath);
    return {
      tool: "canarywire",
      version: packageVersion(),
      mode: "service",
      action: opts.action,
      dryRun,
      platform,
      backend,
      installed: false,
      running: Boolean(desc),
      ...(desc ? { pid: desc.pid, daemonUrl: desc.url } : {}),
      definitionPath: shownDefPath,
      logPath: shownLogPath,
      commandLine,
      detail: `Autostart service manager is not supported on platform "${platform}". Run \`canarywire daemon\` directly.`,
    };
  }

  if (opts.action === "status") {
    const st = inspectServiceStatus({
      home,
      platform,
      daemonStatePath: statePath,
      execRunner: runner,
    });
    return {
      tool: "canarywire",
      version: packageVersion(),
      mode: "service",
      action: "status",
      dryRun,
      platform,
      backend,
      installed: st.installed,
      running: st.running,
      ...(st.pid !== undefined ? { pid: st.pid } : {}),
      ...(st.daemonUrl ? { daemonUrl: st.daemonUrl } : {}),
      definitionPath: shownDefPath,
      logPath: shownLogPath,
      commandLine,
    };
  }

  if (opts.action === "install") {
    let detail: string | undefined;
    let spawnedPid: number | undefined;

    if (!dryRun) {
      mkdirSync(logsDir, { recursive: true, mode: 0o700 });
      if (platform !== "win32") {
        try {
          chmodSync(logsDir, 0o700);
        } catch {
          /* ignore */
        }
      }

      if (backend === "launchd") {
        mkdirSync(dirname(defPathRaw), { recursive: true });
        writeFileSync(defPathRaw, buildLaunchdPlist(spec, logPathRaw), { encoding: "utf8", mode: 0o644 });
        const uid = opts.uid ?? (typeof process.getuid === "function" ? process.getuid() : 501);
        runner("launchctl", ["bootout", `gui/${uid}`, defPathRaw]);
        const boot = runner("launchctl", ["bootstrap", `gui/${uid}`, defPathRaw]);
        if (!boot.ok) {
          const fallback = runner("launchctl", ["load", "-w", defPathRaw]);
          if (!fallback.ok) {
            detail = `Plist written; launchctl load reported: ${fallback.stderr.trim() || boot.stderr.trim() || "unavailable"}`;
          }
        }
      } else if (backend === "systemd-user") {
        mkdirSync(dirname(defPathRaw), { recursive: true });
        writeFileSync(defPathRaw, buildSystemdUserUnit(spec, logPathRaw), { encoding: "utf8", mode: 0o644 });
        runner("systemctl", ["--user", "daemon-reload"]);
        const en = runner("systemctl", ["--user", "enable", "--now", SYSTEMD_UNIT_NAME]);
        if (!en.ok) {
          // Container / WSL without systemd --user bus: start daemon in background directly
          spawnedPid = spawner(spec.executable, spec.args, logPathRaw);
          detail =
            spawnedPid !== undefined
              ? `Unit written; systemctl --user unavailable (${en.stderr.trim() || "no user bus"}), started background daemon directly.`
              : `Unit written; systemctl --user unavailable (${en.stderr.trim() || "no user bus"}) and background daemon failed to spawn; inspect ${shownLogPath}.`;
        }
      } else if (backend === "win32-hkcu-run") {
        const reg = runner("reg.exe", [
          "add",
          WIN32_RUN_KEY,
          "/v",
          WIN32_RUN_VALUE_NAME,
          "/t",
          "REG_SZ",
          "/d",
          commandLine,
          "/f",
        ]);
        if (!reg.ok) {
          throw new Error(`Failed to register HKCU autostart key: ${reg.stderr.trim() || "reg.exe failed"}`);
        }
        const existingDesc = readDaemonDescriptor(statePath);
        if (!existingDesc) {
          spawnedPid = spawner(spec.executable, spec.args, logPathRaw);
          if (spawnedPid === undefined) {
            detail = `Autostart registered; background daemon failed to spawn; inspect ${shownLogPath}.`;
          }
        }
      }
    }

    const desc = readDaemonDescriptor(statePath);
    const checkPid = opts.pidChecker ?? (opts.spawner ? () => true : isProcessAlive);
    const spawnedAlive = spawnedPid !== undefined && checkPid(spawnedPid);
    if (spawnedPid !== undefined && !desc && !spawnedAlive) {
      detail = detail
        ? `${detail} Background daemon (PID ${spawnedPid}) exited during startup; inspect ${shownLogPath}.`
        : `Background daemon (PID ${spawnedPid}) exited during startup; inspect ${shownLogPath}.`;
    }
    const installed = dryRun
      ? inspectServiceStatus({ home, platform, daemonStatePath: statePath, execRunner: runner }).installed
      : true;
    const pid = desc?.pid ?? (spawnedAlive ? spawnedPid : undefined);
    const running = dryRun ? Boolean(desc) : Boolean(desc || spawnedAlive);

    return {
      tool: "canarywire",
      version: packageVersion(),
      mode: "service",
      action: "install",
      dryRun,
      platform,
      backend,
      installed,
      running,
      ...(pid !== undefined ? { pid } : {}),
      ...(desc?.url ? { daemonUrl: desc.url } : {}),
      definitionPath: shownDefPath,
      logPath: shownLogPath,
      commandLine,
      ...(detail ? { detail } : {}),
    };
  }

  // uninstall
  let detail: string | undefined;
  const existingDesc = readDaemonDescriptor(statePath);

  if (!dryRun) {
    if (backend === "launchd") {
      const uid = opts.uid ?? (typeof process.getuid === "function" ? process.getuid() : 501);
      if (existsSync(defPathRaw)) {
        runner("launchctl", ["bootout", `gui/${uid}`, defPathRaw]);
        try {
          unlinkSync(defPathRaw);
        } catch {
          /* ignore */
        }
      }
    } else if (backend === "systemd-user") {
      runner("systemctl", ["--user", "disable", "--now", SYSTEMD_UNIT_NAME]);
      if (existsSync(defPathRaw)) {
        try {
          unlinkSync(defPathRaw);
        } catch {
          /* ignore */
        }
      }
      runner("systemctl", ["--user", "daemon-reload"]);
    } else if (backend === "win32-hkcu-run") {
      runner("reg.exe", ["delete", WIN32_RUN_KEY, "/v", WIN32_RUN_VALUE_NAME, "/f"]);
    }

    if (existingDesc?.pid) {
      try {
        process.kill(existingDesc.pid, "SIGTERM");
      } catch {
        /* process may already be stopped */
      }
    }
  } else if (existingDesc) {
    detail = `Would stop running daemon PID ${existingDesc.pid} and remove autostart entry.`;
  }

  const uninstallStatus = dryRun
    ? inspectServiceStatus({ home, platform, daemonStatePath: statePath, execRunner: runner })
    : undefined;

  return {
    tool: "canarywire",
    version: packageVersion(),
    mode: "service",
    action: "uninstall",
    dryRun,
    platform,
    backend,
    installed: uninstallStatus ? uninstallStatus.installed : false,
    running: uninstallStatus ? uninstallStatus.running : false,
    ...(uninstallStatus?.pid !== undefined ? { pid: uninstallStatus.pid } : {}),
    ...(uninstallStatus?.daemonUrl ? { daemonUrl: uninstallStatus.daemonUrl } : {}),
    definitionPath: shownDefPath,
    logPath: shownLogPath,
    commandLine,
    ...(detail ? { detail } : {}),
  };
}
