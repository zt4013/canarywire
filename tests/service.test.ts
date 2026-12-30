import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  LAUNCHD_LABEL,
  SYSTEMD_UNIT_NAME,
  WIN32_RUN_KEY,
  WIN32_RUN_VALUE_NAME,
  runService,
} from "../src/commands/service";

describe("Zero-Sudo User-Space Background Service Manager (`canarywire service`, v2.2.0)", () => {
  const tempDirs: string[] = [];
  const makeTempDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "cw-svc-"));
    tempDirs.push(dir);
    return dir;
  };

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("installs, inspects, and uninstalls macOS LaunchAgent plist without sudo", () => {
    const fakeHome = makeTempDir();
    const statePath = join(fakeHome, ".canarywire", "daemon.json");
    const calls: Array<{ cmd: string; args: string[] }> = [];

    const installRes = runService({
      action: "install",
      platform: "darwin",
      home: fakeHome,
      uid: 501,
      isSea: true,
      execPath: "/usr/local/bin/canarywire",
      port: 8799,
      webhookUrls: ["https://hooks.slack.com/services/T00/B00/XXX"],
      webhookSecretEnv: "CW_HOOK_SECRET",
      daemonStatePath: statePath,
      execRunner: (cmd, args) => {
        calls.push({ cmd, args });
        return { ok: true, stdout: "", stderr: "" };
      },
    });

    const plistPath = join(fakeHome, "Library", "LaunchAgents", `${LAUNCHD_LABEL}.plist`);
    expect(installRes.backend).toBe("launchd");
    expect(installRes.installed).toBe(true);
    expect(existsSync(plistPath)).toBe(true);

    const plistContent = readFileSync(plistPath, "utf8");
    expect(plistContent).toContain(`<string>${LAUNCHD_LABEL}</string>`);
    expect(plistContent).toContain("<string>/usr/local/bin/canarywire</string>");
    expect(plistContent).toContain("<string>8799</string>");
    expect(plistContent).toContain("<string>CW_HOOK_SECRET</string>");
    expect(calls.some((c) => c.cmd === "launchctl" && c.args[0] === "bootstrap")).toBe(true);

    // Status reflects installed LaunchAgent
    const statusRes = runService({
      action: "status",
      platform: "darwin",
      home: fakeHome,
      daemonStatePath: statePath,
    });
    expect(statusRes.installed).toBe(true);

    // Uninstall removes plist and calls bootout
    const unRes = runService({
      action: "uninstall",
      platform: "darwin",
      home: fakeHome,
      uid: 501,
      daemonStatePath: statePath,
      execRunner: (cmd, args) => {
        calls.push({ cmd, args });
        return { ok: true, stdout: "", stderr: "" };
      },
    });
    expect(unRes.installed).toBe(false);
    expect(existsSync(plistPath)).toBe(false);
  });

  it("installs Linux systemd --user unit and falls back to background spawn in container/WSL without user bus", () => {
    const fakeHome = makeTempDir();
    const statePath = join(fakeHome, ".canarywire", "daemon.json");
    let spawned = false;

    const installRes = runService({
      action: "install",
      platform: "linux",
      home: fakeHome,
      execPath: "/usr/bin/node",
      cliScriptPath: "/opt/canarywire/dist/cli.js",
      daemonStatePath: statePath,
      execRunner: () => ({ ok: false, stdout: "", stderr: "Failed to connect to bus" }),
      spawner: () => {
        spawned = true;
        return 42424;
      },
    });

    const unitPath = join(fakeHome, ".config", "systemd", "user", SYSTEMD_UNIT_NAME);
    expect(installRes.backend).toBe("systemd-user");
    expect(existsSync(unitPath)).toBe(true);
    expect(spawned).toBe(true);
    expect(installRes.running).toBe(true);
    expect(installRes.pid).toBe(42424);

    const unitText = readFileSync(unitPath, "utf8");
    expect(unitText).toContain("ExecStart=/usr/bin/node /opt/canarywire/dist/cli.js daemon --quiet");

    runService({
      action: "uninstall",
      platform: "linux",
      home: fakeHome,
      daemonStatePath: statePath,
      execRunner: () => ({ ok: true, stdout: "", stderr: "" }),
    });
    expect(existsSync(unitPath)).toBe(false);
  });

  it("manages Windows HKCU Run key via reg.exe without PowerShell/AMSI and honors --dry-run", () => {
    const fakeHome = makeTempDir();
    const statePath = join(fakeHome, ".canarywire", "daemon.json");
    const regStore = new Map<string, string>();
    let spawnedCount = 0;

    const mockRunner = (cmd: string, args: string[]) => {
      expect(cmd).toBe("reg.exe");
      const sub = args[0];
      if (sub === "add") {
        const dIdx = args.indexOf("/d");
        regStore.set(WIN32_RUN_VALUE_NAME, args[dIdx + 1] ?? "");
        return { ok: true, stdout: "The operation completed successfully.", stderr: "" };
      }
      if (sub === "query") {
        if (regStore.has(WIN32_RUN_VALUE_NAME)) {
          return {
            ok: true,
            stdout: `${WIN32_RUN_KEY}\n    ${WIN32_RUN_VALUE_NAME}    REG_SZ    ${regStore.get(WIN32_RUN_VALUE_NAME)}`,
            stderr: "",
          };
        }
        return { ok: false, stdout: "", stderr: "ERROR: Unable to find the specified registry key or value." };
      }
      if (sub === "delete") {
        regStore.delete(WIN32_RUN_VALUE_NAME);
        return { ok: true, stdout: "", stderr: "" };
      }
      return { ok: false, stdout: "", stderr: "unknown" };
    };

    // Dry run touches nothing
    const dry = runService({
      action: "install",
      platform: "win32",
      home: fakeHome,
      dryRun: true,
      execPath: "C:\\Program Files\\nodejs\\node.exe",
      cliScriptPath: "C:\\Tools\\CanaryWire\\dist\\cli.js",
      daemonStatePath: statePath,
      execRunner: mockRunner,
      spawner: () => {
        spawnedCount++;
        return 9999;
      },
    });
    expect(dry.dryRun).toBe(true);
    expect(dry.installed).toBe(false);
    expect(regStore.size).toBe(0);
    expect(spawnedCount).toBe(0);

    // Real install writes HKCU Run key (properly quoting spaces) & spawns daemon
    const live = runService({
      action: "install",
      platform: "win32",
      home: fakeHome,
      execPath: "C:\\Program Files\\nodejs\\node.exe",
      cliScriptPath: "C:\\Tools\\CanaryWire\\dist\\cli.js",
      daemonStatePath: statePath,
      execRunner: mockRunner,
      spawner: () => {
        spawnedCount++;
        return 8877;
      },
    });
    expect(live.installed).toBe(true);
    expect(live.running).toBe(true);
    expect(regStore.get(WIN32_RUN_VALUE_NAME)).toContain('"C:\\Program Files\\nodejs\\node.exe"');

    // If daemon.json indicates already running, status reports running
    writeFileSync(
      statePath,
      JSON.stringify({
        pid: process.pid,
        url: "http://127.0.0.1:8788",
        token: "tok",
        startedAt: new Date().toISOString(),
        version: "2.2.0",
      }),
      "utf8",
    );
    const st = runService({
      action: "status",
      platform: "win32",
      home: fakeHome,
      daemonStatePath: statePath,
      execRunner: mockRunner,
    });
    expect(st.installed).toBe(true);
    expect(st.running).toBe(true);
    expect(st.daemonUrl).toBe("http://127.0.0.1:8788");
  });

  it("captures background daemon stderr to daemon.log and flags dead-on-arrival daemon spawns", async () => {
    const fakeHome = makeTempDir();
    const statePath = join(fakeHome, ".canarywire", "daemon.json");
    const crashScript = join(fakeHome, "crash-daemon.mjs");
    writeFileSync(
      crashScript,
      'process.stderr.write("EADDRINUSE: port 8788 already bound\\n"); process.exit(1);\n',
      "utf8",
    );

    // 1. Verify pidChecker flags an immediately exited background daemon cleanly
    const deadRes = runService({
      action: "install",
      platform: "linux",
      home: fakeHome,
      execPath: process.execPath,
      cliScriptPath: crashScript,
      daemonStatePath: statePath,
      execRunner: () => ({ ok: false, stdout: "", stderr: "no user bus" }),
      spawner: () => 55443,
      pidChecker: () => false,
    });
    expect(deadRes.installed).toBe(true);
    expect(deadRes.running).toBe(false);
    expect(deadRes.detail).toContain("exited during startup");

    // 1b. Verify undefined spawn return reports failure instead of success
    const spawnFailRes = runService({
      action: "install",
      platform: "linux",
      home: fakeHome,
      execPath: process.execPath,
      cliScriptPath: crashScript,
      daemonStatePath: statePath,
      execRunner: () => ({ ok: false, stdout: "", stderr: "no user bus" }),
      spawner: () => undefined,
    });
    expect(spawnFailRes.running).toBe(false);
    expect(spawnFailRes.detail).toContain("failed to spawn");

    // 1c. Verify uninstall --dry-run reports real installed state
    const unDry = runService({
      action: "uninstall",
      platform: "linux",
      home: fakeHome,
      dryRun: true,
      daemonStatePath: statePath,
      execRunner: () => ({ ok: true, stdout: "", stderr: "" }),
    });
    expect(unDry.dryRun).toBe(true);
    expect(unDry.installed).toBe(true);

    // 2. Verify real defaultBackgroundSpawner writes child stderr into ~/.canarywire/logs/daemon.log
    runService({
      action: "install",
      platform: "linux",
      home: fakeHome,
      execPath: process.execPath,
      cliScriptPath: crashScript,
      daemonStatePath: statePath,
      execRunner: () => ({ ok: false, stdout: "", stderr: "no user bus" }),
    });
    const logFile = join(fakeHome, ".canarywire", "logs", "daemon.log");
    const deadline = Date.now() + 3000;
    let logText = "";
    while (Date.now() < deadline) {
      if (existsSync(logFile)) {
        logText = readFileSync(logFile, "utf8");
        if (logText.includes("EADDRINUSE")) break;
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(logText).toContain("EADDRINUSE: port 8788 already bound");
  });
});
