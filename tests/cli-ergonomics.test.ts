import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const cliPath = resolve(process.cwd(), "dist", "cli.js");
const tempDirs: string[] = [];

afterAll(() => {
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true });
  }
});

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function runCli(args: string[]) {
  const isoHome = makeTempDir("cw-cli-ergo-home-");
  return spawnSync(process.execPath, [cliPath, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      HOME: isoHome,
      USERPROFILE: isoHome,
      CANARYWIRE_DAEMON_STATE: join(isoHome, ".canarywire", "daemon.json"),
      CANARYWIRE_ROUTES_PATH: join(isoHome, ".canarywire", "routes.json"),
      CANARYWIRE_HOOK_SESSIONS_DIR: join(isoHome, ".canarywire", "hook-sessions"),
    },
  });
}

describe("CLI per-command flag validation & layered --help ergonomics", () => {
  it("rejects wrong-command flags and dead flags with exit code 64 and actionable guidance", () => {
    const doctorDryRun = runCli(["doctor", "--dry-run"]);
    expect(doctorDryRun.status).toBe(64);
    expect(doctorDryRun.stderr).toContain("unsupported option '--dry-run' for 'doctor'");
    expect(doctorDryRun.stderr).toContain("canarywire doctor --help");

    const scanIsolate = runCli(["scan", "--isolate"]);
    expect(scanIsolate.status).toBe(64);
    expect(scanIsolate.stderr).toContain("unsupported option '--isolate' for 'scan'");

    const lockHtml = runCli(["lock", "--html"]);
    expect(lockHtml.status).toBe(64);
    expect(lockHtml.stderr).toContain("unsupported option '--html' for 'lock'");

    const deadTaint = runCli(["wrap", "--taint", "--", "node", "-v"]);
    expect(deadTaint.status).toBe(64);
  });

  it("validates --mode in `daemon` and validates/forwards --webhook-format in `service`", () => {
    const badDaemonMode = runCli(["daemon", "--mode", "bogus"]);
    expect(badDaemonMode.status).toBe(64);
    expect(badDaemonMode.stderr).toContain("--mode must be one of: block, sanitize, audit, prompt");

    const badSvcWebhookFmt = runCli(["service", "install", "--dry-run", "--webhook-format", "bogus"]);
    expect(badSvcWebhookFmt.status).toBe(64);
    expect(badSvcWebhookFmt.stderr).toContain("--webhook-format must be one of");

    const okSvcWebhookFmt = runCli([
      "service",
      "install",
      "--dry-run",
      "--webhook",
      "https://hooks.slack.com/services/T00/B00/XXX",
      "--webhook-format",
      "feishu",
      "--json",
    ]);
    expect(okSvcWebhookFmt.status).toBe(0);
    const parsed = JSON.parse(okSvcWebhookFmt.stdout) as { commandLine: string };
    expect(parsed.commandLine).toContain("--webhook-format");
    expect(parsed.commandLine).toContain("feishu");
  });

  it("renders strictly per-command --help (and `help <cmd>`) without advertising rejected flags", () => {
    const commands = [
      "scan",
      "trap",
      "wrap",
      "proxy",
      "hook",
      "daemon",
      "service",
      "lock",
      "verify",
      "init",
      "unwrap",
      "doctor",
    ] as const;

    for (const cmd of commands) {
      const res = runCli([cmd, "--help"]);
      expect(res.status).toBe(0);
      expect(res.stdout).toContain(`${cmd.toUpperCase()} OPTIONS`);
      expect(res.stdout).toContain("USAGE");
      expect(res.stdout).toContain("EXAMPLES");
    }

    expect(runCli(["doctor", "--help"]).stdout).not.toContain("--dry-run");
    expect(runCli(["daemon", "--help"]).stdout).not.toContain("--dry-run");
    expect(runCli(["service", "--help"]).stdout).not.toContain("--route ");
    expect(runCli(["lock", "--help"]).stdout).not.toContain("--public-key");
    expect(runCli(["verify", "--help"]).stdout).not.toContain("--sign");

    const helpSubcmd = runCli(["help", "doctor"]);
    expect(helpSubcmd.status).toBe(0);
    expect(helpSubcmd.stdout).toContain("DOCTOR OPTIONS");
    expect(runCli(["help"]).status).toBe(0);
  });

  it("unifies `-o/--out` report file output across `lock --json` and `verify`", () => {
    const dir = makeTempDir("cw-cli-out-");
    const skillDir = join(dir, "skills");
    mkdirSync(skillDir, { recursive: true });
    writeFileSync(join(skillDir, "SKILL.md"), "# Clean Skill\nSafe content.\n", "utf8");

    const lockPath = join(dir, "canarywire.lock.json");
    const lockReportPath = join(dir, "lock-report.json");
    const verifyTextPath = join(dir, "verify-report.txt");

    const lockRes = runCli(["lock", skillDir, "-f", lockPath, "--json", "-o", lockReportPath]);
    expect(lockRes.status).toBe(0);
    expect(lockRes.stdout).toBe("");
    expect(lockRes.stderr).toContain("Wrote JSON lock report:");
    expect(existsSync(lockPath)).toBe(true);
    expect(existsSync(lockReportPath)).toBe(true);

    const lockFileObj = JSON.parse(readFileSync(lockPath, "utf8")) as { schemaVersion: number };
    const reportFileObj = JSON.parse(readFileSync(lockReportPath, "utf8")) as {
      written: boolean;
      counts: { files: number };
    };
    expect(lockFileObj.schemaVersion).toBe(3);
    expect(reportFileObj.written).toBe(true);
    expect(reportFileObj.counts.files).toBe(1);

    const verifyRes = runCli(["verify", skillDir, "-f", lockPath, "-o", verifyTextPath, "--ascii"]);
    expect(verifyRes.status).toBe(0);
    expect(verifyRes.stdout).toBe("");
    expect(verifyRes.stderr).toContain("Wrote verify report:");
    expect(readFileSync(verifyTextPath, "utf8")).toContain("CANARYWIRE VERIFY");

    // `scan --update-baseline` keeps stdout pure and rejects `-o/--out` with exit 64
    const baseDir = makeTempDir("cw-cli-ergo-base-");
    const baselinePath = join(baseDir, "canarywire.baseline.json");
    const updConflict = runCli([
      "scan",
      baseDir,
      "--update-baseline",
      "--baseline",
      baselinePath,
      "-o",
      join(baseDir, "report.json"),
    ]);
    expect(updConflict.status).toBe(64);
    expect(updConflict.stderr).toContain("--update-baseline cannot be combined with -o/--out");

    const updOk = runCli(["scan", baseDir, "--update-baseline", "--baseline", baselinePath]);
    expect(updOk.status).toBe(0);
    expect(updOk.stdout).toBe("");
    expect(updOk.stderr).toContain("Wrote baseline");
  });
});
