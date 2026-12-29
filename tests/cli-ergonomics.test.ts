import { spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const cliPath = resolve(process.cwd(), "dist", "cli.js");

function runCli(args: string[]) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    encoding: "utf8",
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

  it("renders focused subcommand --help with USAGE and EXAMPLES for every command", () => {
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
      expect(res.stdout).toContain(`canarywire `);
      expect(res.stdout).toContain("USAGE");
      expect(res.stdout).toContain("EXAMPLES");
      expect(res.stdout).toContain(`canarywire ${cmd}`);
    }

    // Subcommand help stays focused instead of dumping every unrelated command section
    const scanHelp = runCli(["scan", "--help"]);
    expect(scanHelp.stdout).toContain("SCAN OPTIONS");
    expect(scanHelp.stdout).not.toContain("PROXY OPTIONS");
  });
});
