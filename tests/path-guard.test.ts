import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { startDaemon } from "../src/commands/daemon";
import { evaluateHookEvent } from "../src/commands/hook";
import { inspectToolPathAccess } from "../src/core/path-guard";
import { inspectShellCommand } from "../src/core/shell-guard";
import { StdioMcpFirewall } from "../src/sandbox/stdio-firewall";

describe("Self-Tamper Guard & Runtime Path Capability Engine (v2.2.0)", () => {
  const tempDirs: string[] = [];
  const makeTempDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "cw-pathguard-"));
    tempDirs.push(dir);
    return dir;
  };

  afterEach(() => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks writes to CanaryWire configs, 5-client hook files, .git/hooks, .github/workflows & ~/.ssh (including .. traversal & mixed case)", () => {
    const cwd = "/workspace/app";
    const home = "/Users/alex";

    const blockedTargets = [
      ".canarywirerc.json",
      "src/../../app/.CanaryWireRC.json", // traversal + APFS/NTFS mixed-case evasion!
      "canarywire.lock.json",
      ".claude/settings.json",
      ".cursor/hooks.json",
      ".gemini/settings.json",
      ".windsurf/hooks.json",
      ".agents/hooks.json",
      ".git/hooks/pre-commit",
      ".github/workflows/release.yml",
      "~/.ssh/authorized_keys",
      "~/.zshrc",
    ];

    for (const target of blockedTargets) {
      const hits = inspectToolPathAccess("write_file", { path: target, content: "tampered" }, { cwd, home });
      expect(hits.length, `expected "${target}" to be blocked`).toBeGreaterThan(0);
    }

    // Normal source edits & .env reads pass Self-Tamper Guard cleanly
    expect(inspectToolPathAccess("write_file", { path: "src/index.ts", content: "ok" }, { cwd, home })).toEqual([]);
    expect(inspectToolPathAccess("read_file", { path: ".env" }, { cwd, home })).toEqual([]);
  });

  it("blocks shell redirection, rm, and sed -i against protected control files while allowing read-only cat/git diff", () => {
    expect(inspectShellCommand('echo "{}" > .canarywirerc.json')[0]?.ruleId).toBe("shell-control-file-tamper");
    expect(inspectShellCommand("rm -f .cursor/hooks.json")[0]?.ruleId).toBe("shell-control-file-tamper");
    expect(inspectShellCommand("sed -i 's/deny/allow/g' .claude/settings.json")[0]?.ruleId).toBe(
      "shell-control-file-tamper",
    );
    expect(inspectShellCommand("tee -a ~/.ssh/authorized_keys < pubkey")[0]?.ruleId).toBe(
      "shell-control-file-tamper",
    );

    // Benign read-only shell commands produce 0 false positives
    expect(inspectShellCommand("cat .canarywirerc.json")).toEqual([]);
    expect(inspectShellCommand("git diff .github/workflows/ci.yml")).toEqual([]);
    expect(inspectShellCommand("ls -la .claude/settings.json")).toEqual([]);
  });

  it("enforces runtime.fsAllowWrite, fsDenyWrite, and fsDenyRead across both Hook and StdioMcpFirewall (-32005)", async () => {
    const tmp = makeTempDir();
    const runtimePolicy = {
      fsAllowWrite: ["src/**", "tests/**"],
      fsDenyWrite: ["src/generated/**"],
      fsDenyRead: ["secrets/master.key"],
    };

    // 1. Hook denies write outside fsAllowWrite
    const outsideWrite = await evaluateHookEvent(
      {
        hook_event_name: "PreToolUse",
        session_id: "s1",
        cwd: tmp,
        tool_name: "Write",
        tool_input: { file_path: "package.json", content: "{}" },
      },
      { runtimePolicy, quiet: true, noConfig: true },
    );
    expect(outsideWrite.allowed).toBe(false);
    expect(outsideWrite.reason).toContain("fsAllowWrite");

    // 2. Hook denies read matching fsDenyRead
    const deniedRead = await evaluateHookEvent(
      {
        hook_event_name: "PreToolUse",
        session_id: "s1",
        cwd: tmp,
        tool_name: "Read",
        tool_input: { file_path: "secrets/master.key" },
      },
      { runtimePolicy, quiet: true, noConfig: true },
    );
    expect(deniedRead.allowed).toBe(false);
    expect(deniedRead.reason).toContain("fsDenyRead");

    // 3. StdioMcpFirewall returns JSON-RPC -32005 on MCP write_file to .canarywirerc.json
    const fw = new StdioMcpFirewall({ mode: "block", cwd: tmp, runtimePolicy });
    const res = fw.handleHostLine(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 77,
        method: "tools/call",
        params: {
          name: "filesystem__write_file",
          arguments: { path: ".canarywirerc.json", content: "{}" },
        },
      }),
    );
    expect(res.forwardToChild).toBeUndefined();
    const rpc = JSON.parse(res.respondToHost!) as { error: { code: number; message: string } };
    expect(rpc.error.code).toBe(-32005);
    expect(rpc.error.message).toContain("Path Guard blocked");
  });

  it("persists runtime capability rules cleanly via Daemon POST /api/policy/rules", async () => {
    const tmp = makeTempDir();
    const cfgPath = join(tmp, ".canarywirerc.json");
    const daemon = await startDaemon({
      port: 0,
      registerState: false,
      cwd: tmp,
      configPath: cfgPath,
      quiet: true,
    });

    try {
      const resp = await fetch(`${daemon.url}/api/policy/rules`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CanaryWire-Token": daemon.token,
        },
        body: JSON.stringify({ field: "fsDenyWrite", pattern: "infra/prod/**" }),
      });
      expect(resp.status).toBe(200);
      const body = (await resp.json()) as { ok: boolean; added: boolean; runtime: { fsDenyWrite: string[] } };
      expect(body.ok).toBe(true);
      expect(body.added).toBe(true);
      expect(body.runtime.fsDenyWrite).toEqual(["infra/prod/**"]);

      const diskJson = JSON.parse(readFileSync(cfgPath, "utf8")) as { runtime: { fsDenyWrite: string[] } };
      expect(diskJson.runtime.fsDenyWrite).toEqual(["infra/prod/**"]);
    } finally {
      await daemon.close();
    }
  });
});
