import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  HOOK_END_MARKER,
  HOOK_START_MARKER,
  isWrappedStdioEntry,
  runDoctor,
  runInit,
  runUnwrap,
  unwrapStdioEntry,
  wrapStdioEntry,
} from "../src/commands/init";
import { renderDoctorReport, renderInitReport, renderUnwrapReport } from "../src/ui/renderer";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "canarywire-init-"));
  tempDirs.push(dir);
  return dir;
}

function gitInit(cwd: string): void {
  execFileSync("git", ["init"], { cwd, stdio: "ignore" });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("MCP wrap/unwrap entry helpers", () => {
  it("wraps and cleanly unwraps both canarywire and npx launchers", () => {
    const wrappedDirect = wrapStdioEntry("npx", ["-y", "some-mcp", "--port", "3000"], {
      mode: "block",
      launcher: "canarywire",
    });
    expect(wrappedDirect).toEqual({
      command: "canarywire",
      args: ["wrap", "--mode", "block", "--", "npx", "-y", "some-mcp", "--port", "3000"],
    });
    expect(isWrappedStdioEntry(wrappedDirect.command, wrappedDirect.args)).toBe(true);
    expect(unwrapStdioEntry(wrappedDirect.command, wrappedDirect.args)).toEqual({
      command: "npx",
      args: ["-y", "some-mcp", "--port", "3000"],
    });

    const wrappedNpx = wrapStdioEntry("python", ["server.py"], {
      mode: "sanitize",
      launcher: "npx",
    });
    expect(isWrappedStdioEntry(wrappedNpx.command, wrappedNpx.args)).toBe(true);
    expect(unwrapStdioEntry(wrappedNpx.command, wrappedNpx.args)).toEqual({
      command: "python",
      args: ["server.py"],
    });

    expect(isWrappedStdioEntry("npx", ["-y", "@modelcontextprotocol/server-filesystem", "."])).toBe(false);
  });
});

describe("canarywire init, unwrap, and doctor", () => {
  it("supports --dry-run without modifying disk, wraps idempotently, preserves user hooks, and unwraps cleanly", () => {
    const repo = makeTempDir();
    const fakeHome = makeTempDir();
    gitInit(repo);

    // Pre-existing user pre-commit hook that must be preserved!
    const hookPath = join(repo, ".git", "hooks", "pre-commit");
    mkdirSync(join(repo, ".git", "hooks"), { recursive: true });
    writeFileSync(hookPath, "#!/bin/sh\necho 'custom user hook'\n", "utf8");

    // Project-local .mcp.json with one stdio server and one remote URL server
    const mcpPath = join(repo, ".mcp.json");
    const originalConfig = {
      mcpServers: {
        filesystem: {
          command: "npx",
          args: ["-y", "@modelcontextprotocol/server-filesystem", "."],
        },
        remoteApi: {
          url: "https://mcp.example.com/sse",
        },
      },
    };
    writeFileSync(mcpPath, JSON.stringify(originalConfig, null, 2) + "\n", "utf8");

    // 1. Dry-run must not modify .mcp.json or pre-commit hook
    const dry = runInit({ cwd: repo, home: fakeHome, dryRun: true });
    expect(dry.dryRun).toBe(true);
    expect(dry.configs[0]?.action).toBe("wrapped");
    expect(dry.configs[0]?.serversChanged).toEqual(["filesystem"]);
    expect(dry.hook.status).toBe("installed");
    expect(existsSync(`${mcpPath}.canarywire.bak`)).toBe(false);
    expect(readFileSync(hookPath, "utf8")).not.toContain(HOOK_START_MARKER);

    // 2. Real init: wraps stdio server, creates .bak, leaves remote server untouched, appends hook
    const initRes = runInit({ cwd: repo, home: fakeHome, mode: "sanitize", baseline: true });
    expect(initRes.configs[0]?.action).toBe("wrapped");
    expect(initRes.configs[0]?.serversChanged).toEqual(["filesystem"]);
    expect(existsSync(`${mcpPath}.canarywire.bak`)).toBe(true);
    expect(existsSync(join(repo, ".canarywirerc.json"))).toBe(true);
    expect(existsSync(join(repo, "canarywire.baseline.json"))).toBe(true);

    const wrappedJson = JSON.parse(readFileSync(mcpPath, "utf8")) as {
      mcpServers: {
        filesystem: { command: string; args: string[] };
        remoteApi: { url: string };
      };
    };
    expect(wrappedJson.mcpServers.filesystem.command).toBe("canarywire");
    expect(wrappedJson.mcpServers.filesystem.args).toEqual([
      "wrap",
      "--mode",
      "sanitize",
      "--",
      "npx",
      "-y",
      "@modelcontextprotocol/server-filesystem",
      ".",
    ]);
    expect(wrappedJson.mcpServers.remoteApi.url).toBe("https://mcp.example.com/sse");

    const hookAfterInit = readFileSync(hookPath, "utf8");
    expect(hookAfterInit).toContain("echo 'custom user hook'");
    expect(hookAfterInit).toContain(HOOK_START_MARKER);
    expect(hookAfterInit).toContain(HOOK_END_MARKER);

    // 3. Re-running init is idempotent (no double-wrapping, no duplicate hook blocks)
    const secondInit = runInit({ cwd: repo, home: fakeHome });
    expect(secondInit.configs[0]?.action).toBe("unchanged");
    expect(secondInit.configs[0]?.alreadyWrapped).toBe(1);
    expect(secondInit.hook.status).toBe("updated");
    const markerMatches = readFileSync(hookPath, "utf8").match(new RegExp(HOOK_START_MARKER, "g")) ?? [];
    expect(markerMatches).toHaveLength(1);

    // 4. Doctor sees 1/1 wrapped stdio server, 1 remote server, policy, and installed hook
    const doc = runDoctor({ cwd: repo, home: fakeHome });
    expect(doc.ok).toBe(true);
    expect(doc.summary.stdioServers).toBe(1);
    expect(doc.summary.wrappedServers).toBe(1);
    expect(doc.summary.unwrappedServers).toBe(0);
    expect(doc.summary.remoteServers).toBe(1);
    expect(doc.checks.find((c) => c.id === "pre-commit")?.status).toBe("ok");

    const renderedInit = renderInitReport(initRes, { color: false, ascii: true });
    expect(renderedInit).toContain("CANARYWIRE INIT");
    const renderedDoc = renderDoctorReport(doc, { color: false, ascii: true });
    expect(renderedDoc).toContain("CANARYWIRE DOCTOR");
    expect(renderedDoc).toContain("[HEALTHY]");

    // 5. Unwrap restores original command/args and removes ONLY CanaryWire block from pre-commit
    const unwrapRes = runUnwrap({ cwd: repo, home: fakeHome });
    expect(unwrapRes.configs[0]?.action).toBe("unwrapped");
    expect(unwrapRes.configs[0]?.serversChanged).toEqual(["filesystem"]);
    expect(unwrapRes.hook.status).toBe("removed");

    const restoredJson = JSON.parse(readFileSync(mcpPath, "utf8")) as {
      mcpServers: { filesystem: { command: string; args: string[] } };
    };
    expect(restoredJson.mcpServers.filesystem).toEqual(originalConfig.mcpServers.filesystem);

    const hookAfterUnwrap = readFileSync(hookPath, "utf8");
    expect(hookAfterUnwrap).toContain("echo 'custom user hook'");
    expect(hookAfterUnwrap).not.toContain(HOOK_START_MARKER);

    const renderedUnwrap = renderUnwrapReport(unwrapRes, { color: false, ascii: true });
    expect(renderedUnwrap).toContain("CANARYWIRE UNWRAP");
  });

  it("removes the pre-commit file completely on unwrap when no user hook existed", () => {
    const repo = makeTempDir();
    const fakeHome = makeTempDir();
    gitInit(repo);
    const hookPath = join(repo, ".git", "hooks", "pre-commit");

    runInit({ cwd: repo, home: fakeHome, hookOnly: true });
    expect(existsSync(hookPath)).toBe(true);

    const unwrapRes = runUnwrap({ cwd: repo, home: fakeHome });
    expect(unwrapRes.hook.status).toBe("removed");
    expect(existsSync(hookPath)).toBe(false);
  });

  it("runs built CLI `init --dry-run --json` and `doctor --json` cleanly", () => {
    const cliPath = resolve("dist/cli.js");
    expect(existsSync(cliPath)).toBe(true);
    const repo = makeTempDir();
    gitInit(repo);

    const isoHome = makeTempDir();
    const isoEnv: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: isoHome,
      USERPROFILE: isoHome,
      CANARYWIRE_DAEMON_STATE: join(isoHome, ".canarywire", "daemon.json"),
      CANARYWIRE_ROUTES_PATH: join(isoHome, ".canarywire", "routes.json"),
      CANARYWIRE_HOOK_SESSIONS_DIR: join(isoHome, ".canarywire", "hook-sessions"),
    };
    const initOut = execFileSync(process.execPath, [cliPath, "init", "--dry-run", "--json"], {
      cwd: repo,
      encoding: "utf8",
      env: isoEnv,
    });
    const initJson = JSON.parse(initOut) as { mode: string; dryRun: boolean; hook: { status: string; applied?: boolean } };
    expect(initJson.mode).toBe("init");
    expect(initJson.dryRun).toBe(true);
    expect(initJson.hook.status).toBe("installed");
    expect(initJson.hook.applied).toBe(false);

    const docOut = execFileSync(process.execPath, [cliPath, "doctor", "--json"], {
      cwd: repo,
      encoding: "utf8",
      env: isoEnv,
    });
    const docJson = JSON.parse(docOut) as { mode: string; ok: boolean; checks: unknown[] };
    expect(docJson.mode).toBe("doctor");
    expect(docJson.ok).toBe(true);
    expect(docJson.checks.length).toBeGreaterThanOrEqual(5);
  });

  it("supports v2.1.0 init --hooks --proxy-remote --isolate, doctor checks, and clean unwrap restoration", () => {
    const repo = makeTempDir();
    const fakeHome = makeTempDir();
    const routesPath = join(fakeHome, "routes.json");
    gitInit(repo);

    // Pre-existing user Claude Code hook & Cursor hook that must be preserved!
    mkdirSync(join(repo, ".claude"), { recursive: true });
    writeFileSync(
      join(repo, ".claude", "settings.json"),
      JSON.stringify(
        {
          hooks: {
            PreToolUse: [{ matcher: "Write", hooks: [{ type: "command", command: "echo user-claude-hook" }] }],
          },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const mcpPath = join(repo, ".mcp.json");
    writeFileSync(
      mcpPath,
      JSON.stringify(
        {
          mcpServers: {
            localFs: { command: "npx", args: ["-y", "fs-mcp"] },
            githubRemote: { url: "https://mcp.github.example/mcp" },
          },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    // 1. init with --hooks --proxy-remote --isolate
    const res = runInit({
      cwd: repo,
      home: fakeHome,
      hooks: true,
      proxyRemote: true,
      isolate: true,
      routesPath,
      mode: "prompt",
    });

    expect(res.agentHooks?.map((h) => h.client)).toEqual(["Claude Code", "Cursor"]);
    expect(res.remoteRoutes?.[0]).toMatchObject({
      slug: "githubremote",
      upstreamUrl: "https://mcp.github.example/mcp",
      localUrl: "http://127.0.0.1:8788/mcp/githubremote",
      action: "proxied",
    });

    const mcpAfter = JSON.parse(readFileSync(mcpPath, "utf8")) as {
      mcpServers: {
        localFs: { command: string; args: string[] };
        githubRemote: { url: string };
      };
    };
    expect(mcpAfter.mcpServers.localFs.args).toContain("--isolate");
    expect(mcpAfter.mcpServers.githubRemote.url).toBe("http://127.0.0.1:8788/mcp/githubremote");

    const claudeAfter = readFileSync(join(repo, ".claude", "settings.json"), "utf8");
    expect(claudeAfter).toContain("echo user-claude-hook");
    expect(claudeAfter).toContain("canarywire hook --client claude --mode prompt");

    const cursorAfter = readFileSync(join(repo, ".cursor", "hooks.json"), "utf8");
    expect(cursorAfter).toContain("canarywire hook --client cursor --mode prompt");

    // 2. Re-running init is idempotent (no duplicate hooks or double-proxied routes)
    const second = runInit({
      cwd: repo,
      home: fakeHome,
      hooks: true,
      proxyRemote: true,
      isolate: true,
      routesPath,
    });
    expect(second.agentHooks?.every((h) => h.status === "unchanged")).toBe(true);
    expect(second.remoteRoutes?.[0]?.action).toBe("unchanged");

    // 3. Doctor detects installed Agent Native Hooks and registered Daemon Proxy Routes
    const doc = runDoctor({ cwd: repo, home: fakeHome, routesPath });
    expect(doc.checks.find((c) => c.id === "agent-hooks")?.status).toBe("ok");
    expect(doc.checks.find((c) => c.id === "daemon-routes")?.summary).toContain("/mcp/githubremote");

    // 4. Unwrap restores original remote URL, stdio command, and strips ONLY CanaryWire hooks
    const unwrapped = runUnwrap({ cwd: repo, home: fakeHome, routesPath });
    expect(unwrapped.remoteRoutes?.[0]?.action).toBe("restored");
    expect(unwrapped.agentHooks?.map((h) => h.status)).toEqual(["removed", "removed"]);

    const mcpRestored = JSON.parse(readFileSync(mcpPath, "utf8")) as {
      mcpServers: {
        localFs: { command: string; args: string[] };
        githubRemote: { url: string };
      };
    };
    expect(mcpRestored.mcpServers.localFs).toEqual({ command: "npx", args: ["-y", "fs-mcp"] });
    expect(mcpRestored.mcpServers.githubRemote.url).toBe("https://mcp.github.example/mcp");

    const claudeRestored = readFileSync(join(repo, ".claude", "settings.json"), "utf8");
    expect(claudeRestored).toContain("echo user-claude-hook");
    expect(claudeRestored).not.toContain("canarywire hook");
  });
});
