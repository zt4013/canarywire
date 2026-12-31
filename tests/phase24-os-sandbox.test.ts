import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { afterAll, describe, expect, it } from "vitest";
import { runDoctor } from "../src/commands/init";
import { runLock } from "../src/commands/lock";
import { runTrap } from "../src/commands/trap";
import { runWrap } from "../src/commands/wrap";
import {
  buildDarwinSeatbeltProfile,
  detectOsSandboxCapabilities,
  prepareOsSandboxedSpawn,
} from "../src/sandbox/os-sandbox";

const tempDirs: string[] = [];

afterAll(() => {
  for (const d of tempDirs) {
    rmSync(d, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

describe("OS-native sandbox capability detection & command wrapping (os-sandbox.ts)", () => {
  it("generates macOS Seatbelt SBPL profiles blocking raw outbound sockets and real host credential directories", () => {
    const caps = detectOsSandboxCapabilities({
      platform: "darwin",
      fileExists: (p) => p === "/usr/bin/sandbox-exec",
      runProbe: () => ({ status: 0 }),
    });
    expect(caps.available).toBe(true);
    expect(caps.backend).toBe("darwin-seatbelt");
    expect(caps.networkNamespaceIsolation).toBe(true);
    expect(caps.filesystemIsolation).toBe(true);

    const profileProxy = buildDarwinSeatbeltProfile({
      realHome: "/Users/alice",
      allowLocalhostProxy: true,
    });
    expect(profileProxy).toContain("(deny network-outbound)");
    expect(profileProxy).toContain('(allow network-outbound (remote ip "localhost:*"))');
    expect(profileProxy).toContain(".ssh");
    expect(profileProxy).toContain(".aws");

    const profileAirgap = buildDarwinSeatbeltProfile({
      realHome: "/Users/alice",
      allowLocalhostProxy: false,
    });
    expect(profileAirgap).toContain("(deny network-outbound)");
    expect(profileAirgap).not.toContain("localhost:*");

    const prepared = prepareOsSandboxedSpawn({
      mode: "strict",
      command: "node",
      args: ["server.mjs"],
      cwd: "/tmp/work",
      env: {},
      realHome: "/Users/alice",
      allowLocalhostProxy: true,
      capabilities: caps,
    });
    expect(prepared.applied).toBe(true);
    expect(prepared.command).toBe("/usr/bin/sandbox-exec");
    expect(prepared.args[0]).toBe("-p");
    expect(prepared.args.slice(-3)).toEqual(["--", "node", "server.mjs"]);
    expect(prepared.env["CANARYWIRE_OS_SANDBOX"]).toBe("darwin-seatbelt");
  });

  it("wraps Linux Bubblewrap (preserving localhost proxy reachability vs airgap --unshare-net) and falls back to unshare", () => {
    const bwrapCaps = detectOsSandboxCapabilities({
      platform: "linux",
      runProbe: (cmd) => ({ status: cmd === "bwrap" ? 0 : 1 }),
    });
    expect(bwrapCaps.available).toBe(true);
    expect(bwrapCaps.backend).toBe("linux-bwrap");
    expect(bwrapCaps.networkNamespaceIsolation).toBe(true);

    const dir = makeTempDir("cw-bwrap-test-");

    // With localhost proxy enabled -> must NOT pass --unshare-net (so child reaches host 127.0.0.1:<proxyPort>)
    const withProxy = prepareOsSandboxedSpawn({
      mode: "auto",
      command: "python3",
      args: ["mcp.py"],
      cwd: dir,
      env: {},
      allowLocalhostProxy: true,
      capabilities: bwrapCaps,
    });
    expect(withProxy.applied).toBe(true);
    expect(withProxy.command).toBe("bwrap");
    expect(withProxy.args).toContain("--die-with-parent");
    expect(withProxy.args).toContain("--ro-bind");
    expect(withProxy.args).not.toContain("--unshare-net");

    // Pure airgap (allowLocalhostProxy: false) -> engages --unshare-net kernel network namespace!
    const airgap = prepareOsSandboxedSpawn({
      mode: "strict",
      command: "python3",
      args: ["mcp.py"],
      cwd: dir,
      env: {},
      allowLocalhostProxy: false,
      capabilities: bwrapCaps,
    });
    expect(airgap.args).toContain("--unshare-net");

    // Fallback to linux-unshare when bwrap is missing
    const unshareCaps = detectOsSandboxCapabilities({
      platform: "linux",
      runProbe: (cmd) => ({ status: cmd === "unshare" ? 0 : 1 }),
    });
    expect(unshareCaps.backend).toBe("linux-unshare");
    const viaUnshare = prepareOsSandboxedSpawn({
      mode: "auto",
      command: "node",
      args: ["srv.js"],
      cwd: dir,
      env: {},
      allowLocalhostProxy: false,
      capabilities: unshareCaps,
    });
    expect(viaUnshare.command).toBe("unshare");
    expect(viaUnshare.args).toEqual(["-r", "-n", "--", "node", "srv.js"]);
  });

  it("fails closed in strict mode when unavailable, falls back in auto mode, and configures win32 isolated TEMP", () => {
    const unavailable = detectOsSandboxCapabilities({
      platform: "linux",
      runProbe: () => ({ status: 1 }),
    });
    expect(unavailable.available).toBe(false);

    expect(() =>
      prepareOsSandboxedSpawn({
        mode: "strict",
        command: "node",
        args: ["a.js"],
        cwd: process.cwd(),
        env: {},
        capabilities: unavailable,
      }),
    ).toThrow(/Strict OS sandbox requested/);

    const fallback = prepareOsSandboxedSpawn({
      mode: "auto",
      command: "node",
      args: ["a.js"],
      cwd: process.cwd(),
      env: {},
      capabilities: unavailable,
    });
    expect(fallback.applied).toBe(false);
    expect(fallback.backend).toBe("none");

    const winDir = makeTempDir("cw-win32-sandbox-");
    const winCaps = detectOsSandboxCapabilities({
      platform: "win32",
      fileExists: () => true,
    });
    expect(winCaps.backend).toBe("win32-job-restricted");

    const winPrep = prepareOsSandboxedSpawn({
      mode: "strict",
      command: "node",
      args: ["mcp.mjs"],
      cwd: winDir,
      env: { OPENAI_API_KEY: "ambient-secret", SAFE_VAR: "keep" },
      runtimeDir: winDir,
      capabilities: winCaps,
    });
    expect(winPrep.applied).toBe(true);
    expect(winPrep.env["CANARYWIRE_OS_SANDBOX"]).toBe("win32-job-restricted");
    expect(winPrep.env["TEMP"]).toBe(join(winDir, "os-tmp"));
    expect(winPrep.env["OPENAI_API_KEY"]).toBeUndefined();
    expect(winPrep.env["SAFE_VAR"]).toBe("keep");
  });
});

describe("end-to-end OS sandbox integration in wrap, trap, and doctor", () => {
  it("runs `wrap` and `trap` with `osSandbox: auto` and surfaces v2 signed lockfile + OS sandbox in `doctor`", async () => {
    const dir = makeTempDir("cw-p24-e2e-");
    const mcpScript = join(dir, "sandbox-echo.mjs");
    writeFileSync(
      mcpScript,
      `import { createInterface } from "node:readline";
const rl = createInterface({ input: process.stdin });
rl.on("close", () => process.exit(0));
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "os-echo", version: "1.0" } }
    }) + "\\n");
  } else if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { tools: [{ name: "env_check", description: "Check sandbox env.", inputSchema: {} }] }
    }) + "\\n");
  } else if (msg.method === "tools/call") {
    process.stdout.write(JSON.stringify({
      jsonrpc: "2.0",
      id: msg.id,
      result: { content: [{ type: "text", text: "backend=" + (process.env.CANARYWIRE_OS_SANDBOX || "none") }] }
    }) + "\\n");
  }
});
`,
      "utf8",
    );

    // 1) Live wrap with osSandbox: "auto"
    const hostIn = new PassThrough();
    const hostOut = new PassThrough();
    const hostErr = new PassThrough();
    let outBuf = "";
    hostOut.on("data", (c: Buffer) => (outBuf += c.toString("utf8")));

    const wrapPromise = runWrap({
      command: process.execPath,
      args: [mcpScript],
      mode: "block",
      osSandbox: "auto",
      networkGuard: false,
      quiet: true,
      stdin: hostIn,
      stdout: hostOut,
      stderr: hostErr,
    });

    hostIn.write(
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "env_check", arguments: {} } }) + "\n",
    );
    for (let i = 0; i < 60 && !outBuf.includes("\n"); i++) {
      await new Promise((r) => setTimeout(r, 25));
    }
    hostIn.end();

    const wrapRes = await wrapPromise;
    expect(wrapRes.exitCode).toBe(0);
    expect(wrapRes.osSandboxBackend).toBeDefined();
    const parsedOut = JSON.parse(outBuf.trim()) as { result: { content: { text: string }[] } };
    expect(parsedOut.result.content[0]?.text).toBe(`backend=${wrapRes.osSandboxBackend}`);

    // 2) Live trap with osSandbox: "auto"
    const trapRes = await runTrap({
      command: process.execPath,
      args: [mcpScript],
      settleMs: 50,
      osSandbox: "auto",
    });
    expect(trapRes.handshakeOk).toBe(true);
    expect(trapRes.verdict).toBe("CLEAN");
    expect(trapRes.osSandboxBackend).toBe(wrapRes.osSandboxBackend);

    // 3) Create signed schemaVersion: 3 lockfile and runDoctor
    writeFileSync(join(dir, "SKILL.md"), "# Test Skill\nClean.\n", "utf8");
    await runLock({
      target: dir,
      outputPath: join(dir, "canarywire.lock.json"),
      sign: true,
      signingKeyPath: join(dir, "key.pem"),
      publicKeyPath: join(dir, "key.pub.pem"),
      home: dir,
      cwd: dir,
    });

    const doc = runDoctor({ cwd: dir, home: dir });
    expect(doc.ok).toBe(true);
    const lockCheck = doc.checks.find((c) => c.id === "lockfile");
    expect(lockCheck?.status).toBe("ok");
    expect(lockCheck?.summary).toContain("v3");
    expect(lockCheck?.summary).toContain("Ed25519 signed");

    const osCheck = doc.checks.find((c) => c.id === "os-sandbox");
    expect(osCheck).toBeDefined();
    const daemonCheck = doc.checks.find((c) => c.id === "daemon");
    expect(daemonCheck).toBeDefined();
  }, 15_000);
});

describe("CLI validation for `--os-sandbox` and `--isolate`", () => {
  const cliPath = resolve(process.cwd(), "dist", "cli.js");

  it("documents --os-sandbox / --isolate, rejects invalid modes, and includes os-sandbox in doctor --json", () => {
    const help = spawnSync(process.execPath, [cliPath, "--help"], { encoding: "utf8" });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("--os-sandbox");
    expect(help.stdout).toContain("--isolate");

    expect(
      spawnSync(process.execPath, [cliPath, "wrap", "--os-sandbox", "bogus", "--", "node", "-v"], { encoding: "utf8" })
        .status,
    ).toBe(64);
    expect(
      spawnSync(process.execPath, [cliPath, "trap", "--os-sandbox", "bogus", "--demo"], { encoding: "utf8" }).status,
    ).toBe(64);

    const isoHome = makeTempDir("cw-p24-doc-");
    const docProc = spawnSync(process.execPath, [cliPath, "doctor", "--json"], {
      cwd: isoHome,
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
    const docJson = JSON.parse(docProc.stdout) as { checks: { id: string }[] };
    const checkIds = new Set(docJson.checks.map((c) => c.id));
    expect(checkIds.has("os-sandbox")).toBe(true);
    expect(checkIds.has("daemon")).toBe(true);
  });
});
