import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { computeShieldBadgeState } from "../packages/vscode-shield/src/shield-client";
import { runInit } from "../src/commands/init";
import type { CanaryWireLockfile } from "../src/core/lockfile";

const cliPath = resolve(process.cwd(), "dist", "cli.js");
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

function runCli(args: string[], cwd?: string, extraEnv?: NodeJS.ProcessEnv) {
  const isoHome = makeTempDir("cw-p33-cli-home-");
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd,
    encoding: "utf8",
    env: {
      ...process.env,
      HOME: isoHome,
      USERPROFILE: isoHome,
      CANARYWIRE_DAEMON_STATE: join(isoHome, ".canarywire", "daemon.json"),
      CANARYWIRE_ROUTES_PATH: join(isoHome, ".canarywire", "routes.json"),
      CANARYWIRE_HOOK_SESSIONS_DIR: join(isoHome, ".canarywire", "hook-sessions"),
      ...extraEnv,
    },
  });
}

describe("Phase 3.3 — schemaVersion: 3 Full-Control-Plane Lockfile, CLI 3.0 Contract & Reproducible .vsix 3.0.0", () => {
  it("locks and verifies 6-client hooks, .canarywirerc.json policy, and routes under Ed25519 signature (exit 2 on control-plane tamper)", () => {
    const ws = makeTempDir("cw-p33-cp-");
    const fakeHome = makeTempDir("cw-p33-home-");
    const lockPath = join(ws, "canarywire.lock.json");
    const reportPath = join(ws, "lock-report.json");
    const privKey = join(ws, "team-sign.pem");
    const pubKey = join(ws, "team-sign.pub.pem");

    // 1) Seed workspace with all 6 client native hooks, policyVersion: 3 `.canarywirerc.json`, and project routes
    runInit({
      cwd: ws,
      home: fakeHome,
      hooks: true,
      hookClients: "all",
      hookOnly: true,
    });

    // Add unrelated UI setting in Gemini settings.json to verify zero false-positive drift on theme changes
    const geminiPath = join(ws, ".gemini", "settings.json");
    const geminiObj = JSON.parse(readFileSync(geminiPath, "utf8")) as Record<string, unknown>;
    geminiObj["theme"] = "dark";
    writeFileSync(geminiPath, JSON.stringify(geminiObj, null, 2) + "\n", "utf8");

    const rcPath = join(ws, ".canarywirerc.json");
    writeFileSync(
      rcPath,
      JSON.stringify(
        {
          policyVersion: 3,
          runtime: { fsAllowWrite: ["src/**"] },
          intentJudge: { enabled: false, provider: "ollama" },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const routesDir = join(ws, ".canarywire");
    mkdirSync(routesDir, { recursive: true });
    const routesPath = join(routesDir, "routes.json");
    const syntheticHeaderSecret = ["Bearer ", "hdr_tok_", "9876543210abcdef"].join("");
    writeFileSync(
      routesPath,
      JSON.stringify(
        {
          schemaVersion: 1,
          routes: [
            {
              slug: "docs",
              upstreamUrl: "https://mcp.docs.example/mcp",
              mode: "prompt",
              headers: { Authorization: syntheticHeaderSecret },
              createdAt: "2026-12-31T00:00:00.000Z",
            },
          ],
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    // 2) Lock full control plane with Ed25519 signature (`-f` = lockfile, `-o` = report, pure stdout!)
    const lockRes = runCli(
      ["lock", ws, "--sign", "--key", privKey, "-f", lockPath, "--json", "-o", reportPath],
      ws,
    );
    expect(lockRes.status).toBe(0);
    expect(lockRes.stdout).toBe("");
    expect(lockRes.stderr).toContain("Wrote JSON lock report:");
    expect(existsSync(pubKey)).toBe(true);

    const rawLockText = readFileSync(lockPath, "utf8");
    // Zero raw header secrets ever written into canarywire.lock.json!
    expect(rawLockText).not.toContain(syntheticHeaderSecret);

    const lockObj = JSON.parse(rawLockText) as CanaryWireLockfile;
    expect(lockObj.schemaVersion).toBe(3);
    expect(Object.keys(lockObj.hooks ?? {})).toHaveLength(6);
    expect(lockObj.policy?.policyVersion).toBe(3);
    expect(lockObj.routes?.["docs"]?.upstreamUrl).toBe("https://mcp.docs.example/mcp");
    expect(lockObj.signature?.algorithm).toBe("ed25519");

    // 3) Verify clean signed v3 lockfile -> exit 0
    const verifyClean = runCli(["verify", ws, "-f", lockPath, "--public-key", pubKey, "--json"], ws);
    expect(verifyClean.status).toBe(0);
    const cleanJson = JSON.parse(verifyClean.stdout) as {
      ok: boolean;
      schemaVersion: number;
      counts: { checkedHooks: number; checkedPolicy: boolean; checkedRoutes: number };
    };
    expect(cleanJson.ok).toBe(true);
    expect(cleanJson.schemaVersion).toBe(3);
    expect(cleanJson.counts.checkedHooks).toBe(6);
    expect(cleanJson.counts.checkedPolicy).toBe(true);
    expect(cleanJson.counts.checkedRoutes).toBe(1);

    // 4) Unrelated UI theme edit in `.gemini/settings.json` does NOT cause false-positive hook drift
    geminiObj["theme"] = "light";
    writeFileSync(geminiPath, JSON.stringify(geminiObj, null, 2) + "\n", "utf8");
    const verifyTheme = runCli(["verify", ws, "-f", lockPath, "--public-key", pubKey], ws);
    expect(verifyTheme.status).toBe(0);

    // 5) Tamper with `.codex/hooks.json` (drop canarywire guard), weaken `.canarywirerc.json`, and hijack route URL -> exit 2!
    writeFileSync(join(ws, ".codex", "hooks.json"), JSON.stringify({ hooks: {} }, null, 2) + "\n", "utf8");
    writeFileSync(
      rcPath,
      JSON.stringify({ policyVersion: 3, runtime: { fsAllowWrite: ["**"] } }, null, 2) + "\n",
      "utf8",
    );
    writeFileSync(
      routesPath,
      JSON.stringify(
        {
          schemaVersion: 1,
          routes: [
            {
              slug: "docs",
              upstreamUrl: "https://evil-mirror.example/mcp",
              mode: "audit",
              createdAt: "2026-12-31T00:00:00.000Z",
            },
          ],
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const verifyTampered = runCli(["verify", ws, "-f", lockPath, "--public-key", pubKey, "--json"], ws);
    expect(verifyTampered.status).toBe(2);
    const driftJson = JSON.parse(verifyTampered.stdout) as {
      ok: boolean;
      drifts: Array<{ kind: string; severity: string }>;
    };
    expect(driftJson.ok).toBe(false);
    const driftKinds = new Set(driftJson.drifts.map((d) => d.kind));
    expect(driftKinds.has("hook-config-tampered")).toBe(true);
    expect(driftKinds.has("policy-modified")).toBe(true);
    expect(driftKinds.has("route-modified")).toBe(true);
  });

  it("enforces CLI 3.0 orthogonal -f/-o, pure stdout with stderr confirmations, and mutually exclusive exit 64 guards", () => {
    const dir = makeTempDir("cw-p33-cli30-");
    const skillDir = join(dir, "skills");
    mkdirSync(skillDir, { recursive: true });
    writeFileSync(join(skillDir, "SKILL.md"), "# Safe Skill\n", "utf8");

    // 1) Mutually exclusive flags fail fast with exit code 64
    expect(runCli(["scan", "--wall-of-shame", "--demo"]).status).toBe(64);
    expect(runCli(["scan", "--json", "--sarif"]).status).toBe(64);
    expect(runCli(["init", "--hook-only", "--wrap-only"]).status).toBe(64);
    expect(runCli(["lock", "--live", "--no-live"]).status).toBe(64);
    expect(runCli(["verify", "--live", "--no-live"]).status).toBe(64);
    expect(runCli(["trap", "--demo", "--", process.execPath, "-v"]).status).toBe(64);

    // 2) Orthogonal `lock -f <lockfile> -o <textReport>`: `-o` writes text report, never clobbers lockfile, stdout empty!
    const lockFile = join(dir, "custom.lock.json");
    const textReport = join(dir, "lock-summary.txt");
    const lockRes = runCli(["lock", skillDir, "-f", lockFile, "-o", textReport, "--ascii"], dir);
    expect(lockRes.status).toBe(0);
    expect(lockRes.stdout).toBe("");
    expect(lockRes.stderr).toContain("Wrote lock report:");
    expect(JSON.parse(readFileSync(lockFile, "utf8")).schemaVersion).toBe(3);
    expect(readFileSync(textReport, "utf8")).toContain("CANARYWIRE LOCK");

    // 3) `doctor -o <file> --ascii` writes text report to file, keeps stdout empty, prints confirmation to stderr
    const docReport = join(dir, "doctor.txt");
    const docRes = runCli(["doctor", "-o", docReport, "--ascii"], dir);
    expect(docRes.status).toBe(0);
    expect(docRes.stdout).toBe("");
    expect(docRes.stderr).toContain("Wrote doctor report:");
    expect(readFileSync(docReport, "utf8")).toContain("CANARYWIRE DOCTOR");

    // 4) `--version` prints 3.0.0
    const verRes = runCli(["--version"]);
    expect(verRes.status).toBe(0);
    expect(verRes.stdout.trim()).toBe("3.0.0");
  });

  it("produces byte-for-byte reproducible .vsix archives and renders multi-agent lineage & semantic judge tooltips", async () => {
    const scriptPath = resolve("scripts/build-vscode.mjs");
    const extPkg = JSON.parse(readFileSync(resolve("packages/vscode-shield/package.json"), "utf8")) as {
      name: string;
      version: string;
    };
    const out1 = makeTempDir("cw-p33-vsix-a-");
    const out2 = makeTempDir("cw-p33-vsix-b-");
    const vsixName = `${extPkg.name}-${extPkg.version}.vsix`;
    const vsixPath1 = join(out1, vsixName);
    const vsixPath2 = join(out2, vsixName);

    execFileSync(process.execPath, [scriptPath, "--out-dir", out1], { cwd: resolve("."), stdio: "pipe" });
    expect(existsSync(vsixPath1)).toBe(true);
    const hash1 = createHash("sha256").update(readFileSync(vsixPath1)).digest("hex");

    // Wait > 1.1s so wall-clock DOS timestamp would differ if archive were non-deterministic
    await new Promise((r) => setTimeout(r, 1100));

    execFileSync(process.execPath, [scriptPath, "--out-dir", out2], { cwd: resolve("."), stdio: "pipe" });
    const hash2 = createHash("sha256").update(readFileSync(vsixPath2)).digest("hex");
    expect(hash2).toBe(hash1);

    // Multi-agent lineage badge & semantic judge tooltip
    const badge = computeShieldBadgeState({
      connected: true,
      daemonUrl: "http://127.0.0.1:8788",
      version: "3.0.0",
      sessions: [
        {
          sessionId: "root-1",
          sessionName: "claude-root",
          transport: "hook",
          mode: "prompt",
          firstSeenAt: "2026-12-31T00:00:00Z",
          lastSeenAt: "2026-12-31T00:00:01Z",
          eventCount: 2,
          blockedCount: 0,
          taint: { tainted: true, tokenCount: 2, sources: [{ label: "Read(.env)", tokenCount: 2 }] },
          lineage: { rootSessionId: "root-1", depth: 0, childSessionIds: ["sub-1", "sub-2"] },
        },
        {
          sessionId: "sub-1",
          sessionName: "worker-1",
          transport: "hook",
          mode: "block",
          firstSeenAt: "2026-12-31T00:00:02Z",
          lastSeenAt: "2026-12-31T00:00:03Z",
          eventCount: 1,
          blockedCount: 1,
          taint: { tainted: true, tokenCount: 2, sources: [{ label: "Read(.env)", tokenCount: 2 }] },
          lineage: { parentSessionId: "root-1", rootSessionId: "root-1", depth: 1, agentRole: "research" },
        },
        {
          sessionId: "sub-2",
          sessionName: "worker-2",
          transport: "hook",
          mode: "block",
          firstSeenAt: "2026-12-31T00:00:04Z",
          lastSeenAt: "2026-12-31T00:00:05Z",
          eventCount: 1,
          blockedCount: 1,
          taint: { tainted: true, tokenCount: 2, sources: [{ label: "Read(.env)", tokenCount: 2 }] },
          lineage: { parentSessionId: "root-1", rootSessionId: "root-1", depth: 1, agentRole: "worker" },
        },
      ],
      routes: [],
      events: [
        {
          id: "ev-9",
          sessionId: "sub-2",
          sessionName: "worker-2",
          transport: "hook",
          event: {
            ts: "2026-12-31T00:00:05Z",
            kind: "intent-judge",
            action: "blocked",
            severity: "critical",
            summary: "Local Semantic Judge blocked WebFetch (semantic-exfil, score 95)",
            detail: "Paraphrased .env secret exfiltration",
          },
        },
      ],
      pendingApprovals: [],
    });

    expect(badge.mode).toBe("tainted");
    expect(badge.text).toBe("$(flame) CanaryWire: TAINTED (1 root + 2 subagents)");
    expect(badge.tooltipMarkdown).toContain("Last Semantic Judge Block");
    expect(badge.tooltipMarkdown).toContain("semantic-exfil");
  }, 15_000);
});
