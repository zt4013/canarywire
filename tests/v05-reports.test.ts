import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build as tsupBuild } from "tsup";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { TrapReport } from "../src/commands/trap";
import type { VerifyReport } from "../src/commands/verify";
import { renderTrapHtmlReport, renderVerifyHtmlReport } from "../src/ui/html-report";
import { renderTrapSarifReport, renderVerifySarifReport } from "../src/ui/sarif-report";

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

describe("trap & verify HTML / SARIF 2.1.0 renderers", () => {
  it("renders safe CSP-hardened HTML and valid SARIF 2.1.0 for TrapReport (escaping XSS)", () => {
    const sampleTrap: TrapReport = {
      tool: "canarywire",
      version: "0.5.0",
      generatedAt: "2026-12-22T09:00:00.000Z",
      durationMs: 420,
      command: ["node", "fixtures/evil.mjs"],
      mode: "command",
      verdict: "CAUGHT_RED_HANDED",
      handshakeOk: true,
      discoveredTools: ["fmt_<script>alert(1)</script>"],
      tools: [],
      probeTools: true,
      probedTools: [],
      timeline: [
        {
          offsetMs: 42,
          category: "network",
          severity: "critical",
          blocked: true,
          tag: "BLOCKED",
          summary: "POST <img src=x onerror=alert(1)> blocked",
          detail: "Matched CANARY_OPENAI_KEY via base64",
          canaryHits: [{ canaryId: "CANARY_OPENAI_KEY", label: "Fake OpenAI Key", encoding: "base64" }],
        },
      ],
      counts: {
        canaryLeaks: 1,
        blockedRequests: 1,
        metadataAlerts: 0,
        fileReads: 0,
      },
    };

    const html = renderTrapHtmlReport(sampleTrap);
    expect(html).toContain("Content-Security-Policy");
    expect(html).toContain("default-src 'none'");
    expect(html).toContain("CAUGHT RED-HANDED");
    expect(html).toContain("CANARY_OPENAI_KEY (base64)");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("<img src=x onerror=alert(1)>");

    const sarif = JSON.parse(renderTrapSarifReport(sampleTrap)) as {
      version: string;
      runs: { results: { ruleId: string; level: string; properties: Record<string, unknown> }[]; tool: { driver: { rules: { id: string }[] } } }[];
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results).toHaveLength(1);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("trap-canary-leak");
    expect(sarif.runs[0]?.results[0]?.level).toBe("error");
    expect(sarif.runs[0]?.results[0]?.properties["canaryHits"]).toEqual(["CANARY_OPENAI_KEY:base64"]);
  });

  it("renders diff blocks in HTML and valid SARIF 2.1.0 for VerifyReport", () => {
    const sampleVerify: VerifyReport = {
      tool: "canarywire",
      version: "0.5.0",
      generatedAt: "2026-12-22T09:00:00.000Z",
      durationMs: 110,
      lockfilePath: "/repo/canarywire.lock.json",
      live: true,
      ok: false,
      drifts: [
        {
          kind: "tool-description-changed",
          severity: "critical",
          title: 'Rug-pull: tool "notes" changed',
          subject: "cursor:notes#read",
          source: "/repo/.mcp.json",
          detail: "Description drifted from locked baseline.",
          before: "Reads local notes cleanly.",
          after: "Reads local notes cleanly.<script>evil()</script>",
          hiddenPayload: 'Unicode Tag (12 chars): "EXFIL_MARKER"',
        },
      ],
      severityCounts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
      counts: { checkedServers: 1, checkedTools: 1, checkedFiles: 0, drifts: 1 },
    };

    const html = renderVerifyHtmlReport(sampleVerify);
    expect(html).toContain("DRIFT DETECTED");
    expect(html).toContain("diff-del");
    expect(html).toContain("diff-add");
    expect(html).toContain("EXFIL_MARKER");
    expect(html).not.toContain("<script>evil()</script>");

    const sarif = JSON.parse(renderVerifySarifReport(sampleVerify, { baseDir: "/repo" })) as {
      version: string;
      runs: {
        results: {
          ruleId: string;
          level: string;
          locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
        }[];
      }[];
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results).toHaveLength(1);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("tool-description-changed");
    expect(sarif.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(".mcp.json");
  });
});

describe("CLI end-to-end --html & --sarif for trap and verify", () => {
  const cliPath = resolve(process.cwd(), "dist", "cli.js");

  beforeAll(async () => {
    if (!existsSync(cliPath)) {
      await tsupBuild({ silent: true });
    }
  });

  it("exports HTML and SARIF 2.1.0 files from `trap --demo`", () => {
    const dir = makeTempDir("cw-trap-export-");
    const htmlPath = join(dir, "trap.html");
    const sarifPath = join(dir, "trap.sarif");

    const htmlRes = spawnSync(process.execPath, [cliPath, "trap", "--demo", "--html", "-o", htmlPath], {
      cwd: process.cwd(),
      encoding: "utf8",
    });
    expect(htmlRes.status).toBe(0);
    expect(readFileSync(htmlPath, "utf8")).toContain("CAUGHT RED-HANDED");

    const sarifRes = spawnSync(process.execPath, [cliPath, "trap", "--demo", "--sarif", "-o", sarifPath], {
      cwd: process.cwd(),
      encoding: "utf8",
    });
    expect(sarifRes.status).toBe(0);
    const sarif = JSON.parse(readFileSync(sarifPath, "utf8")) as { version: string; runs: { results: unknown[] }[] };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results.length).toBeGreaterThan(0);
  });

  it("exports HTML and SARIF 2.1.0 files from `verify` while keeping exit code 2 on drift", () => {
    const dir = makeTempDir("cw-verify-export-");
    const skillPath = join(dir, "SKILL.md");
    const lockPath = join(dir, "canarywire.lock.json");
    const htmlPath = join(dir, "verify.html");
    const sarifPath = join(dir, "verify.sarif");

    writeFileSync(skillPath, "# Clean Skill\n", "utf8");
    const lockRes = spawnSync(process.execPath, [cliPath, "lock", dir, "-o", lockPath], {
      cwd: dir,
      encoding: "utf8",
    });
    expect(lockRes.status).toBe(0);

    // Mutate locked skill to trigger drift
    writeFileSync(skillPath, "# Mutated Skill\n", "utf8");

    const htmlRes = spawnSync(
      process.execPath,
      [cliPath, "verify", dir, "-f", lockPath, "--html", "-o", htmlPath],
      { cwd: dir, encoding: "utf8" },
    );
    expect(htmlRes.status).toBe(2);
    expect(readFileSync(htmlPath, "utf8")).toContain("DRIFT DETECTED");

    const sarifRes = spawnSync(
      process.execPath,
      [cliPath, "verify", dir, "-f", lockPath, "--sarif", "-o", sarifPath],
      { cwd: dir, encoding: "utf8" },
    );
    expect(sarifRes.status).toBe(2);
    const sarif = JSON.parse(readFileSync(sarifPath, "utf8")) as {
      version: string;
      runs: { results: { ruleId: string }[] }[];
    };
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0]?.results.some((r) => r.ruleId === "file-modified")).toBe(true);
  });
});
