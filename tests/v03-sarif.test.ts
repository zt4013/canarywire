import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { runScan } from "../src/commands/scan";
import type { ScanReport } from "../src/core/types";
import { createDemoHome, removeDemoHome } from "../src/demo";
import { normalizeSarifUri, renderSarifReport } from "../src/ui/sarif-report";

describe("SARIF 2.1.0 report renderer (GitHub Code Scanning)", () => {
  it("normalizes Windows, POSIX, and redacted paths into clean repo-relative URIs", () => {
    expect(
      normalizeSarifUri("C:\\Users\\dev\\repo\\skills\\my skill\\SKILL.md", "C:\\Users\\dev\\repo"),
    ).toBe("skills/my%20skill/SKILL.md");

    expect(
      normalizeSarifUri("/home/runner/work/app/app/.cursor/mcp.json", "/home/runner/work/app/app"),
    ).toBe(".cursor/mcp.json");

    expect(normalizeSarifUri("~/.claude/skills/format/SKILL.md")).toBe(".claude/skills/format/SKILL.md");
  });

  it("emits a valid SARIF 2.1.0 document with security-severity scores and fingerprints from demo scan", () => {
    const demoHome = createDemoHome();
    try {
      const report = runScan({
        home: demoHome,
        cwd: demoHome,
        mode: "demo",
        redact: false,
        platform: process.platform,
        env: {},
      });

      const sarifRaw = renderSarifReport(report, { baseDir: demoHome });
      const sarif = JSON.parse(sarifRaw) as {
        $schema: string;
        version: string;
        runs: Array<{
          tool: {
            driver: {
              name: string;
              version: string;
              rules: Array<{
                id: string;
                name: string;
                defaultConfiguration: { level: string };
                properties: { tags: string[]; "security-severity": string };
              }>;
            };
          };
          results: Array<{
            ruleId: string;
            ruleIndex: number;
            level: string;
            message: { text: string };
            locations: Array<{
              physicalLocation: {
                artifactLocation: { uri: string };
                region: { startLine: number; startColumn?: number };
              };
            }>;
            partialFingerprints: { primaryLocationLineHash: string };
          }>;
        }>;
      };

      expect(sarif.version).toBe("2.1.0");
      expect(sarif.$schema).toContain("sarif-2.1.0");
      expect(sarif.runs).toHaveLength(1);

      const run = sarif.runs[0]!;
      expect(run.tool.driver.name).toBe("CanaryWire");
      expect(run.tool.driver.rules.length).toBeGreaterThan(0);
      expect(run.results.length).toBe(report.findings.length);

      for (const rule of run.tool.driver.rules) {
        expect(rule.id).toBeTruthy();
        expect(rule.properties["security-severity"]).toMatch(/^\d+\.\d$/);
        expect(rule.properties.tags).toContain("security");
      }

      for (const result of run.results) {
        const loc = result.locations[0]!.physicalLocation;
        expect(loc.artifactLocation.uri).not.toMatch(/^[a-zA-Z]:/);
        expect(loc.artifactLocation.uri).not.toContain("\\");
        expect(loc.region.startLine).toBeGreaterThanOrEqual(1);
        expect(result.partialFingerprints.primaryLocationLineHash).toMatch(/^[a-f0-9]{32}$/);
        expect(result.ruleIndex).toBeGreaterThanOrEqual(0);
        expect(result.ruleIndex).toBeLessThan(run.tool.driver.rules.length);
      }
    } finally {
      removeDemoHome(demoHome);
    }
  });

  it("visualizes hidden Unicode Tag bytes in SARIF messages so PR annotations show them clearly", () => {
    const hidden = String.fromCodePoint(0xe0041, 0xe0042, 0xe0043);
    const report: ScanReport = {
      tool: "canarywire",
      version: "0.3.0",
      generatedAt: "2026-12-17T00:00:00.000Z",
      platform: "linux",
      mode: "target",
      clients: [],
      counts: { servers: 0, files: 1, configs: 0 },
      findings: [
        {
          ruleId: "hidden-unicode-unicode-tag",
          severity: "critical",
          title: "Invisible Unicode Tag characters in skill (3)",
          detail: 'Decoded hidden text: "ABC"',
          source: "/repo/skills/test/SKILL.md",
          line: 4,
          column: 12,
          client: "Claude Code",
          evidence: `clean${hidden}`,
        },
      ],
      severityCounts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
      score: 70,
      grade: "C",
      errors: [],
    };

    const parsed = JSON.parse(renderSarifReport(report, { baseDir: "/repo" }));
    const res = parsed.runs[0].results[0];
    expect(res.level).toBe("error");
    expect(res.locations[0].physicalLocation.artifactLocation.uri).toBe("skills/test/SKILL.md");
    expect(res.locations[0].physicalLocation.region).toEqual({ startLine: 4, startColumn: 12 });
    expect(res.message.text).toContain("<U+E0041");
  });
});

describe("official composite GitHub Action (action.yml)", () => {
  it("exists at repository root and wires SARIF generation + Code Scanning upload safely", () => {
    const actionPath = resolve("action.yml");
    expect(existsSync(actionPath)).toBe(true);
    const content = readFileSync(actionPath, "utf8");
    expect(content).toContain('using: "composite"');
    expect(content).toContain("--sarif");
    expect(content).toContain("github/codeql-action/upload-sarif@v3");
    expect(content).toContain("upload-sarif");
    expect(content).toContain("verify-lock");
  });
});
