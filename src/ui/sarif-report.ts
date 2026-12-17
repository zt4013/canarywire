import { createHash } from "node:crypto";
import { isAbsolute, relative } from "node:path";
import type { Finding, ScanReport, Severity } from "../core/types";
import { visualize } from "../core/unicode";

export interface SarifRenderOptions {
  /** Repository / workspace root used to convert absolute file paths into clean repo-relative URIs. */
  baseDir?: string;
}

type SarifLevel = "error" | "warning" | "note";

function mapSeverityToLevel(sev: Severity): SarifLevel {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

/** GitHub Code Scanning requires `security-severity` as a numeric string ("0.0"–"10.0"). */
function mapSeverityToScore(sev: Severity): string {
  switch (sev) {
    case "critical":
      return "9.5";
    case "high":
      return "7.8";
    case "medium":
      return "5.5";
    case "low":
      return "3.0";
    case "info":
      return "1.0";
  }
}

function toRuleName(ruleId: string): string {
  return ruleId
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((part) => part[0]!.toUpperCase() + part.slice(1))
    .join("");
}

/**
 * Convert an arbitrary Windows/POSIX/redacted source path into a clean relative
 * POSIX URI suitable for GitHub Code Scanning `artifactLocation.uri`.
 */
export function normalizeSarifUri(source: string, baseDir?: string): string {
  let clean = source.trim();
  const isWinAbs = /^[a-zA-Z]:[\\/]/.test(clean);

  if (baseDir && (isAbsolute(clean) || isWinAbs)) {
    const normSource = clean.replace(/\\/g, "/");
    const normBase = baseDir.replace(/\\/g, "/").replace(/\/+$/, "");
    if (normSource.toLowerCase().startsWith(normBase.toLowerCase() + "/")) {
      clean = normSource.slice(normBase.length + 1);
    } else if (!isWinAbs) {
      const rel = relative(baseDir, clean).replace(/\\/g, "/");
      if (rel && !rel.startsWith("..")) clean = rel;
    }
  }

  clean = clean.replace(/\\/g, "/");
  clean = clean.replace(/^~\//, "");
  clean = clean.replace(/^[a-zA-Z]:\/+/, "");
  clean = clean.replace(/^\/+/, "");
  if (!clean) clean = "unknown-target";

  return clean
    .split("/")
    .map((seg) => encodeURI(seg))
    .join("/");
}

function fingerprintFinding(f: Finding, uri: string, line: number): string {
  return createHash("sha256")
    .update(`${f.ruleId}|${uri}|${line}|${f.title}`)
    .digest("hex")
    .slice(0, 32);
}

/**
 * Render a strict SARIF 2.1.0 JSON document compatible with GitHub Security Code Scanning.
 */
export function renderSarifReport(report: ScanReport, opts: SarifRenderOptions = {}): string {
  const ruleIndexById = new Map<string, number>();
  const rules: Record<string, unknown>[] = [];

  for (const f of report.findings) {
    if (ruleIndexById.has(f.ruleId)) continue;
    const idx = rules.length;
    ruleIndexById.set(f.ruleId, idx);
    rules.push({
      id: f.ruleId,
      name: toRuleName(f.ruleId) || "CanaryWireRule",
      shortDescription: {
        text: visualize(f.title),
      },
      fullDescription: {
        text: visualize(f.detail),
      },
      helpUri: "https://github.com/zt4013/canarywire#readme",
      defaultConfiguration: {
        level: mapSeverityToLevel(f.severity),
      },
      properties: {
        tags: ["security", "ai-agent", "mcp"],
        "security-severity": mapSeverityToScore(f.severity),
      },
    });
  }

  const results = report.findings.map((f) => {
    const uri = normalizeSarifUri(f.source, opts.baseDir);
    const startLine = typeof f.line === "number" && f.line >= 1 ? Math.floor(f.line) : 1;
    const region: Record<string, number> = { startLine };
    if (typeof f.column === "number" && f.column >= 1) {
      region["startColumn"] = Math.floor(f.column);
    }

    const evidenceSuffix = f.evidence ? ` Evidence: ${visualize(f.evidence)}` : "";
    const messageText = `${visualize(f.title)} — ${visualize(f.detail)}${evidenceSuffix}`;

    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIndexById.get(f.ruleId) ?? 0,
      level: mapSeverityToLevel(f.severity),
      message: {
        text: messageText,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri,
            },
            region,
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprintFinding(f, uri, startLine),
      },
      properties: {
        severity: f.severity,
        ...(f.client ? { client: f.client } : {}),
      },
    };
  });

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CanaryWire",
            version: report.version,
            informationUri: "https://github.com/zt4013/canarywire",
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
