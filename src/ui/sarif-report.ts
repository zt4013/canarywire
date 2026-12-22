import { createHash } from "node:crypto";
import { isAbsolute, relative } from "node:path";
import type { TrapReport, TrapTimelineItem } from "../commands/trap";
import type { VerifyReport } from "../commands/verify";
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

function fingerprintString(input: string): string {
  return createHash("sha256").update(input).digest("hex").slice(0, 32);
}

function buildSarifDocument(
  version: string,
  rules: Record<string, unknown>[],
  results: Record<string, unknown>[],
): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CanaryWire",
            version,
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

function ensureRule(
  ruleIndexById: Map<string, number>,
  rules: Record<string, unknown>[],
  ruleId: string,
  severity: Severity,
  shortText: string,
  fullText: string,
  tags: string[],
): number {
  const existing = ruleIndexById.get(ruleId);
  if (existing !== undefined) return existing;
  const idx = rules.length;
  ruleIndexById.set(ruleId, idx);
  rules.push({
    id: ruleId,
    name: toRuleName(ruleId) || "CanaryWireRule",
    shortDescription: { text: visualize(shortText) },
    fullDescription: { text: visualize(fullText) },
    helpUri: "https://github.com/zt4013/canarywire#readme",
    defaultConfiguration: { level: mapSeverityToLevel(severity) },
    properties: {
      tags,
      "security-severity": mapSeverityToScore(severity),
    },
  });
  return idx;
}

/**
 * Render a strict SARIF 2.1.0 JSON document compatible with GitHub Security Code Scanning.
 */
export function renderSarifReport(report: ScanReport, opts: SarifRenderOptions = {}): string {
  const ruleIndexById = new Map<string, number>();
  const rules: Record<string, unknown>[] = [];

  for (const f of report.findings) {
    ensureRule(ruleIndexById, rules, f.ruleId, f.severity, f.title, f.detail, ["security", "ai-agent", "mcp"]);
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

  return buildSarifDocument(report.version, rules, results);
}

function trapRuleId(item: TrapTimelineItem): string {
  if (item.canaryHits && item.canaryHits.length > 0) return "trap-canary-leak";
  if (item.blocked) return "trap-blocked-egress";
  if (item.category === "metadata") return "trap-metadata-alert";
  if (item.category === "file-access") return "trap-file-access";
  return "trap-egress-observed";
}

/**
 * Render a SARIF 2.1.0 report for a `canarywire trap` dynamic sandbox execution.
 */
export function renderTrapSarifReport(report: TrapReport, opts: SarifRenderOptions = {}): string {
  const ruleIndexById = new Map<string, number>();
  const rules: Record<string, unknown>[] = [];
  const rawTarget = report.command[0] ?? "canarywire-trap-target";
  const targetUri = normalizeSarifUri(rawTarget, opts.baseDir);

  const results = report.timeline.map((item, idx) => {
    const ruleId = trapRuleId(item);
    const ruleIndex = ensureRule(
      ruleIndexById,
      rules,
      ruleId,
      item.severity,
      item.summary,
      item.detail,
      ["security", "ai-agent", "mcp", "sandbox"],
    );
    const messageText = `${visualize(item.summary)} — ${visualize(item.detail)}`;
    const fp = fingerprintString(`${ruleId}|${targetUri}|${item.category}|${item.summary}|${idx}`);

    return {
      ruleId,
      ruleIndex,
      level: mapSeverityToLevel(item.severity),
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: targetUri },
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fp,
      },
      properties: {
        severity: item.severity,
        category: item.category,
        tag: item.tag,
        offsetMs: item.offsetMs,
        blocked: item.blocked,
        ...(item.canaryHits && item.canaryHits.length > 0
          ? { canaryHits: item.canaryHits.map((h) => `${h.canaryId}:${h.encoding}`) }
          : {}),
      },
    };
  });

  return buildSarifDocument(report.version, rules, results);
}

/**
 * Render a SARIF 2.1.0 report for a `canarywire verify` integrity & rug-pull check.
 */
export function renderVerifySarifReport(report: VerifyReport, opts: SarifRenderOptions = {}): string {
  const ruleIndexById = new Map<string, number>();
  const rules: Record<string, unknown>[] = [];

  const results = report.drifts.map((d) => {
    const ruleIndex = ensureRule(
      ruleIndexById,
      rules,
      d.kind,
      d.severity,
      d.title,
      d.detail,
      ["security", "ai-agent", "mcp", "supply-chain", "integrity"],
    );
    const uri = normalizeSarifUri(d.source, opts.baseDir);
    const extras: string[] = [];
    if (d.hiddenPayload) extras.push(`Hidden payload: ${visualize(d.hiddenPayload)}`);
    if (d.before !== undefined) extras.push(`Before: ${visualize(d.before)}`);
    if (d.after !== undefined) extras.push(`After: ${visualize(d.after)}`);
    const messageText = `${visualize(d.title)} — ${visualize(d.detail)}${extras.length > 0 ? ` (${extras.join(" | ")})` : ""}`;

    return {
      ruleId: d.kind,
      ruleIndex,
      level: mapSeverityToLevel(d.severity),
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprintString(`${d.kind}|${uri}|${d.subject}|${d.title}`),
      },
      properties: {
        severity: d.severity,
        subject: d.subject,
        ...(d.before !== undefined ? { before: visualize(d.before) } : {}),
        ...(d.after !== undefined ? { after: visualize(d.after) } : {}),
        ...(d.hiddenPayload ? { hiddenPayload: visualize(d.hiddenPayload) } : {}),
      },
    };
  });

  return buildSarifDocument(report.version, rules, results);
}
