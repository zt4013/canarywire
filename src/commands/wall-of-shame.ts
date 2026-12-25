import { homedir } from "node:os";
import { basename, resolve } from "node:path";
import { extractServers } from "../adapters/discover";
import { parseJsonc, parseToml } from "../adapters/parsers";
import { gitShowFile, readGitHistory, resolveGitRoot } from "../core/git-history";
import { scanInjection } from "../core/injection";
import { applyPolicyAndBaseline, discoverConfigPath, loadConfigFile } from "../core/policy";
import { countBySeverity, worstSeverity } from "../core/scoring";
import { scanSecretsInText } from "../core/secrets";
import { inspectServer } from "../core/server-rules";
import { scanUnicode } from "../core/unicode";
import type { Finding, Severity } from "../core/types";
import { SEVERITY_ORDER } from "../core/types";
import { packageVersion } from "./scan";

export interface WallOfShameOptions {
  target?: string;
  cwd?: string;
  home?: string;
  ref?: string;
  limit?: number;
  since?: string;
  author?: string;
  /** Minimum severity that counts as "would block" (default: "high"). */
  blockThreshold?: Severity;
  configPath?: string;
  noConfig?: boolean;
  platform?: NodeJS.Platform;
  now?: Date;
}

export interface ShameCommitEntry {
  hash: string;
  date: string;
  author: string;
  subject: string;
  wouldBlock: boolean;
  worstSeverity: Severity;
  ruleIds: string[];
  findings: Finding[];
}

export interface RuleLeaderboardEntry {
  ruleId: string;
  commits: number;
}

export interface WallOfShameReport {
  tool: "canarywire";
  version: string;
  mode: "wall-of-shame";
  generatedAt: string;
  ref: string;
  limit: number;
  since?: string;
  author?: string;
  blockThreshold: Severity;
  commitsScanned: number;
  blockedCommits: number;
  blockedPercent: number;
  skippedFiles: number;
  severityCounts: Record<Severity, number>;
  topRules: RuleLeaderboardEntry[];
  commits: ShameCommitEntry[];
}

const MCP_CONFIG_BASENAMES = new Set([
  "mcp.json",
  ".mcp.json",
  "claude_desktop_config.json",
  "mcp_config.json",
  "settings.json",
  "config.toml",
]);

function isMcpConfigFile(filePath: string): boolean {
  return MCP_CONFIG_BASENAMES.has(basename(filePath).toLowerCase());
}

function inspectMcpSnapshot(snapshot: string, filePath: string, home: string): Finding[] {
  let parsed: unknown;
  try {
    parsed = /\.toml$/i.test(filePath) ? parseToml(snapshot) : parseJsonc(snapshot);
  } catch {
    return [];
  }
  const servers = extractServers(parsed, "git-history", filePath);
  const findings: Finding[] = [];
  for (const server of servers) {
    findings.push(...inspectServer(server, { display: (p) => p, home }));
  }
  return findings;
}

function findingKey(f: Finding): string {
  return `${f.ruleId}|${f.subject ?? ""}|${f.evidence ?? ""}`;
}

function scanAddedText(source: string, addedLines: { line: number; text: string }[]): Finding[] {
  const findings: Finding[] = [];
  const joined = addedLines.map((l) => l.text).join("\n");
  const lineNumberFor = (localLine: number): number => addedLines[localLine - 1]?.line ?? localLine;

  for (const g of scanUnicode(joined)) {
    const labels: Record<typeof g.category, string> = {
      "unicode-tag": "invisible Unicode Tag characters",
      bidi: "bidirectional-override characters",
      "zero-width": "zero-width characters",
      "variation-selector": "stray variation selectors",
      control: "control characters",
    };
    findings.push({
      ruleId: `hidden-unicode-${g.category}`,
      severity: g.severity,
      title: `${labels[g.category]![0]!.toUpperCase()}${labels[g.category]!.slice(1)} (${g.count})`,
      detail: g.decoded
        ? `Invisible to humans, readable by the model. Decoded hidden text: "${g.decoded.length > 160 ? g.decoded.slice(0, 157) + "…" : g.decoded}"`
        : `${g.count} hidden character(s) (${g.codePoints.join(", ")}) introduced in this commit.`,
      line: lineNumberFor(g.line),
      column: g.column,
      evidence: g.context,
      source,
      client: "git-history",
    });
  }

  for (const h of scanInjection(joined)) {
    const docOnly = h.ruleId === "download-and-execute-instruction";
    findings.push({
      ruleId: h.ruleId,
      severity: h.severity,
      title: docOnly
        ? "Download-and-execute instruction added"
        : h.ruleId === "prompt-injection-hidden-comment"
          ? `Prompt injection hidden in an HTML comment: ${h.label}`
          : `Prompt-injection wording: ${h.label}`,
      detail: docOnly
        ? "`curl | sh` style install steps run unreviewed, mutable code."
        : "Added wording tries to steer an AI agent reading this file.",
      line: lineNumberFor(h.line),
      evidence: h.snippet,
      source,
      client: "git-history",
    });
  }

  const seenSecrets = new Set<string>();
  for (const s of scanSecretsInText(joined)) {
    const key = `${s.type}|${s.preview}`;
    if (seenSecrets.has(key)) continue;
    seenSecrets.add(key);
    findings.push({
      ruleId: "secret-exposed",
      severity: "high",
      title: `${s.type} added in commit`,
      detail: "Plaintext credentials committed to git history stay exposed even after later deletion.",
      evidence: s.preview,
      source,
      client: "git-history",
    });
  }

  return findings;
}

export async function runWallOfShame(options: WallOfShameOptions = {}): Promise<WallOfShameReport> {
  const cwd = options.cwd ?? process.cwd();
  const home = options.home ?? homedir();
  const ref = options.ref?.trim() || "HEAD";
  const limit = Math.max(1, Math.floor(options.limit ?? 200));
  const blockThreshold: Severity = options.blockThreshold ?? "high";
  const thresholdRank = SEVERITY_ORDER[blockThreshold];

  const gitRoot = await resolveGitRoot(options.target ? resolve(cwd, options.target) : cwd);
  const targetPath = options.target ? resolve(cwd, options.target) : undefined;

  let loadedConfig;
  if (!options.noConfig) {
    const cfgPath = options.configPath
      ? resolve(cwd, options.configPath)
      : discoverConfigPath({ target: options.target, cwd: gitRoot });
    if (cfgPath) {
      loadedConfig = loadConfigFile(cfgPath);
    }
  }

  const history = await readGitHistory({
    cwd: gitRoot,
    targetPath,
    ref,
    limit,
    since: options.since,
    author: options.author,
  });

  const allActiveFindings: Finding[] = [];
  const ruleCommitCounts = new Map<string, number>();
  const shameCommits: ShameCommitEntry[] = [];

  for (const commit of history.commits) {
    const rawFindings: Finding[] = [];
    for (const file of commit.files) {
      const addedFindings = scanAddedText(file.path, file.addedLines);
      rawFindings.push(...addedFindings);

      // For known MCP config files, run full `inspectServer` on the commit snapshot
      // and blame only rules newly introduced compared to the parent commit.
      if (isMcpConfigFile(file.path)) {
        const snapshot = await gitShowFile(gitRoot, commit.hash, file.path);
        if (snapshot) {
          const currentServerFindings = inspectMcpSnapshot(snapshot, file.path, home);
          if (currentServerFindings.length > 0) {
            const parentSnapshot = await gitShowFile(gitRoot, `${commit.hash}^`, file.path);
            const parentKeys = new Set(
              parentSnapshot
                ? inspectMcpSnapshot(parentSnapshot, file.path, home).map(findingKey)
                : [],
            );
            const addedSecretKeys = new Set(
              addedFindings
                .filter((f) => f.ruleId === "secret-exposed")
                .map((f) => f.evidence ?? ""),
            );
            for (const sf of currentServerFindings) {
              if (parentKeys.has(findingKey(sf))) continue;
              if (sf.ruleId === "secret-exposed" && addedSecretKeys.has(sf.evidence ?? "")) continue;
              rawFindings.push(sf);
            }
          }
        }
      }
    }

    const active = loadedConfig
      ? applyPolicyAndBaseline(rawFindings, {
          config: loadedConfig.config,
          baseDir: gitRoot,
          home,
          platform: options.platform ?? process.platform,
          now: options.now,
        }).active
      : rawFindings;

    if (active.length === 0) continue;

    const worst = worstSeverity(active) ?? "info";
    const ruleIds = [...new Set(active.map((f) => f.ruleId))].sort();
    const wouldBlock = active.some((f) => SEVERITY_ORDER[f.severity] >= thresholdRank);

    for (const ruleId of ruleIds) {
      ruleCommitCounts.set(ruleId, (ruleCommitCounts.get(ruleId) ?? 0) + 1);
    }
    allActiveFindings.push(...active);

    shameCommits.push({
      hash: commit.hash,
      date: commit.date,
      author: commit.author,
      subject: commit.subject,
      wouldBlock,
      worstSeverity: worst,
      ruleIds,
      findings: active,
    });
  }

  shameCommits.sort(
    (a, b) =>
      Number(b.wouldBlock) - Number(a.wouldBlock) ||
      SEVERITY_ORDER[b.worstSeverity] - SEVERITY_ORDER[a.worstSeverity],
  );

  const blockedCommits = shameCommits.filter((c) => c.wouldBlock).length;
  const commitsScanned = history.commits.length;
  const blockedPercent = commitsScanned > 0 ? Math.round((blockedCommits / commitsScanned) * 1000) / 10 : 0;

  const topRules: RuleLeaderboardEntry[] = [...ruleCommitCounts.entries()]
    .map(([ruleId, commits]) => ({ ruleId, commits }))
    .sort((a, b) => b.commits - a.commits || a.ruleId.localeCompare(b.ruleId))
    .slice(0, 10);

  return {
    tool: "canarywire",
    version: packageVersion(),
    mode: "wall-of-shame",
    generatedAt: new Date().toISOString(),
    ref,
    limit,
    ...(options.since ? { since: options.since } : {}),
    ...(options.author ? { author: options.author } : {}),
    blockThreshold,
    commitsScanned,
    blockedCommits,
    blockedPercent,
    skippedFiles: history.skippedFiles,
    severityCounts: countBySeverity(allActiveFindings),
    topRules,
    commits: shameCommits,
  };
}
