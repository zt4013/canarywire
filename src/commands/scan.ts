import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import type { Finding, ScanReport, Severity, TextFileEntry } from "../core/types";
import { SEVERITY_ORDER } from "../core/types";
import { scanUnicode } from "../core/unicode";
import { scanInjection } from "../core/injection";
import { scanSecretsInText } from "../core/secrets";
import { computeScore, countBySeverity } from "../core/scoring";
import { inspectClientCombos, inspectServer } from "../core/server-rules";
import { discoverMachine, discoverTarget, readTextFile } from "../adapters/discover";
import type { DiscoverContext } from "../adapters/discover";

export interface ScanOptions {
  /** Scan one file/dir instead of the whole machine. */
  target?: string;
  home?: string;
  cwd?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  /** Replace the home directory with `~` in every reported path (default true). */
  redact?: boolean;
  mode?: ScanReport["mode"];
}

/** Walk up from this module until we find our own package.json. */
export function packageVersion(): string {
  try {
    let dir = dirname(fileURLToPath(import.meta.url));
    for (let i = 0; i < 5; i++) {
      const candidate = join(dir, "package.json");
      if (existsSync(candidate)) {
        const pkg = JSON.parse(readFileSync(candidate, "utf8")) as { name?: string; version?: string };
        if (pkg.name === "canarywire" && pkg.version) return pkg.version;
      }
      dir = dirname(dir);
    }
  } catch {
    /* fall through */
  }
  return "0.0.0";
}

export function makeDisplay(home: string, redact: boolean): (path: string) => string {
  if (!redact || home === "") return (p) => p;
  const norm = (p: string): string => p.replace(/\\/g, "/");
  const h = norm(home).replace(/\/+$/, "").toLowerCase();
  return (p) => {
    const n = norm(p);
    if (n.toLowerCase() === h) return "~";
    if (n.toLowerCase().startsWith(h + "/")) return "~" + n.slice(h.length);
    return p;
  };
}

function textFindings(file: TextFileEntry, text: string, display: (p: string) => string): Finding[] {
  const findings: Finding[] = [];
  const base = { source: display(file.path), client: file.client };
  const kindLabel = file.kind === "skill" ? "skill" : file.kind === "rules" ? "rules file" : "file";

  for (const g of scanUnicode(text)) {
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
      title: `${labels[g.category]![0]!.toUpperCase()}${labels[g.category]!.slice(1)} in ${kindLabel} (${g.count})`,
      detail: g.decoded
        ? `Invisible to humans, readable by the model. Decoded hidden text: "${g.decoded.length > 160 ? g.decoded.slice(0, 157) + "…" : g.decoded}"`
        : `${g.count} hidden character(s) (${g.codePoints.join(", ")}) that editors and diffs do not show.`,
      line: g.line,
      column: g.column,
      evidence: g.context,
      ...base,
    });
  }

  for (const h of scanInjection(text)) {
    const docOnly = h.ruleId === "download-and-execute-instruction";
    findings.push({
      ruleId: h.ruleId,
      severity: h.severity,
      title: docOnly
        ? `This ${kindLabel} tells the agent to download and execute remote code`
        : h.ruleId === "prompt-injection-hidden-comment"
          ? `Prompt injection hidden in an HTML comment: ${h.label}`
          : `Prompt-injection wording: ${h.label}`,
      detail: docOnly
        ? "`curl | sh` style install steps run unreviewed, mutable code. Fine for docs you trust; risky if an agent follows it automatically."
        : h.ruleId === "prompt-injection-hidden-comment"
          ? "HTML comments are invisible once Markdown is rendered, but the agent still reads them."
          : `This ${kindLabel} contains wording that tries to steer the model. Review it before trusting it.`,
      line: h.line,
      evidence: h.snippet,
      ...base,
    });
  }

  const seen = new Set<string>();
  for (const s of scanSecretsInText(text)) {
    const key = `${s.type}|${s.preview}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({
      ruleId: "secret-exposed",
      severity: "high",
      title: `${s.type} found in ${kindLabel}`,
      detail: "Plaintext credentials in files an agent reads are exposed to every tool and plugin in the session.",
      evidence: s.preview,
      ...base,
    });
  }
  return findings;
}

export function runScan(options: ScanOptions = {}): ScanReport {
  const home = options.home ?? homedir();
  const ctx: DiscoverContext = {
    home,
    cwd: options.cwd ?? process.cwd(),
    platform: options.platform ?? process.platform,
    env: options.env ?? process.env,
  };
  const display = makeDisplay(home, options.redact ?? true);
  const mode = options.mode ?? (options.target ? "target" : "machine");
  const discovery = options.target ? discoverTarget(options.target) : discoverMachine(ctx);

  const findings: Finding[] = [];

  for (const server of discovery.servers) findings.push(...inspectServer(server, { display, home }));

  const byClient = new Map<string, typeof discovery.servers>();
  for (const s of discovery.servers) byClient.set(s.client, [...(byClient.get(s.client) ?? []), s]);
  for (const [client, servers] of byClient) findings.push(...inspectClientCombos(client, servers, display));

  for (const file of discovery.files) {
    const text = readTextFile(file.path);
    if (text !== undefined) findings.push(...textFindings(file, text, display));
  }

  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.source.localeCompare(b.source) ||
      (a.line ?? 0) - (b.line ?? 0),
  );

  const clientNames = new Set<string>([
    ...discovery.servers.map((s) => s.client),
    ...discovery.files.map((f) => f.client),
    ...discovery.configs.map((c) => c.client),
  ]);
  const clients = [...clientNames].sort().map((name) => ({
    name,
    servers: discovery.servers.filter((s) => s.client === name).length,
    files: discovery.files.filter((f) => f.client === name).length,
  }));

  const { score, grade } = computeScore(findings);
  const severityCounts: Record<Severity, number> = countBySeverity(findings);

  return {
    tool: "canarywire",
    version: packageVersion(),
    generatedAt: new Date().toISOString(),
    platform: ctx.platform,
    mode,
    clients,
    counts: { servers: discovery.servers.length, files: discovery.files.length, configs: discovery.configs.length },
    findings,
    severityCounts,
    score,
    grade,
    errors: discovery.errors.map((e) => ({ path: display(e.path), message: e.message })),
  };
}
