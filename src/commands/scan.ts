import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Finding, ScanReport, Severity, TextFileEntry } from "../core/types";
import { SEVERITY_ORDER } from "../core/types";
import { scanUnicode } from "../core/unicode";
import { scanInjection } from "../core/injection";
import { scanSecretsInText } from "../core/secrets";
import { computeScore, countBySeverity } from "../core/scoring";
import { inspectClientCombos, inspectServer } from "../core/server-rules";
import {
  applyPolicyAndBaseline,
  discoverConfigPath,
  loadBaselineFile,
  loadConfigFile,
} from "../core/policy";
import type { CanaryWireBaseline, LoadedConfig } from "../core/policy";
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
  /** Explicit path to `.canarywirerc.json` policy file. */
  configPath?: string;
  /** Disable auto-discovery of `.canarywirerc.json`. */
  noConfig?: boolean;
  /** Explicit path to `canarywire.baseline.json` file. */
  baselinePath?: string;
  /** Skip loading any baseline (used when regenerating a baseline). */
  ignoreBaseline?: boolean;
  /** Scan files/directories even when matched by `.gitignore` in target mode (default false). */
  noGitignore?: boolean;
  /** Override current timestamp (for testing expiring waivers). */
  now?: Date;
}

export function resolveScanBaseDir(target: string | undefined, cwd: string): string {
  if (!target) return resolve(cwd);
  const absTarget = resolve(cwd, target);
  try {
    const st = statSync(absTarget);
    return st.isDirectory() ? absTarget : dirname(absTarget);
  } catch {
    return resolve(cwd);
  }
}

declare const __CANARYWIRE_VERSION__: string | undefined;

/** Walk up from this module until we find our own package.json. */
export function packageVersion(): string {
  if (typeof __CANARYWIRE_VERSION__ === "string" && __CANARYWIRE_VERSION__.length > 0) {
    return __CANARYWIRE_VERSION__;
  }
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
  const discovery = options.target
    ? discoverTarget(options.target, { respectGitignore: !options.noGitignore })
    : discoverMachine(ctx);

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

  // Load `.canarywirerc.json` policy and optional baseline (skipped in synthetic demo mode)
  let loadedConfig: LoadedConfig | undefined;
  if (mode !== "demo" && !options.noConfig) {
    const cfgPath = options.configPath
      ? resolve(ctx.cwd, options.configPath)
      : discoverConfigPath({ target: options.target, cwd: ctx.cwd });
    if (cfgPath) {
      loadedConfig = loadConfigFile(cfgPath);
    }
  }

  let loadedBaseline: CanaryWireBaseline | undefined;
  let resolvedBaselinePath: string | undefined;
  if (mode !== "demo" && !options.ignoreBaseline) {
    if (options.baselinePath) {
      resolvedBaselinePath = resolve(ctx.cwd, options.baselinePath);
      loadedBaseline = loadBaselineFile(resolvedBaselinePath);
    } else if (loadedConfig?.config.baseline) {
      resolvedBaselinePath = resolve(dirname(loadedConfig.path), loadedConfig.config.baseline);
      loadedBaseline = loadBaselineFile(resolvedBaselinePath);
    }
  }

  const baseDir = resolveScanBaseDir(options.target, ctx.cwd);
  const policyResult = applyPolicyAndBaseline(findings, {
    config: loadedConfig?.config,
    baseline: loadedBaseline,
    baseDir,
    home,
    platform: ctx.platform,
    now: options.now,
  });

  const activeFindings = policyResult.active;
  const suppressedFindings = policyResult.suppressed;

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

  const { score, grade } = computeScore(activeFindings);
  const severityCounts: Record<Severity, number> = countBySeverity(activeFindings);

  return {
    tool: "canarywire",
    version: packageVersion(),
    generatedAt: new Date().toISOString(),
    platform: ctx.platform,
    mode,
    clients,
    counts: { servers: discovery.servers.length, files: discovery.files.length, configs: discovery.configs.length },
    findings: activeFindings,
    severityCounts,
    score,
    grade,
    errors: discovery.errors.map((e) => ({ path: display(e.path), message: e.message })),
    ...(suppressedFindings.length > 0
      ? { suppressedCount: suppressedFindings.length, suppressed: suppressedFindings }
      : {}),
    ...(loadedConfig ? { configPath: display(loadedConfig.path) } : {}),
    ...(resolvedBaselinePath ? { baselinePath: display(resolvedBaselinePath) } : {}),
  };
}
