import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { parseJsonc } from "../adapters/parsers";
import type { WrapMode } from "../sandbox/stdio-firewall";
import {
  classifyToolCategories,
  DEFAULT_JUDGE_MODEL,
  DEFAULT_OLLAMA_ENDPOINT,
  extractDomainsFromValue,
  validateJudgeEndpoint,
} from "./intent-judge";
import type {
  IntentJudgeConfig,
  IntentJudgeOnEscalate,
  IntentJudgeOnUnavailable,
  IntentJudgeProvider,
  IntentJudgeTrigger,
  ToolCategory,
} from "./intent-judge";
import type { AgentRoleCapabilityProfile, LineagePolicyConfig, LineagePropagationMode } from "./lineage";
import type { Finding, Severity, SuppressedFinding } from "./types";

/**
 * Policy configuration (`.canarywirerc.json`) and baseline suppression engine.
 *
 * Design goals:
 * - Zero runtime dependencies (uses built-in JSONC parser + safe glob matcher).
 * - Line-independent finding fingerprints so baselines stay valid across unrelated edits
 *   and across Windows / macOS / Linux path separators.
 * - Zero raw secrets written to baseline files.
 * - Supports optional ISO `expires` dates on config suppressions so temporary waivers
 *   expire automatically.
 */

export interface SuppressionRule {
  /** Exact rule ID or glob pattern (e.g. "unpinned-*", "remote-endpoint"). */
  ruleId?: string;
  /** Normalized POSIX path glob (e.g. "fixtures/**", "**\/SKILL.md"). */
  path?: string;
  /** Exact finding fingerprint or prefix (>= 8 hex chars). */
  fingerprint?: string;
  /** Exact subject or glob (e.g. server name). */
  subject?: string;
  /** Human-readable audit justification. */
  reason?: string;
  /** Optional ISO expiration date (YYYY-MM-DD). Once past, the suppression no longer applies. */
  expires?: string;
}

export interface RuntimePolicyConfig {
  /** Protect CanaryWire configs, agent hooks, Git/CI hooks & ~/.ssh from agent writes (default: true). */
  selfTamperGuard?: boolean;
  /** Optional allowlist ceiling of POSIX path globs agents may write to. */
  fsAllowWrite?: string[];
  /** POSIX path globs agents are forbidden from writing to. */
  fsDenyWrite?: string[];
  /** POSIX path globs agents are forbidden from reading. */
  fsDenyRead?: string[];
  /** Allowlisted outbound domains inherited by wrap/trap. */
  allowedDomains?: string[];
  /** Explicitly denied outbound domains. */
  deniedDomains?: string[];
}

export interface PolicyWebhookConfig {
  url: string;
  format?: "auto" | "slack" | "discord" | "feishu" | "generic";
  minSeverity?: Severity;
  actions?: Array<"blocked" | "sanitized" | "audited">;
  /** Name of environment variable containing HMAC signing secret (keeps config secret-free). */
  secretEnv?: string;
  headers?: Record<string, string>;
}

export interface AlertsPolicyConfig {
  webhooks?: PolicyWebhookConfig[];
  dedupeWindowMs?: number;
  maxPerMinute?: number;
}

export type PolicyRuleAction = "allow" | "audit" | "prompt" | "judge" | "block";

export interface PolicyRuleCondition {
  tainted?: boolean;
  toolName?: string[];
  toolCategory?: ToolCategory[];
  path?: string[];
  domain?: string[];
  agentRole?: string[];
  phase?: "pre" | "post";
  minDepth?: number;
}

export interface PolicyConditionalRule {
  id: string;
  when: PolicyRuleCondition;
  then: PolicyRuleAction;
  severity?: Severity;
  reason?: string;
  enabled?: boolean;
}

export interface ConditionalRuleEvalContext {
  phase: "pre" | "post";
  tainted: boolean;
  toolName: string;
  toolCategories?: readonly ToolCategory[];
  toolInput?: unknown;
  targetPaths?: readonly string[];
  shellCommand?: string;
  agentRole?: string;
  lineageDepth?: number;
  transport?: "hook" | "stdio" | "http-proxy";
  cwd?: string;
  home?: string;
  platform?: NodeJS.Platform;
}

export interface ConditionalRuleEvalResult {
  matchedRules: PolicyConditionalRule[];
  effectiveAction?: PolicyRuleAction;
  primaryRule?: PolicyConditionalRule;
  triggerJudge: boolean;
}

export interface CanaryWireConfig {
  policyVersion?: 2 | 3;
  ignoreRules?: string[];
  ignorePaths?: string[];
  suppressions?: SuppressionRule[];
  baseline?: string;
  failOn?: Severity;
  runtime?: RuntimePolicyConfig;
  lineage?: LineagePolicyConfig;
  intentJudge?: IntentJudgeConfig;
  rules?: PolicyConditionalRule[];
  alerts?: AlertsPolicyConfig;
}

export interface LoadedConfig {
  path: string;
  config: CanaryWireConfig;
}

export interface BaselineEntry {
  fingerprint: string;
  ruleId: string;
  severity: Severity;
  source: string;
  title: string;
  subject?: string;
  reason?: string;
}

export interface CanaryWireBaseline {
  schemaVersion: 1;
  tool: "canarywire";
  version: string;
  generatedAt: string;
  entries: BaselineEntry[];
}

export interface ApplyPolicyResult {
  active: Finding[];
  suppressed: SuppressedFinding[];
  expiredRuleCount: number;
}

export const DEFAULT_CONFIG_FILENAME = ".canarywirerc.json";
export const DEFAULT_BASELINE_FILENAME = "canarywire.baseline.json";

const VALID_SEVERITIES = new Set<string>(["critical", "high", "medium", "low", "info"]);

/**
 * Convert a file path into a clean, cross-OS POSIX path relative to `baseDir` when possible.
 * If `source` was home-redacted (`~/...`) and `home` is provided, expands it in memory first
 * so redacted and unredacted (`--sarif` / `--no-redact`) scans yield identical relative paths.
 */
export function normalizePolicyPath(source: string, baseDir?: string, home?: string): string {
  let clean = source.trim().replace(/\\/g, "/");
  const normHome = home ? home.replace(/\\/g, "/").replace(/\/+$/, "") : undefined;

  if (normHome && (clean === "~" || clean.startsWith("~/"))) {
    clean = clean === "~" ? normHome : `${normHome}${clean.slice(1)}`;
  }

  const isWinAbs = /^[a-zA-Z]:\//.test(clean);

  if (baseDir && (isAbsolute(clean) || isWinAbs)) {
    const normBase = baseDir.replace(/\\/g, "/").replace(/\/+$/, "");
    if (clean.toLowerCase() === normBase.toLowerCase()) {
      clean = ".";
    } else if (clean.toLowerCase().startsWith(normBase.toLowerCase() + "/")) {
      clean = clean.slice(normBase.length + 1);
    } else if (!isWinAbs) {
      const rel = relative(baseDir, clean).replace(/\\/g, "/");
      if (rel && !rel.startsWith("..")) clean = rel;
    }
  }

  // If still absolute under `home` (machine scan outside baseDir), re-redact to `~` for portability
  if (normHome) {
    if (clean.toLowerCase() === normHome.toLowerCase()) {
      clean = "~";
    } else if (clean.toLowerCase().startsWith(normHome.toLowerCase() + "/")) {
      clean = "~" + clean.slice(normHome.length);
    }
  }

  clean = clean.replace(/^\.\//, "");
  return clean;
}

/**
 * Compute a stable, line-independent 32-char hex fingerprint for a finding.
 */
export function computeFindingFingerprint(finding: Finding, baseDir?: string, home?: string): string {
  const normPath = normalizePolicyPath(finding.source, baseDir, home);
  const payload = [
    finding.ruleId,
    normPath,
    finding.subject ?? "",
    finding.title,
    finding.evidence ?? "",
  ].join("\0");
  return createHash("sha256").update(payload).digest("hex").slice(0, 32);
}

/**
 * Safe, linear-time glob matcher supporting `**`, `*`, and `?` over POSIX-style strings.
 * Avoids regex backtracking / ReDoS.
 */
export function matchGlob(pattern: string, input: string, caseInsensitive = false): boolean {
  const normPat = pattern.replace(/\\/g, "/").replace(/^\.\//, "");
  const normVal = input.replace(/\\/g, "/").replace(/^\.\//, "");
  const p = caseInsensitive ? normPat.toLowerCase() : normPat;
  const s = caseInsensitive ? normVal.toLowerCase() : normVal;

  const pSegs = p.split("/");
  const sSegs = s.split("/");

  const memo = new Map<number, boolean>();
  const stride = sSegs.length + 1;

  const matchSegment = (pat: string, val: string): boolean => {
    let pi = 0;
    let vi = 0;
    let starPi = -1;
    let starVi = -1;

    while (vi < val.length) {
      if (pi < pat.length && (pat[pi] === "?" || pat[pi] === val[vi])) {
        pi++;
        vi++;
      } else if (pi < pat.length && pat[pi] === "*") {
        starPi = pi;
        starVi = vi;
        pi++;
      } else if (starPi >= 0) {
        pi = starPi + 1;
        starVi++;
        vi = starVi;
      } else {
        return false;
      }
    }
    while (pi < pat.length && pat[pi] === "*") pi++;
    return pi === pat.length;
  };

  const dp = (pi: number, si: number): boolean => {
    const key = pi * stride + si;
    const cached = memo.get(key);
    if (cached !== undefined) return cached;

    let result: boolean;
    if (pi === pSegs.length && si === sSegs.length) {
      result = true;
    } else if (pi === pSegs.length) {
      result = false;
    } else if (pSegs[pi] === "**") {
      // `**` matches 0 segments (skip `**`) OR consumes 1 segment and stays on `**`
      result = dp(pi + 1, si) || (si < sSegs.length && dp(pi, si + 1));
    } else if (si === sSegs.length) {
      result = false;
    } else {
      result = matchSegment(pSegs[pi]!, sSegs[si]!) && dp(pi + 1, si + 1);
    }

    memo.set(key, result);
    return result;
  };

  return dp(0, 0);
}

/**
 * Auto-discover `.canarywirerc.json` in target directory (if any) or `cwd`.
 */
export function discoverConfigPath(opts: { target?: string; cwd: string }): string | undefined {
  const candidates: string[] = [];
  if (opts.target) {
    const absTarget = resolve(opts.cwd, opts.target);
    try {
      const st = statSync(absTarget);
      candidates.push(join(st.isDirectory() ? absTarget : dirname(absTarget), DEFAULT_CONFIG_FILENAME));
    } catch {
      /* ignore non-existent target; discoverTarget handles error */
    }
  }
  candidates.push(join(opts.cwd, DEFAULT_CONFIG_FILENAME));

  const seen = new Set<string>();
  for (const candidate of candidates) {
    const key = candidate.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

export function loadConfigFile(configPath: string): LoadedConfig {
  const absPath = resolve(configPath);
  if (!existsSync(absPath)) {
    throw new Error(`config file not found: ${absPath}`);
  }
  let raw: unknown;
  try {
    raw = parseJsonc(readFileSync(absPath, "utf8"));
  } catch (e) {
    throw new Error(`could not parse config file ${absPath}: ${(e as Error).message}`);
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error(`invalid config file ${absPath}: expected a JSON object`);
  }
  const obj = raw as Record<string, unknown>;
  const config: CanaryWireConfig = {};

  if (obj["policyVersion"] !== undefined) {
    if (obj["policyVersion"] !== 2 && obj["policyVersion"] !== 3) {
      throw new Error(`invalid config ${absPath}: "policyVersion" must be 2 or 3`);
    }
    config.policyVersion = obj["policyVersion"];
  }

  if (obj["ignoreRules"] !== undefined) {
    if (!Array.isArray(obj["ignoreRules"]) || !obj["ignoreRules"].every((v) => typeof v === "string")) {
      throw new Error(`invalid config ${absPath}: "ignoreRules" must be an array of strings`);
    }
    config.ignoreRules = obj["ignoreRules"] as string[];
  }

  if (obj["ignorePaths"] !== undefined) {
    if (!Array.isArray(obj["ignorePaths"]) || !obj["ignorePaths"].every((v) => typeof v === "string")) {
      throw new Error(`invalid config ${absPath}: "ignorePaths" must be an array of strings`);
    }
    config.ignorePaths = obj["ignorePaths"] as string[];
  }

  if (obj["baseline"] !== undefined) {
    if (typeof obj["baseline"] !== "string" || obj["baseline"].trim() === "") {
      throw new Error(`invalid config ${absPath}: "baseline" must be a non-empty string path`);
    }
    config.baseline = obj["baseline"];
  }

  if (obj["failOn"] !== undefined) {
    if (typeof obj["failOn"] !== "string" || !VALID_SEVERITIES.has(obj["failOn"])) {
      throw new Error(`invalid config ${absPath}: "failOn" must be one of critical, high, medium, low, info`);
    }
    config.failOn = obj["failOn"] as Severity;
  }

  if (obj["suppressions"] !== undefined) {
    if (!Array.isArray(obj["suppressions"])) {
      throw new Error(`invalid config ${absPath}: "suppressions" must be an array`);
    }
    const rules: SuppressionRule[] = [];
    for (const item of obj["suppressions"]) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        throw new Error(`invalid config ${absPath}: each suppression entry must be an object`);
      }
      const r = item as Record<string, unknown>;
      const rule: SuppressionRule = {};
      if (typeof r["ruleId"] === "string" && r["ruleId"].trim()) rule.ruleId = r["ruleId"].trim();
      if (typeof r["path"] === "string" && r["path"].trim()) rule.path = r["path"].trim();
      if (typeof r["fingerprint"] === "string" && r["fingerprint"].trim()) rule.fingerprint = r["fingerprint"].trim().toLowerCase();
      if (typeof r["subject"] === "string" && r["subject"].trim()) rule.subject = r["subject"].trim();
      if (typeof r["reason"] === "string" && r["reason"].trim()) rule.reason = r["reason"].trim();
      if (typeof r["expires"] === "string" && r["expires"].trim()) rule.expires = r["expires"].trim();

      if (!rule.ruleId && !rule.path && !rule.fingerprint && !rule.subject) {
        throw new Error(
          `invalid config ${absPath}: suppression entry must specify at least one of ruleId, path, fingerprint, or subject`,
        );
      }
      rules.push(rule);
    }
    config.suppressions = rules;
  }

  if (obj["runtime"] !== undefined) {
    if (typeof obj["runtime"] !== "object" || obj["runtime"] === null || Array.isArray(obj["runtime"])) {
      throw new Error(`invalid config ${absPath}: "runtime" must be an object`);
    }
    const rt = obj["runtime"] as Record<string, unknown>;
    const runtimeCfg: RuntimePolicyConfig = {};
    if (rt["selfTamperGuard"] !== undefined) {
      if (typeof rt["selfTamperGuard"] !== "boolean") {
        throw new Error(`invalid config ${absPath}: "runtime.selfTamperGuard" must be a boolean`);
      }
      runtimeCfg.selfTamperGuard = rt["selfTamperGuard"];
    }
    for (const key of ["fsAllowWrite", "fsDenyWrite", "fsDenyRead", "allowedDomains", "deniedDomains"] as const) {
      if (rt[key] !== undefined) {
        if (!Array.isArray(rt[key]) || !(rt[key] as unknown[]).every((v) => typeof v === "string")) {
          throw new Error(`invalid config ${absPath}: "runtime.${key}" must be an array of strings`);
        }
        runtimeCfg[key] = (rt[key] as string[]).map((s) => s.trim()).filter(Boolean);
      }
    }
    config.runtime = runtimeCfg;
  }

  if (obj["lineage"] !== undefined) {
    if (typeof obj["lineage"] !== "object" || obj["lineage"] === null || Array.isArray(obj["lineage"])) {
      throw new Error(`invalid config ${absPath}: "lineage" must be an object`);
    }
    const ln = obj["lineage"] as Record<string, unknown>;
    const lineageCfg: LineagePolicyConfig = {};
    if (ln["propagationMode"] !== undefined) {
      const validModes = new Set<LineagePropagationMode>([
        "explicit-or-spawn",
        "workspace-strict",
        "explicit-only",
      ]);
      if (typeof ln["propagationMode"] !== "string" || !validModes.has(ln["propagationMode"] as LineagePropagationMode)) {
        throw new Error(
          `invalid config ${absPath}: "lineage.propagationMode" must be one of explicit-or-spawn, workspace-strict, explicit-only`,
        );
      }
      lineageCfg.propagationMode = ln["propagationMode"] as LineagePropagationMode;
    }
    if (ln["handoffTtlMs"] !== undefined) {
      if (typeof ln["handoffTtlMs"] !== "number" || ln["handoffTtlMs"] <= 0) {
        throw new Error(`invalid config ${absPath}: "lineage.handoffTtlMs" must be a positive number`);
      }
      lineageCfg.handoffTtlMs = ln["handoffTtlMs"];
    }
    if (ln["roles"] !== undefined) {
      if (typeof ln["roles"] !== "object" || ln["roles"] === null || Array.isArray(ln["roles"])) {
        throw new Error(`invalid config ${absPath}: "lineage.roles" must be an object`);
      }
      const rolesMap: Record<string, AgentRoleCapabilityProfile> = {};
      const validWrapModes = new Set<WrapMode>(["block", "sanitize", "audit", "prompt"]);
      for (const [roleName, rawRole] of Object.entries(ln["roles"] as Record<string, unknown>)) {
        if (typeof rawRole !== "object" || rawRole === null || Array.isArray(rawRole)) {
          throw new Error(`invalid config ${absPath}: "lineage.roles.${roleName}" must be an object`);
        }
        const rr = rawRole as Record<string, unknown>;
        const prof: AgentRoleCapabilityProfile = {};
        if (rr["readOnlyFs"] !== undefined) {
          if (typeof rr["readOnlyFs"] !== "boolean") {
            throw new Error(`invalid config ${absPath}: "lineage.roles.${roleName}.readOnlyFs" must be a boolean`);
          }
          prof.readOnlyFs = rr["readOnlyFs"];
        }
        if (rr["denyShellWrite"] !== undefined) {
          if (typeof rr["denyShellWrite"] !== "boolean") {
            throw new Error(`invalid config ${absPath}: "lineage.roles.${roleName}.denyShellWrite" must be a boolean`);
          }
          prof.denyShellWrite = rr["denyShellWrite"];
        }
        for (const k of [
          "fsAllowWrite",
          "fsDenyWrite",
          "fsDenyRead",
          "allowedDomains",
          "deniedDomains",
          "allowTools",
          "denyTools",
        ] as const) {
          if (rr[k] !== undefined) {
            if (!Array.isArray(rr[k]) || !(rr[k] as unknown[]).every((v) => typeof v === "string")) {
              throw new Error(`invalid config ${absPath}: "lineage.roles.${roleName}.${k}" must be an array of strings`);
            }
            prof[k] = (rr[k] as string[]).map((s) => s.trim()).filter(Boolean);
          }
        }
        if (rr["mode"] !== undefined) {
          if (typeof rr["mode"] !== "string" || !validWrapModes.has(rr["mode"] as WrapMode)) {
            throw new Error(`invalid config ${absPath}: "lineage.roles.${roleName}.mode" must be block, sanitize, audit, or prompt`);
          }
          prof.mode = rr["mode"] as WrapMode;
        }
        rolesMap[roleName] = prof;
      }
      lineageCfg.roles = rolesMap;
    }
    config.lineage = lineageCfg;
  }

  if (obj["intentJudge"] !== undefined) {
    if (typeof obj["intentJudge"] !== "object" || obj["intentJudge"] === null || Array.isArray(obj["intentJudge"])) {
      throw new Error(`invalid config ${absPath}: "intentJudge" must be an object`);
    }
    const ij = obj["intentJudge"] as Record<string, unknown>;
    const judgeCfg: IntentJudgeConfig = {
      enabled: typeof ij["enabled"] === "boolean" ? ij["enabled"] : false,
    };
    if (ij["enabled"] !== undefined && typeof ij["enabled"] !== "boolean") {
      throw new Error(`invalid config ${absPath}: "intentJudge.enabled" must be a boolean`);
    }
    if (ij["provider"] !== undefined) {
      if (ij["provider"] !== "ollama" && ij["provider"] !== "openai-local") {
        throw new Error(`invalid config ${absPath}: "intentJudge.provider" must be "ollama" or "openai-local"`);
      }
      judgeCfg.provider = ij["provider"] as IntentJudgeProvider;
    }
    if (ij["allowRemoteJudgeUrl"] !== undefined) {
      if (typeof ij["allowRemoteJudgeUrl"] !== "boolean") {
        throw new Error(`invalid config ${absPath}: "intentJudge.allowRemoteJudgeUrl" must be a boolean`);
      }
      judgeCfg.allowRemoteJudgeUrl = ij["allowRemoteJudgeUrl"];
    }
    if (ij["endpoint"] !== undefined) {
      if (typeof ij["endpoint"] !== "string" || !ij["endpoint"].trim()) {
        throw new Error(`invalid config ${absPath}: "intentJudge.endpoint" must be a non-empty URL string`);
      }
      validateJudgeEndpoint(ij["endpoint"], Boolean(judgeCfg.allowRemoteJudgeUrl));
      judgeCfg.endpoint = ij["endpoint"].trim();
    }
    if (ij["model"] !== undefined) {
      if (typeof ij["model"] !== "string" || !ij["model"].trim()) {
        throw new Error(`invalid config ${absPath}: "intentJudge.model" must be a non-empty string`);
      }
      judgeCfg.model = ij["model"].trim();
    }
    if (ij["triggers"] !== undefined) {
      const validTriggers = new Set<IntentJudgeTrigger>([
        "tainted-egress",
        "high-impact-mutation",
        "post-tool-anomaly",
        "policy-rule",
      ]);
      if (
        !Array.isArray(ij["triggers"]) ||
        !(ij["triggers"] as unknown[]).every(
          (t) => typeof t === "string" && validTriggers.has(t as IntentJudgeTrigger),
        )
      ) {
        throw new Error(
          `invalid config ${absPath}: "intentJudge.triggers" must be an array of tainted-egress, high-impact-mutation, post-tool-anomaly, policy-rule`,
        );
      }
      judgeCfg.triggers = ij["triggers"] as IntentJudgeTrigger[];
    }
    if (ij["onEscalate"] !== undefined) {
      if (!["prompt", "block", "audit"].includes(String(ij["onEscalate"]))) {
        throw new Error(`invalid config ${absPath}: "intentJudge.onEscalate" must be prompt, block, or audit`);
      }
      judgeCfg.onEscalate = ij["onEscalate"] as IntentJudgeOnEscalate;
    }
    if (ij["onUnavailable"] !== undefined) {
      if (!["fallback-deterministic", "prompt", "block"].includes(String(ij["onUnavailable"]))) {
        throw new Error(
          `invalid config ${absPath}: "intentJudge.onUnavailable" must be fallback-deterministic, prompt, or block`,
        );
      }
      judgeCfg.onUnavailable = ij["onUnavailable"] as IntentJudgeOnUnavailable;
    }
    if (ij["timeoutMs"] !== undefined) {
      if (typeof ij["timeoutMs"] !== "number" || !Number.isFinite(ij["timeoutMs"]) || ij["timeoutMs"] <= 0) {
        throw new Error(`invalid config ${absPath}: "intentJudge.timeoutMs" must be a positive number`);
      }
      judgeCfg.timeoutMs = ij["timeoutMs"];
    }
    if (ij["maxInputChars"] !== undefined) {
      if (typeof ij["maxInputChars"] !== "number" || !Number.isFinite(ij["maxInputChars"]) || ij["maxInputChars"] < 256) {
        throw new Error(`invalid config ${absPath}: "intentJudge.maxInputChars" must be >= 256`);
      }
      judgeCfg.maxInputChars = ij["maxInputChars"];
    }
    if (ij["cacheMaxEntries"] !== undefined) {
      if (typeof ij["cacheMaxEntries"] !== "number" || !Number.isInteger(ij["cacheMaxEntries"]) || ij["cacheMaxEntries"] <= 0) {
        throw new Error(`invalid config ${absPath}: "intentJudge.cacheMaxEntries" must be a positive integer`);
      }
      judgeCfg.cacheMaxEntries = ij["cacheMaxEntries"];
    }
    config.intentJudge = judgeCfg;
  }

  if (obj["rules"] !== undefined) {
    if (!Array.isArray(obj["rules"])) {
      throw new Error(`invalid config ${absPath}: "rules" must be an array`);
    }
    const validActions = new Set<PolicyRuleAction>(["allow", "audit", "prompt", "judge", "block"]);
    const validCategories = new Set<ToolCategory>([
      "read",
      "write",
      "shell",
      "network",
      "mcp-external",
      "subagent",
      "other",
    ]);
    const parsedRules: PolicyConditionalRule[] = [];
    for (const item of obj["rules"]) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        throw new Error(`invalid config ${absPath}: each rules[] entry must be an object`);
      }
      const r = item as Record<string, unknown>;
      if (typeof r["id"] !== "string" || !r["id"].trim()) {
        throw new Error(`invalid config ${absPath}: each rules[] entry requires a non-empty "id"`);
      }
      if (typeof r["then"] !== "string" || !validActions.has(r["then"] as PolicyRuleAction)) {
        throw new Error(`invalid config ${absPath}: rule "${r["id"]}" has invalid "then" (allow|audit|prompt|judge|block)`);
      }
      if (typeof r["when"] !== "object" || r["when"] === null || Array.isArray(r["when"])) {
        throw new Error(`invalid config ${absPath}: rule "${r["id"]}" requires a "when" condition object`);
      }
      const w = r["when"] as Record<string, unknown>;
      const when: PolicyRuleCondition = {};
      if (w["tainted"] !== undefined) {
        if (typeof w["tainted"] !== "boolean") {
          throw new Error(`invalid config ${absPath}: rule "${r["id"]}" when.tainted must be a boolean`);
        }
        when.tainted = w["tainted"];
      }
      if (w["phase"] !== undefined) {
        if (w["phase"] !== "pre" && w["phase"] !== "post") {
          throw new Error(`invalid config ${absPath}: rule "${r["id"]}" when.phase must be "pre" or "post"`);
        }
        when.phase = w["phase"];
      }
      if (w["minDepth"] !== undefined) {
        if (typeof w["minDepth"] !== "number" || !Number.isInteger(w["minDepth"]) || w["minDepth"] < 0) {
          throw new Error(`invalid config ${absPath}: rule "${r["id"]}" when.minDepth must be a non-negative integer`);
        }
        when.minDepth = w["minDepth"];
      }
      if (w["toolCategory"] !== undefined) {
        if (
          !Array.isArray(w["toolCategory"]) ||
          !(w["toolCategory"] as unknown[]).every((c) => typeof c === "string" && validCategories.has(c as ToolCategory))
        ) {
          throw new Error(`invalid config ${absPath}: rule "${r["id"]}" has invalid when.toolCategory`);
        }
        when.toolCategory = w["toolCategory"] as ToolCategory[];
      }
      for (const k of ["toolName", "path", "domain", "agentRole"] as const) {
        if (w[k] !== undefined) {
          if (!Array.isArray(w[k]) || !(w[k] as unknown[]).every((v) => typeof v === "string")) {
            throw new Error(`invalid config ${absPath}: rule "${r["id"]}" when.${k} must be an array of strings`);
          }
          when[k] = (w[k] as string[]).map((s) => s.trim()).filter(Boolean);
        }
      }
      if (r["severity"] !== undefined && (typeof r["severity"] !== "string" || !VALID_SEVERITIES.has(r["severity"]))) {
        throw new Error(`invalid config ${absPath}: rule "${r["id"]}" has invalid severity`);
      }
      if (r["enabled"] !== undefined && typeof r["enabled"] !== "boolean") {
        throw new Error(`invalid config ${absPath}: rule "${r["id"]}" enabled must be a boolean`);
      }
      parsedRules.push({
        id: r["id"].trim(),
        when,
        then: r["then"] as PolicyRuleAction,
        ...(typeof r["severity"] === "string" ? { severity: r["severity"] as Severity } : {}),
        ...(typeof r["reason"] === "string" && r["reason"].trim() ? { reason: r["reason"].trim() } : {}),
        ...(typeof r["enabled"] === "boolean" ? { enabled: r["enabled"] } : {}),
      });
    }
    config.rules = parsedRules;
  }

  if (obj["alerts"] !== undefined) {
    if (typeof obj["alerts"] !== "object" || obj["alerts"] === null || Array.isArray(obj["alerts"])) {
      throw new Error(`invalid config ${absPath}: "alerts" must be an object`);
    }
    const al = obj["alerts"] as Record<string, unknown>;
    const alertsCfg: AlertsPolicyConfig = {};
    if (al["dedupeWindowMs"] !== undefined) {
      if (typeof al["dedupeWindowMs"] !== "number" || al["dedupeWindowMs"] < 0) {
        throw new Error(`invalid config ${absPath}: "alerts.dedupeWindowMs" must be a non-negative number`);
      }
      alertsCfg.dedupeWindowMs = al["dedupeWindowMs"];
    }
    if (al["maxPerMinute"] !== undefined) {
      if (typeof al["maxPerMinute"] !== "number" || al["maxPerMinute"] <= 0) {
        throw new Error(`invalid config ${absPath}: "alerts.maxPerMinute" must be a positive number`);
      }
      alertsCfg.maxPerMinute = al["maxPerMinute"];
    }
    if (al["webhooks"] !== undefined) {
      if (!Array.isArray(al["webhooks"])) {
        throw new Error(`invalid config ${absPath}: "alerts.webhooks" must be an array`);
      }
      const webhooks: PolicyWebhookConfig[] = [];
      for (const item of al["webhooks"]) {
        if (typeof item !== "object" || item === null || Array.isArray(item)) {
          throw new Error(`invalid config ${absPath}: each alerts.webhooks entry must be an object`);
        }
        const w = item as Record<string, unknown>;
        if (typeof w["url"] !== "string" || !w["url"].trim()) {
          throw new Error(`invalid config ${absPath}: alerts.webhooks entry requires a non-empty "url"`);
        }
        const wh: PolicyWebhookConfig = { url: w["url"].trim() };
        if (typeof w["format"] === "string") {
          if (!["auto", "slack", "discord", "feishu", "generic"].includes(w["format"])) {
            throw new Error(`invalid config ${absPath}: invalid webhook format "${w["format"]}"`);
          }
          wh.format = w["format"] as PolicyWebhookConfig["format"];
        }
        if (typeof w["minSeverity"] === "string") {
          if (!VALID_SEVERITIES.has(w["minSeverity"])) {
            throw new Error(`invalid config ${absPath}: invalid webhook minSeverity "${w["minSeverity"]}"`);
          }
          wh.minSeverity = w["minSeverity"] as Severity;
        }
        if (Array.isArray(w["actions"])) {
          wh.actions = (w["actions"] as unknown[]).filter(
            (a): a is "blocked" | "sanitized" | "audited" =>
              a === "blocked" || a === "sanitized" || a === "audited",
          );
        }
        if (typeof w["secretEnv"] === "string" && w["secretEnv"].trim()) {
          wh.secretEnv = w["secretEnv"].trim();
        }
        if (typeof w["headers"] === "object" && w["headers"] !== null && !Array.isArray(w["headers"])) {
          wh.headers = Object.fromEntries(
            Object.entries(w["headers"] as Record<string, unknown>).filter(
              (kv): kv is [string, string] => typeof kv[1] === "string",
            ),
          );
        }
        webhooks.push(wh);
      }
      alertsCfg.webhooks = webhooks;
    }
    config.alerts = alertsCfg;
  }

  return { path: absPath, config };
}

export function loadBaselineFile(baselinePath: string): CanaryWireBaseline {
  const absPath = resolve(baselinePath);
  if (!existsSync(absPath)) {
    throw new Error(`baseline file not found: ${absPath}`);
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(absPath, "utf8"));
  } catch (e) {
    throw new Error(`could not parse baseline file ${absPath}: ${(e as Error).message}`);
  }
  if (typeof raw !== "object" || raw === null || (raw as { schemaVersion?: unknown }).schemaVersion !== 1) {
    throw new Error(`unsupported or invalid baseline schema in ${absPath} (expected schemaVersion: 1)`);
  }
  const bl = raw as CanaryWireBaseline;
  if (!Array.isArray(bl.entries)) {
    throw new Error(`invalid baseline file ${absPath}: "entries" must be an array`);
  }
  return bl;
}

export function buildBaseline(
  findings: Finding[],
  opts: { version: string; baseDir?: string; home?: string },
): CanaryWireBaseline {
  const byFp = new Map<string, BaselineEntry>();
  for (const f of findings) {
    const fingerprint = f.fingerprint ?? computeFindingFingerprint(f, opts.baseDir, opts.home);
    if (byFp.has(fingerprint)) continue;
    byFp.set(fingerprint, {
      fingerprint,
      ruleId: f.ruleId,
      severity: f.severity,
      source: normalizePolicyPath(f.source, opts.baseDir, opts.home),
      title: f.title,
      ...(f.subject ? { subject: f.subject } : {}),
    });
  }

  const entries = [...byFp.values()].sort(
    (a, b) =>
      a.source.localeCompare(b.source) ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.fingerprint.localeCompare(b.fingerprint),
  );

  return {
    schemaVersion: 1,
    tool: "canarywire",
    version: opts.version,
    generatedAt: new Date().toISOString(),
    entries,
  };
}

export function writeBaselineFile(baselinePath: string, baseline: CanaryWireBaseline): string {
  const absPath = resolve(baselinePath);
  mkdirSync(dirname(absPath), { recursive: true });
  writeFileSync(absPath, JSON.stringify(baseline, null, 2) + "\n", "utf8");
  return absPath;
}

/**
 * Upsert a runtime capability rule (`fsAllowWrite`, `fsDenyWrite`, `fsDenyRead`,
 * `allowedDomains`, `deniedDomains`, or `denyTools` suppression) into `.canarywirerc.json`,
 * preserving all existing fields in the file.
 */
export function upsertRuntimePolicyRule(
  configPath: string,
  update: {
    field: "fsAllowWrite" | "fsDenyWrite" | "fsDenyRead" | "allowedDomains" | "deniedDomains";
    pattern: string;
  },
): { path: string; added: boolean; runtime: RuntimePolicyConfig } {
  const absPath = resolve(configPath);
  let root: Record<string, unknown> = {};
  if (existsSync(absPath)) {
    const parsed = parseJsonc(readFileSync(absPath, "utf8"));
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      root = { ...(parsed as Record<string, unknown>) };
    }
  }
  const cleanPattern = update.pattern.trim();
  if (!cleanPattern) {
    throw new Error("Policy rule pattern must not be empty");
  }
  const existingRuntime =
    typeof root["runtime"] === "object" && root["runtime"] !== null && !Array.isArray(root["runtime"])
      ? { ...(root["runtime"] as Record<string, unknown>) }
      : {};
  const list = Array.isArray(existingRuntime[update.field])
    ? (existingRuntime[update.field] as unknown[]).filter((x): x is string => typeof x === "string")
    : [];
  const added = !list.includes(cleanPattern);
  if (added) {
    list.push(cleanPattern);
  }
  existingRuntime[update.field] = list;
  root["runtime"] = existingRuntime;

  mkdirSync(dirname(absPath), { recursive: true });
  writeFileSync(absPath, JSON.stringify(root, null, 2) + "\n", "utf8");
  const loaded = loadConfigFile(absPath);
  return {
    path: absPath,
    added,
    runtime: loaded.config.runtime ?? {},
  };
}

function isRuleExpired(expires: string | undefined, now: Date): boolean {
  if (!expires) return false;
  // Parse YYYY-MM-DD as end-of-day UTC so a waiver expiring today stays valid through today
  const iso = /^\d{4}-\d{2}-\d{2}$/.test(expires) ? `${expires}T23:59:59.999Z` : expires;
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return false;
  return now.getTime() > ts;
}

function matchesSuppressionRule(
  rule: SuppressionRule,
  finding: Finding,
  normPath: string,
  fingerprint: string,
  caseInsensitivePaths: boolean,
): boolean {
  if (rule.ruleId && !matchGlob(rule.ruleId, finding.ruleId, true)) return false;
  if (rule.path && !matchGlob(rule.path, normPath, caseInsensitivePaths)) return false;
  if (rule.subject) {
    if (!finding.subject || !matchGlob(rule.subject, finding.subject, true)) return false;
  }
  if (rule.fingerprint) {
    if (rule.fingerprint.length < 8) return false;
    if (!fingerprint.startsWith(rule.fingerprint)) return false;
  }
  return true;
}

export function applyPolicyAndBaseline(
  findings: Finding[],
  opts: {
    config?: CanaryWireConfig;
    baseline?: CanaryWireBaseline;
    baseDir?: string;
    home?: string;
    platform?: NodeJS.Platform;
    now?: Date;
  },
): ApplyPolicyResult {
  const now = opts.now ?? new Date();
  const caseInsensitivePaths = (opts.platform ?? process.platform) === "win32";
  const cfg = opts.config;

  const activeRules: SuppressionRule[] = [];
  let expiredRuleCount = 0;
  for (const r of cfg?.suppressions ?? []) {
    if (isRuleExpired(r.expires, now)) {
      expiredRuleCount++;
      continue;
    }
    activeRules.push(r);
  }

  const baselineMap = new Map<string, BaselineEntry>();
  for (const e of opts.baseline?.entries ?? []) {
    if (typeof e.fingerprint === "string" && e.fingerprint.length >= 8) {
      baselineMap.set(e.fingerprint.toLowerCase(), e);
    }
  }

  const active: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];

  for (const rawFinding of findings) {
    const normPath = normalizePolicyPath(rawFinding.source, opts.baseDir, opts.home);
    const fingerprint = rawFinding.fingerprint ?? computeFindingFingerprint(rawFinding, opts.baseDir, opts.home);
    const finding: Finding = { ...rawFinding, fingerprint };

    // 1) Global ignoreRules
    const ignoredRule = cfg?.ignoreRules?.find((pat) => matchGlob(pat, finding.ruleId, true));
    if (ignoredRule) {
      suppressed.push({
        finding,
        fingerprint,
        via: "config",
        reason: `ignoreRules (${ignoredRule})`,
      });
      continue;
    }

    // 2) Global ignorePaths
    const ignoredPath = cfg?.ignorePaths?.find((pat) => matchGlob(pat, normPath, caseInsensitivePaths));
    if (ignoredPath) {
      suppressed.push({
        finding,
        fingerprint,
        via: "config",
        reason: `ignorePaths (${ignoredPath})`,
      });
      continue;
    }

    // 3) Fine-grained suppressions
    const matchedRule = activeRules.find((r) =>
      matchesSuppressionRule(r, finding, normPath, fingerprint, caseInsensitivePaths),
    );
    if (matchedRule) {
      suppressed.push({
        finding,
        fingerprint,
        via: "config",
        reason: matchedRule.reason ?? "config suppression",
      });
      continue;
    }

    // 4) Baseline match
    const blEntry = baselineMap.get(fingerprint);
    if (blEntry) {
      suppressed.push({
        finding,
        fingerprint,
        via: "baseline",
        reason: blEntry.reason ?? "baseline",
      });
      continue;
    }

    active.push(finding);
  }

  return { active, suppressed, expiredRuleCount };
}

const POLICY_RULE_ACTION_RANK: Record<PolicyRuleAction, number> = {
  allow: 1,
  audit: 2,
  judge: 3,
  prompt: 4,
  block: 5,
};

function matchesConditionalRule(
  rule: PolicyConditionalRule,
  ctx: ConditionalRuleEvalContext,
  categories: readonly ToolCategory[],
  domains: readonly string[],
  normPaths: readonly string[],
  caseInsensitivePaths: boolean,
): boolean {
  if (rule.enabled === false) return false;
  const w = rule.when;

  if (w.phase !== undefined && w.phase !== ctx.phase) return false;
  if (w.tainted !== undefined && w.tainted !== ctx.tainted) return false;
  if (w.minDepth !== undefined && (ctx.lineageDepth ?? 0) < w.minDepth) return false;

  if (w.toolName && w.toolName.length > 0) {
    const ok = w.toolName.some((pat) => matchGlob(pat, ctx.toolName, true));
    if (!ok) return false;
  }

  if (w.toolCategory && w.toolCategory.length > 0) {
    const ok = w.toolCategory.some((cat) => categories.includes(cat));
    if (!ok) return false;
  }

  if (w.agentRole && w.agentRole.length > 0) {
    const role = ctx.agentRole ?? "";
    if (!role || !w.agentRole.some((pat) => matchGlob(pat, role, true))) return false;
  }

  if (w.path && w.path.length > 0) {
    if (normPaths.length === 0) return false;
    const ok = normPaths.some((p) => w.path!.some((pat) => matchGlob(pat, p, caseInsensitivePaths)));
    if (!ok) return false;
  }

  if (w.domain && w.domain.length > 0) {
    if (domains.length === 0) return false;
    const ok = domains.some((d) => w.domain!.some((pat) => matchGlob(pat, d, true)));
    if (!ok) return false;
  }

  return true;
}

/**
 * Evaluate declarative `policyVersion: 3` `when -> then` conditional rules.
 * Precedence among multiple matching rules: `block > prompt > judge > audit > allow`.
 */
export function evaluateConditionalRules(
  rules: readonly PolicyConditionalRule[] | undefined,
  ctx: ConditionalRuleEvalContext,
): ConditionalRuleEvalResult {
  if (!rules || rules.length === 0) {
    return { matchedRules: [], triggerJudge: false };
  }

  const categories =
    ctx.toolCategories ??
    classifyToolCategories({
      toolName: ctx.toolName,
      toolInput: ctx.toolInput,
      shellCommand: ctx.shellCommand,
      transport: ctx.transport,
    });
  const domains = extractDomainsFromValue([ctx.toolInput, ctx.shellCommand]);
  const normPaths = (ctx.targetPaths ?? []).map((p) => normalizePolicyPath(p, ctx.cwd, ctx.home));
  const caseInsensitivePaths = (ctx.platform ?? process.platform) === "win32";

  const matched: PolicyConditionalRule[] = [];
  for (const rule of rules) {
    if (matchesConditionalRule(rule, ctx, categories, domains, normPaths, caseInsensitivePaths)) {
      matched.push(rule);
    }
  }

  if (matched.length === 0) {
    return { matchedRules: [], triggerJudge: false };
  }

  let primary = matched[0]!;
  for (let i = 1; i < matched.length; i++) {
    const cur = matched[i]!;
    if (POLICY_RULE_ACTION_RANK[cur.then] > POLICY_RULE_ACTION_RANK[primary.then]) {
      primary = cur;
    }
  }

  return {
    matchedRules: matched,
    effectiveAction: primary.then,
    primaryRule: primary,
    triggerJudge: matched.some((r) => r.then === "judge"),
  };
}

export const DEFAULT_POLICY_V3_RULES: readonly PolicyConditionalRule[] = [
  {
    id: "prompt-external-when-tainted",
    when: {
      tainted: true,
      toolCategory: ["network", "mcp-external", "subagent"],
    },
    then: "prompt",
    severity: "high",
    reason: "Require approval before external or subagent calls in a tainted session",
  },
];

/**
 * Upgrade an existing v2 `.canarywirerc.json` (or create a fresh one) to `policyVersion: 3`,
 * preserving every existing field (`ignoreRules`, `suppressions`, `runtime`, `lineage`, `alerts`).
 */
export function migrateConfigToPolicyV3(
  configPath: string,
  opts: {
    failOn?: Severity;
    baseline?: string;
    intentJudge?: Partial<IntentJudgeConfig>;
    dryRun?: boolean;
  } = {},
): { path: string; created: boolean; migrated: boolean; config: CanaryWireConfig } {
  const absPath = resolve(configPath);
  const existed = existsSync(absPath);
  let root: Record<string, unknown> = {};
  if (existed) {
    const parsed = parseJsonc(readFileSync(absPath, "utf8"));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error(`cannot migrate ${absPath}: expected a JSON object`);
    }
    root = { ...(parsed as Record<string, unknown>) };
  }

  const prevVersion = root["policyVersion"];
  root["policyVersion"] = 3;
  if (!existed) {
    if (opts.failOn) root["failOn"] = opts.failOn;
    if (opts.baseline) root["baseline"] = opts.baseline;
    if (root["suppressions"] === undefined) root["suppressions"] = [];
  }

  if (root["lineage"] === undefined) {
    root["lineage"] = {
      propagationMode: "explicit-or-spawn",
    };
  }

  const existingJudge =
    typeof root["intentJudge"] === "object" && root["intentJudge"] !== null && !Array.isArray(root["intentJudge"])
      ? (root["intentJudge"] as Record<string, unknown>)
      : {};

  const nextJudge: IntentJudgeConfig = {
    enabled:
      opts.intentJudge?.enabled !== undefined
        ? opts.intentJudge.enabled
        : typeof existingJudge["enabled"] === "boolean"
          ? existingJudge["enabled"]
          : false,
    provider:
      opts.intentJudge?.provider ??
      (existingJudge["provider"] === "openai-local" ? "openai-local" : "ollama"),
    endpoint:
      opts.intentJudge?.endpoint ??
      (typeof existingJudge["endpoint"] === "string" ? existingJudge["endpoint"] : DEFAULT_OLLAMA_ENDPOINT),
    model:
      opts.intentJudge?.model ??
      (typeof existingJudge["model"] === "string" ? existingJudge["model"] : DEFAULT_JUDGE_MODEL),
    triggers:
      opts.intentJudge?.triggers ??
      (Array.isArray(existingJudge["triggers"])
        ? (existingJudge["triggers"] as IntentJudgeTrigger[])
        : ["tainted-egress", "high-impact-mutation", "post-tool-anomaly"]),
    onEscalate:
      opts.intentJudge?.onEscalate ??
      (existingJudge["onEscalate"] === "block" || existingJudge["onEscalate"] === "audit"
        ? existingJudge["onEscalate"]
        : "prompt"),
    onUnavailable:
      opts.intentJudge?.onUnavailable ??
      (existingJudge["onUnavailable"] === "prompt" || existingJudge["onUnavailable"] === "block"
        ? existingJudge["onUnavailable"]
        : "fallback-deterministic"),
    timeoutMs:
      opts.intentJudge?.timeoutMs ??
      (typeof existingJudge["timeoutMs"] === "number" ? existingJudge["timeoutMs"] : 2500),
  };

  validateJudgeEndpoint(nextJudge.endpoint!, Boolean(opts.intentJudge?.allowRemoteJudgeUrl));
  root["intentJudge"] = nextJudge;

  if (!Array.isArray(root["rules"])) {
    root["rules"] = DEFAULT_POLICY_V3_RULES;
  }

  if (!opts.dryRun) {
    mkdirSync(dirname(absPath), { recursive: true });
    writeFileSync(absPath, JSON.stringify(root, null, 2) + "\n", "utf8");
    const loaded = loadConfigFile(absPath);
    return {
      path: absPath,
      created: !existed,
      migrated: !existed || prevVersion !== 3 || opts.intentJudge !== undefined,
      config: loaded.config,
    };
  }

  const dryDir = mkdtempSync(join(tmpdir(), "cw-policy-dry-"));
  try {
    const dryFile = join(dryDir, ".canarywirerc.json");
    writeFileSync(dryFile, JSON.stringify(root, null, 2) + "\n", "utf8");
    const loaded = loadConfigFile(dryFile);
    return {
      path: absPath,
      created: !existed,
      migrated: !existed || prevVersion !== 3 || opts.intentJudge !== undefined,
      config: loaded.config,
    };
  } finally {
    rmSync(dryDir, { recursive: true, force: true });
  }
}
