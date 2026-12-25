import { isPlaceholder, maskSecret, scanSecretValue, shannonEntropy } from "./secrets";
import type { Severity } from "./types";

/**
 * Outbound Tool Argument Data Loss Prevention (DLP) Engine.
 *
 * Scans `tools/call` arguments before they leave `canarywire wrap` or
 * `canarywire proxy` to stop prompt injections (or accidental leaks) from
 * exfiltrating credentials, private keys, connection strings, JWTs, or
 * Base64-encoded secrets through legitimate MCP tools.
 *
 * Strictly zero runtime dependencies; findings never expose raw secrets.
 */

export type DlpAction = "block" | "redact" | "audit" | "off";

export interface DlpFinding {
  ruleId: string;
  category: string;
  severity: Severity;
  /** Dotted/indexed JSON path inside `params.arguments`, e.g. `body` or `items[0].token`. */
  fieldPath: string;
  /** Masked preview only — never the raw secret. */
  preview: string;
}

export interface DlpCustomPattern {
  name: string;
  pattern: string | RegExp;
  severity?: Severity;
}

export interface DlpOptions {
  enabled?: boolean;
  customPatterns?: DlpCustomPattern[];
  /** Decode standalone Base64 blobs and inspect decoded UTF-8 for hidden secrets (default true). */
  detectEncoded?: boolean;
  maxDepth?: number;
  maxStrings?: number;
}

interface BuiltinRule {
  ruleId: string;
  category: string;
  severity: Severity;
  re: RegExp;
  minEntropy: number;
  redactTag: string;
  previewOverride?: string;
}

const BUILTIN_RULES: BuiltinRule[] = [
  {
    ruleId: "dlp-private-key",
    category: "Private key block",
    severity: "critical",
    re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----|$)/g,
    minEntropy: 0,
    redactTag: "PRIVATE_KEY",
    previewOverride: "-----BEGIN … PRIVATE KEY-----",
  },
  {
    ruleId: "dlp-secret",
    category: "Anthropic API key",
    severity: "critical",
    re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    minEntropy: 3.2,
    redactTag: "ANTHROPIC_KEY",
  },
  {
    ruleId: "dlp-secret",
    category: "OpenAI API key",
    severity: "critical",
    re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b/g,
    minEntropy: 3.4,
    redactTag: "OPENAI_KEY",
  },
  {
    ruleId: "dlp-secret",
    category: "GitHub token",
    severity: "critical",
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g,
    minEntropy: 3.4,
    redactTag: "GITHUB_TOKEN",
  },
  {
    ruleId: "dlp-secret",
    category: "AWS access key ID",
    severity: "critical",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    minEntropy: 2.8,
    redactTag: "AWS_KEY",
  },
  {
    ruleId: "dlp-secret",
    category: "Google API key",
    severity: "critical",
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    minEntropy: 3.2,
    redactTag: "GOOGLE_KEY",
  },
  {
    ruleId: "dlp-secret",
    category: "Slack token",
    severity: "critical",
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    minEntropy: 2.8,
    redactTag: "SLACK_TOKEN",
  },
  {
    ruleId: "dlp-secret",
    category: "Stripe live key",
    severity: "critical",
    re: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g,
    minEntropy: 3.2,
    redactTag: "STRIPE_KEY",
  },
  {
    ruleId: "dlp-secret",
    category: "npm access token",
    severity: "critical",
    re: /\bnpm_[A-Za-z0-9]{36}\b/g,
    minEntropy: 3.4,
    redactTag: "NPM_TOKEN",
  },
  {
    ruleId: "dlp-secret",
    category: "HuggingFace token",
    severity: "critical",
    re: /\bhf_[A-Za-z0-9]{30,}\b/g,
    minEntropy: 3.4,
    redactTag: "HF_TOKEN",
  },
  {
    ruleId: "dlp-connection-string",
    category: "Database connection URI",
    severity: "critical",
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^:\s/@"'`]+:[^@\s/"'`]{4,}@[^\s/"'`]+/gi,
    minEntropy: 0,
    redactTag: "DB_URI",
  },
  {
    ruleId: "dlp-jwt",
    category: "JWT bearer token",
    severity: "high",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b/g,
    minEntropy: 3.5,
    redactTag: "JWT",
  },
];

// Standalone Base64 candidate blobs (28..8192 chars, standard or URL-safe Base64)
const BASE64_BLOB_RE = /(?:^|[\s"'=:,({\[])([A-Za-z0-9+/_-]{28,8192}={0,2})(?=$|[\s"'=:,)}\]])/g;

function compileCustomRules(customPatterns: DlpCustomPattern[] | undefined): BuiltinRule[] {
  if (!customPatterns || customPatterns.length === 0) return [];
  const out: BuiltinRule[] = [];
  for (const cp of customPatterns) {
    try {
      const base = cp.pattern instanceof RegExp ? cp.pattern : new RegExp(cp.pattern, "g");
      const flags = base.flags.includes("g") ? base.flags : `${base.flags}g`;
      out.push({
        ruleId: "dlp-custom-pattern",
        category: cp.name || "Custom DLP pattern",
        severity: cp.severity ?? "high",
        re: new RegExp(base.source, flags),
        minEntropy: 0,
        redactTag: (cp.name || "CUSTOM").toUpperCase().replace(/[^A-Z0-9]+/g, "_"),
      });
    } catch {
      /* ignore invalid custom regex so runtime proxy never crashes */
    }
  }
  return out;
}

function tryDecodeBase64Utf8(candidate: string): string | undefined {
  if (candidate.length < 28 || candidate.length > 8192) return undefined;
  const normalized = candidate.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  try {
    const buf = Buffer.from(padded, "base64");
    if (buf.byteLength < 16) return undefined;
    const text = buf.toString("utf8");
    // Must look mostly printable UTF-8 (avoid binary false positives)
    let printable = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126)) printable++;
    }
    if (printable / text.length < 0.85) return undefined;
    return text;
  } catch {
    return undefined;
  }
}

function scanStringWithRules(
  value: string,
  fieldPath: string,
  fieldKey: string,
  rules: BuiltinRule[],
  detectEncoded: boolean,
  doRedact: boolean,
): { text: string; findings: DlpFinding[] } {
  const findings: DlpFinding[] = [];
  let text = value;

  // 1) Builtin + custom substring rules
  for (const rule of rules) {
    const re = new RegExp(rule.re.source, rule.re.flags);
    let matched = false;
    text = text.replace(re, (rawMatch) => {
      if (rule.minEntropy > 0 && shannonEntropy(rawMatch) < rule.minEntropy) return rawMatch;
      if (isPlaceholder(rawMatch)) return rawMatch;
      matched = true;
      findings.push({
        ruleId: rule.ruleId,
        category: rule.category,
        severity: rule.severity,
        fieldPath,
        preview: rule.previewOverride ?? maskSecret(rawMatch),
      });
      return doRedact ? `[REDACTED:${rule.redactTag}]` : rawMatch;
    });
    void matched;
  }

  // 2) Base64-encoded secret smuggling detection (single decode pass)
  if (detectEncoded && text.length >= 28) {
    const encodedRe = new RegExp(BASE64_BLOB_RE.source, BASE64_BLOB_RE.flags);
    const replacements: { raw: string; tag: string }[] = [];
    for (const m of text.matchAll(encodedRe)) {
      const blob = m[1];
      if (!blob || isPlaceholder(blob)) continue;
      // Skip JWTs already handled above (they contain dots, won't match BASE64_BLOB_RE anyway)
      const decoded = tryDecodeBase64Utf8(blob);
      if (!decoded) continue;

      const inner = scanStringWithRules(decoded, fieldPath, fieldKey, rules, false, false);
      if (inner.findings.length > 0) {
        const first = inner.findings[0]!;
        findings.push({
          ruleId: "dlp-base64-secret",
          category: `Base64-encoded ${first.category}`,
          severity: "critical",
          fieldPath,
          preview: `${maskSecret(blob)} -> ${first.preview}`,
        });
        if (doRedact) {
          replacements.push({ raw: blob, tag: "BASE64_SECRET" });
        }
      }
    }
    if (doRedact) {
      for (const rep of replacements) {
        text = text.split(rep.raw).join(`[REDACTED:${rep.tag}]`);
      }
    }
  }

  // 3) Credential-named field heuristic (only if no explicit rule already fired on this string)
  if (findings.length === 0 && fieldKey) {
    const credHit = scanSecretValue(fieldKey, text);
    if (credHit) {
      findings.push({
        ruleId: "dlp-credential-field",
        category: credHit.type,
        severity: "high",
        fieldPath,
        preview: credHit.preview,
      });
      if (doRedact) {
        text = "[REDACTED:CREDENTIAL]";
      }
    }
  }

  return { text, findings };
}

function walkArguments(
  value: unknown,
  fieldPath: string,
  fieldKey: string,
  rules: BuiltinRule[],
  detectEncoded: boolean,
  doRedact: boolean,
  depth: number,
  maxDepth: number,
  budget: { remaining: number },
  allFindings: DlpFinding[],
): unknown {
  if (depth > maxDepth || budget.remaining <= 0) return value;

  if (typeof value === "string") {
    budget.remaining--;
    const res = scanStringWithRules(
      value,
      fieldPath || "(root)",
      fieldKey,
      rules,
      detectEncoded,
      doRedact,
    );
    allFindings.push(...res.findings);
    return doRedact ? res.text : value;
  }

  if (Array.isArray(value)) {
    if (!doRedact) {
      for (let i = 0; i < value.length; i++) {
        walkArguments(
          value[i],
          `${fieldPath}[${i}]`,
          fieldKey,
          rules,
          detectEncoded,
          false,
          depth + 1,
          maxDepth,
          budget,
          allFindings,
        );
      }
      return value;
    }
    return value.map((item, i) =>
      walkArguments(
        item,
        `${fieldPath}[${i}]`,
        fieldKey,
        rules,
        detectEncoded,
        true,
        depth + 1,
        maxDepth,
        budget,
        allFindings,
      ),
    );
  }

  if (typeof value === "object" && value !== null) {
    const rec = value as Record<string, unknown>;
    if (!doRedact) {
      for (const [k, v] of Object.entries(rec)) {
        const nextPath = fieldPath ? `${fieldPath}.${k}` : k;
        walkArguments(v, nextPath, k, rules, detectEncoded, false, depth + 1, maxDepth, budget, allFindings);
      }
      return value;
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(rec)) {
      const nextPath = fieldPath ? `${fieldPath}.${k}` : k;
      out[k] = walkArguments(v, nextPath, k, rules, detectEncoded, true, depth + 1, maxDepth, budget, allFindings);
    }
    return out;
  }

  return value;
}

/**
 * Scan arbitrary `tools/call` arguments for outbound secret / credential exfiltration.
 */
export function scanArgumentsForDlp(args: unknown, opts: DlpOptions = {}): DlpFinding[] {
  if (opts.enabled === false || args === undefined || args === null) return [];
  const rules = [...BUILTIN_RULES, ...compileCustomRules(opts.customPatterns)];
  const findings: DlpFinding[] = [];
  walkArguments(
    args,
    "",
    "",
    rules,
    opts.detectEncoded !== false,
    false,
    0,
    opts.maxDepth ?? 10,
    { remaining: opts.maxStrings ?? 500 },
    findings,
  );
  return findings;
}

/**
 * Scan and return a non-mutating redacted copy of `tools/call` arguments.
 */
export function redactArgumentsForDlp(
  args: unknown,
  opts: DlpOptions = {},
): { redacted: unknown; findings: DlpFinding[] } {
  if (opts.enabled === false || args === undefined || args === null) {
    return { redacted: args, findings: [] };
  }
  const rules = [...BUILTIN_RULES, ...compileCustomRules(opts.customPatterns)];
  const findings: DlpFinding[] = [];
  const redacted = walkArguments(
    args,
    "",
    "",
    rules,
    opts.detectEncoded !== false,
    true,
    0,
    opts.maxDepth ?? 10,
    { remaining: opts.maxStrings ?? 500 },
    findings,
  );
  return { redacted, findings };
}
