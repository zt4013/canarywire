/**
 * High-precision secret detection.
 *
 * Strategy: well-known vendor prefixes (very low false-positive rate) plus a
 * Shannon-entropy gate and a placeholder deny-list. A generic "key = value"
 * detector only fires for values placed in credential-named fields.
 *
 * Findings never carry the secret itself: only a masked preview.
 */

export interface SecretHit {
  type: string;
  /** Masked preview, e.g. `sk-p…(51 chars)`. Never the raw value. */
  preview: string;
}

const PLACEHOLDER =
  /(?:example|your[_-]?|placeholder|changeme|change[_-]me|dummy|sample|redacted|<[^>]+>|\.{3}|x{6,}|0{8,}|\*{4,})/i;

export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const c of s) freq.set(c, (freq.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function isPlaceholder(value: string): boolean {
  const v = value.trim();
  if (v.length === 0) return true;
  if (/^\$\{[^}]+\}$/.test(v)) return true; // ${VAR}
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v)) return true; // $VAR
  if (/^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v)) return true; // %VAR%
  if (/^\{\{[^}]+\}\}$/.test(v)) return true; // {{ var }}
  if (/^\$\{?input:/i.test(v)) return true; // VS Code input variables
  return PLACEHOLDER.test(v);
}

export function maskSecret(value: string): string {
  return `${value.slice(0, 4)}…(${value.length} chars)`;
}

interface VendorPattern {
  type: string;
  re: RegExp;
  minEntropy: number;
}

const VENDOR: VendorPattern[] = [
  { type: "Anthropic API key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}/g, minEntropy: 3.2 },
  { type: "OpenAI API key", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g, minEntropy: 3.4 },
  { type: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g, minEntropy: 3.4 },
  { type: "AWS access key ID", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, minEntropy: 2.8 },
  { type: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, minEntropy: 3.2 },
  { type: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/g, minEntropy: 2.8 },
  { type: "Stripe live key", re: /\b[sr]k_live_[A-Za-z0-9]{20,}\b/g, minEntropy: 3.2 },
  { type: "Private key block", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----/g, minEntropy: 0 },
];

const CREDENTIAL_NAME = /(?:api[_-]?key|secret|token|passw(?:or)?d|passwd|credential|auth(?:orization)?|bearer|private[_-]?key)/i;

/** Scan free text (rules / skills / descriptions) for vendor-prefixed secrets. */
export function scanSecretsInText(text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  for (const v of VENDOR) {
    for (const m of text.matchAll(v.re)) {
      const value = m[0];
      if (v.minEntropy > 0 && shannonEntropy(value) < v.minEntropy) continue;
      if (isPlaceholder(value)) continue;
      hits.push({ type: v.type, preview: v.type === "Private key block" ? "-----BEGIN … PRIVATE KEY-----" : maskSecret(value) });
    }
  }
  return hits;
}

/**
 * Inspect a single named value (env var, header, `--token=...` argument).
 * Credential-named fields are held to a lower bar than free text.
 */
export function scanSecretValue(name: string, value: string): SecretHit | undefined {
  if (isPlaceholder(value)) return undefined;
  const vendor = scanSecretsInText(value);
  if (vendor.length > 0) return vendor[0];

  if (CREDENTIAL_NAME.test(name)) {
    let candidate = value.trim();
    candidate = candidate.replace(/^(?:Bearer|Basic|Token)\s+/i, "");
    if (candidate.length >= 20 && !/\s/.test(candidate) && shannonEntropy(candidate) >= 3.5) {
      return { type: "Hard-coded credential", preview: maskSecret(candidate) };
    }
  }
  return undefined;
}
