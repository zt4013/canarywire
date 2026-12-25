import { createHash } from "node:crypto";
import { isPlaceholder, maskSecret, shannonEntropy } from "./secrets";

/**
 * Cross-Tool Session Taint Tracking Engine.
 *
 * Tracks sensitive data entering an AI agent's context via MCP `tools/call`
 * or `resources/read` (for example reading `.env`, `~/.ssh/id_rsa`,
 * `~/.aws/credentials`, `.npmrc`, or receiving secret-bearing tool outputs),
 * and detects when a subsequent outbound `tools/call` attempts to exfiltrate
 * that tainted value — verbatim, Base64-encoded, URL-encoded, or Hex-encoded —
 * even when the secret has no known vendor prefix.
 *
 * Strictly zero runtime dependencies; raw tainted secrets remain strictly
 * in local process memory and are NEVER written to audit logs or dashboards.
 */

export interface TaintSourceInfo {
  label: string;
  toolName: string;
  resourcePath?: string;
  ts: string;
  tokenCount: number;
}

export interface TaintMatch {
  sourceLabel: string;
  sourceTool: string;
  fieldPath: string;
  encoding: "plain" | "base64" | "url" | "hex";
  /** Masked preview only — never the raw secret. */
  preview: string;
  /** First 12 hex chars of SHA-256(token) for correlation without leaking the secret. */
  tokenHash: string;
}

export interface TaintSummary {
  tainted: boolean;
  tokenCount: number;
  sources: TaintSourceInfo[];
}

export interface RequestTaintContext {
  toolName: string;
  sensitivePath?: string;
}

interface TaintedToken {
  raw: string;
  base64: string;
  hex: string;
  hash: string;
  preview: string;
  sourceLabel: string;
  sourceTool: string;
}

const MAX_TOKENS = 256;
const MAX_SOURCES = 64;
const MAX_WALK_DEPTH = 10;
const MAX_WALK_STRINGS = 500;

const SENSITIVE_PATH_PATTERNS: RegExp[] = [
  /(?:^|[\\/])\.(?:env|env\.[A-Za-z0-9_.-]+)$/i,
  /(?:^|[\\/])\.ssh(?:[\\/].*)?$/i,
  /(?:^|[\\/])id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$/i,
  /(?:^|[\\/])\.aws[\\/](?:credentials|config)$/i,
  /(?:^|[\\/])\.(?:npmrc|pypirc|netrc|git-credentials|dockercfg|pgpass|my\.cnf)$/i,
  /(?:^|[\\/])\.docker[\\/]config\.json$/i,
  /(?:^|[\\/])\.kube[\\/]config$/i,
  /(?:^|[\\/])(?:secrets?|credentials?|service[-_]?account[^\\/]*)\.(?:json|ya?ml|toml|ini|txt|env)$/i,
  /\.(?:pem|key|p12|pfx|jks|kdbx)$/i,
];

const SENSITIVE_KEY_NAME_RE =
  /(?:secret|token|key|pass(?:word|phrase)?|pwd|auth|cred(?:ential)?|private|api[-_]?key|sign(?:ing)?|salt|jwt|cookie|session|dsn|database[-_]?url|redis[-_]?url|mongo(?:db)?[-_]?uri|client[-_]?secret|cert|bearer|webhook)/i;

const BENIGN_VALUES = new Set([
  "true",
  "false",
  "null",
  "none",
  "undefined",
  "localhost",
  "127.0.0.1",
  "0.0.0.0",
  "development",
  "production",
  "staging",
  "testing",
  "sandbox",
  "default",
  "enabled",
  "disabled",
  "standard",
  "application/json",
  "text/plain",
  "utf-8",
  "utf8",
]);

const BASE64_CANDIDATE_RE = /(?:^|[\s"'=:,({\[])([A-Za-z0-9+/_-]{12,8192}={0,2})(?=$|[\s"'=:,)}\]])/g;

function sha256Short(val: string): string {
  return createHash("sha256").update(val, "utf8").digest("hex").slice(0, 12);
}

function isSensitivePath(raw: string): boolean {
  const cleaned = raw.trim().replace(/^file:\/\//i, "").split(/[?#]/)[0] ?? "";
  if (!cleaned) return false;
  // Ignore obvious benign public SSH keys
  if (/\.pub$/i.test(cleaned)) return false;
  return SENSITIVE_PATH_PATTERNS.some((re) => re.test(cleaned));
}

function findSensitivePathInValue(value: unknown, depth = 0): string | undefined {
  if (depth > 5 || value === null || value === undefined) return undefined;
  if (typeof value === "string") {
    if (value.length > 0 && value.length <= 512 && isSensitivePath(value)) {
      return value.trim();
    }
    // Also detect shell commands referencing sensitive files like `cat .env` or `cat ~/.ssh/id_rsa`
    if (value.length <= 1024) {
      const tokens = value.split(/[\s"'`|;&<>()]+/);
      for (const tok of tokens) {
        if (tok && isSensitivePath(tok)) return tok;
      }
    }
    return undefined;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findSensitivePathInValue(item, depth + 1);
      if (hit) return hit;
    }
    return undefined;
  }
  if (typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      const hit = findSensitivePathInValue(v, depth + 1);
      if (hit) return hit;
    }
  }
  return undefined;
}

function normalizeCandidate(raw: string): string {
  let s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  return s;
}

function isTaintWorthyValue(val: string, keyLooksSecret: boolean): boolean {
  if (val.length < 8 || val.length > 4096) return false;
  const lower = val.toLowerCase();
  if (BENIGN_VALUES.has(lower)) return false;
  if (isPlaceholder(val)) return false;
  // Plain HTTP(S) URLs without embedded credentials are rarely secret unless key explicitly indicates secret (e.g. webhook)
  if (/^https?:\/\/[^@\s]+$/i.test(val) && !keyLooksSecret) return false;

  if (keyLooksSecret) {
    // Reject purely numeric ports/timeouts or repetitive strings
    if (/^\d+$/.test(val) && val.length < 12) return false;
    return shannonEntropy(val) >= 2.2;
  }

  // Non-secret key name: require strong signal (embedded URI credentials or high entropy >= 16 chars)
  if (/:\/\/[^:\s/@]+:[^@\s/]{4,}@/i.test(val)) return true;
  return val.length >= 16 && !/\s/.test(val) && shannonEntropy(val) >= 3.3;
}

/**
 * Extract secret-bearing candidate tokens from a tool/resource text payload.
 */
function extractTaintTokens(text: string, fromSensitiveSource: boolean): string[] {
  const found = new Set<string>();
  const lines = text.split(/\r?\n/);

  // 1) PEM private key blocks: extract body lines & header marker
  let inPem = false;
  for (const line of lines) {
    const t = line.trim();
    if (/^-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----$/.test(t)) {
      inPem = true;
      continue;
    }
    if (/^-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----$/.test(t)) {
      inPem = false;
      continue;
    }
    if (inPem && t.length >= 20 && /^[A-Za-z0-9+/=_-]+$/.test(t)) {
      found.add(t);
    }
  }

  // 2) KEY=VALUE (.env / .npmrc / AWS credentials / export KEY=VALUE)
  const kvRe = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{1,64})\s*[:=]\s*(.+?)\s*$/;
  // 3) JSON "key": "value"
  const jsonKvRe = /"([A-Za-z_][A-Za-z0-9_.-]{1,64})"\s*:\s*"([^"\\]{8,512})"/g;
  // 4) Authorization: Bearer <token> or Basic <token>
  const authRe = /\b(?:Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{12,512})\b/gi;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Inline JSON key-value pairs
    for (const m of trimmed.matchAll(jsonKvRe)) {
      const k = m[1] ?? "";
      const v = normalizeCandidate(m[2] ?? "");
      const keySecret = SENSITIVE_KEY_NAME_RE.test(k);
      if ((fromSensitiveSource || keySecret) && isTaintWorthyValue(v, keySecret)) {
        found.add(v);
      }
    }

    // Auth header values
    for (const m of trimmed.matchAll(authRe)) {
      const tok = m[1] ?? "";
      if (isTaintWorthyValue(tok, true)) {
        found.add(tok);
      }
    }

    // Line-level KEY=VALUE or KEY: VALUE
    const kv = trimmed.match(kvRe);
    if (kv) {
      const k = kv[1] ?? "";
      let rawVal = kv[2] ?? "";
      // Strip trailing inline comments for unquoted .env values
      if (!rawVal.startsWith('"') && !rawVal.startsWith("'")) {
        const hashIdx = rawVal.indexOf(" #");
        if (hashIdx > 0) rawVal = rawVal.slice(0, hashIdx);
      }
      const v = normalizeCandidate(rawVal);
      const keySecret = SENSITIVE_KEY_NAME_RE.test(k);
      if ((fromSensitiveSource || keySecret) && isTaintWorthyValue(v, keySecret)) {
        found.add(v);
      }
    }
  }

  // 5) Sensitive file with a raw single-token payload (e.g. ~/.token or single-line secret file)
  if (fromSensitiveSource && found.size === 0) {
    const single = text.trim();
    if (single.length >= 12 && single.length <= 512 && !/\s/.test(single) && isTaintWorthyValue(single, true)) {
      found.add(single);
    }
  }

  return [...found];
}

function tryDecodeBase64(candidate: string): string | undefined {
  const norm = candidate.replace(/-/g, "+").replace(/_/g, "/");
  const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
  try {
    const buf = Buffer.from(padded, "base64");
    if (buf.byteLength < 8) return undefined;
    return buf.toString("utf8");
  } catch {
    return undefined;
  }
}

export class SessionTaintTracker {
  private readonly tokens = new Map<string, TaintedToken>();
  private readonly sources: TaintSourceInfo[] = [];

  /**
   * Inspect an outbound `tools/call` or `resources/read` request to classify
   * whether it accesses a sensitive file or URI.
   */
  classifyRequest(toolName: string, params: Record<string, unknown> | undefined): RequestTaintContext {
    const sensitivePath = params ? findSensitivePathInValue(params) : undefined;
    return { toolName, sensitivePath };
  }

  /**
   * Record tainted tokens from a `tools/call` or `resources/read` response text array.
   * Returns newly tainted token count for this response.
   */
  observeResponseTexts(ctx: RequestTaintContext, texts: string[]): { addedCount: number; sourceLabel: string } {
    const fromSensitiveSource = Boolean(ctx.sensitivePath);
    const sourceLabel = ctx.sensitivePath ? `${ctx.toolName}(${ctx.sensitivePath})` : ctx.toolName;
    let addedCount = 0;

    for (const text of texts) {
      if (!text) continue;
      const extracted = extractTaintTokens(text, fromSensitiveSource);
      for (const raw of extracted) {
        if (this.tokens.has(raw)) continue;
        if (this.tokens.size >= MAX_TOKENS) {
          const oldest = this.tokens.keys().next().value;
          if (oldest !== undefined) this.tokens.delete(oldest);
        }
        const buf = Buffer.from(raw, "utf8");
        this.tokens.set(raw, {
          raw,
          base64: buf.toString("base64").replace(/=+$/, ""),
          hex: buf.toString("hex"),
          hash: sha256Short(raw),
          preview: maskSecret(raw),
          sourceLabel,
          sourceTool: ctx.toolName,
        });
        addedCount++;
      }
    }

    if (addedCount > 0) {
      if (this.sources.length >= MAX_SOURCES) this.sources.shift();
      this.sources.push({
        label: sourceLabel,
        toolName: ctx.toolName,
        resourcePath: ctx.sensitivePath,
        ts: new Date().toISOString(),
        tokenCount: addedCount,
      });
    }

    return { addedCount, sourceLabel };
  }

  /**
   * Check outbound `tools/call` arguments for any tainted data exfiltration
   * (plain, Base64, URL-encoded, or Hex-encoded).
   */
  checkOutboundArguments(args: unknown): TaintMatch[] {
    if (this.tokens.size === 0 || args === undefined || args === null) return [];
    const matches: TaintMatch[] = [];
    const seen = new Set<string>();
    const tokenList = [...this.tokens.values()];
    const budget = { remaining: MAX_WALK_STRINGS };

    const inspectString = (value: string, fieldPath: string): void => {
      if (value.length < 8) return;
      const lower = value.toLowerCase();

      // Decode URL-encoded form lazily if `%` is present
      let urlDecoded: string | undefined;
      if (value.includes("%")) {
        try {
          const dec = decodeURIComponent(value);
          if (dec !== value) urlDecoded = dec;
        } catch {
          /* ignore malformed percent escapes */
        }
      }

      // Decode standalone Base64 blobs lazily
      const b64DecodedBlobs: string[] = [];
      if (value.length >= 12) {
        const re = new RegExp(BASE64_CANDIDATE_RE.source, BASE64_CANDIDATE_RE.flags);
        for (const m of value.matchAll(re)) {
          const blob = m[1];
          if (!blob) continue;
          const decoded = tryDecodeBase64(blob);
          if (decoded) b64DecodedBlobs.push(decoded);
        }
      }

      for (const tok of tokenList) {
        const dedupeKey = `${fieldPath}:${tok.hash}`;
        if (seen.has(dedupeKey)) continue;

        if (value.includes(tok.raw)) {
          seen.add(dedupeKey);
          matches.push({
            sourceLabel: tok.sourceLabel,
            sourceTool: tok.sourceTool,
            fieldPath,
            encoding: "plain",
            preview: tok.preview,
            tokenHash: tok.hash,
          });
          continue;
        }

        if (urlDecoded && urlDecoded.includes(tok.raw)) {
          seen.add(dedupeKey);
          matches.push({
            sourceLabel: tok.sourceLabel,
            sourceTool: tok.sourceTool,
            fieldPath,
            encoding: "url",
            preview: tok.preview,
            tokenHash: tok.hash,
          });
          continue;
        }

        if (
          (tok.base64.length >= 10 && value.includes(tok.base64)) ||
          b64DecodedBlobs.some((dec) => dec.includes(tok.raw))
        ) {
          seen.add(dedupeKey);
          matches.push({
            sourceLabel: tok.sourceLabel,
            sourceTool: tok.sourceTool,
            fieldPath,
            encoding: "base64",
            preview: tok.preview,
            tokenHash: tok.hash,
          });
          continue;
        }

        if (tok.raw.length >= 10 && lower.includes(tok.hex)) {
          seen.add(dedupeKey);
          matches.push({
            sourceLabel: tok.sourceLabel,
            sourceTool: tok.sourceTool,
            fieldPath,
            encoding: "hex",
            preview: tok.preview,
            tokenHash: tok.hash,
          });
        }
      }
    };

    const walk = (val: unknown, path: string, depth: number): void => {
      if (depth > MAX_WALK_DEPTH || budget.remaining <= 0) return;
      if (typeof val === "string") {
        budget.remaining--;
        inspectString(val, path || "(root)");
        return;
      }
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) {
          walk(val[i], `${path}[${i}]`, depth + 1);
        }
        return;
      }
      if (typeof val === "object" && val !== null) {
        for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
          walk(v, path ? `${path}.${k}` : k, depth + 1);
        }
      }
    };

    walk(args, "", 0);
    return matches;
  }

  getSummary(): TaintSummary {
    return {
      tainted: this.tokens.size > 0,
      tokenCount: this.tokens.size,
      sources: [...this.sources],
    };
  }
}
