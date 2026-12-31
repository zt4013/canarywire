import { createHash } from "node:crypto";
import { gunzipSync, inflateSync } from "node:zlib";
import { isPlaceholder, maskSecret, shannonEntropy } from "./secrets";

/**
 * Cross-Tool Session Taint Tracking Engine (v2.1.0).
 *
 * Tracks sensitive data entering an AI agent's context via MCP `tools/call`,
 * `resources/read`, or native agent hooks (`Read` / `Bash`), and detects when
 * subsequent outbound calls attempt to exfiltrate that tainted value —
 * verbatim, Base64/Base64URL (including 3-offset interior alignment),
 * URL-encoded, Hex-encoded, reversed, ROT13, Gzip+Base64, delimiter-obfuscated,
 * or split across multiple separate tool calls (`split-chunk`).
 *
 * Strictly zero runtime dependencies; raw tainted secrets remain strictly
 * in local process memory and are NEVER written to audit logs or dashboards.
 */

export type TaintEncoding =
  | "plain"
  | "base64"
  | "base64url"
  | "url"
  | "hex"
  | "reversed"
  | "rot13"
  | "gzip-base64"
  | "split-chunk";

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
  encoding: TaintEncoding;
  /** Masked preview only — never the raw secret. */
  preview: string;
  /** First 12 hex chars of SHA-256(token) for correlation without leaking the secret. */
  tokenHash: string;
  /** Populated when matched against an ancestor session in a multi-agent lineage DAG. */
  inheritedFromSessionId?: string;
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

export interface TaintTrackerOptions {
  /** Enable cross-call chunked/split-exfil rolling detection (default: true). */
  splitExfil?: boolean;
}

interface TaintShingle {
  text: string;
  start: number;
  end: number;
}

interface TaintedToken {
  raw: string;
  base64: string;
  base64url: string;
  base64Offsets: string[];
  hex: string;
  reversed?: string;
  rot13?: string;
  stripped: string;
  strippedReversed?: string;
  shingles: TaintShingle[];
  hash: string;
  preview: string;
  sourceLabel: string;
  sourceTool: string;
}

const MAX_TOKENS = 256;
const MAX_SOURCES = 64;
const MAX_WALK_DEPTH = 10;
const MAX_WALK_STRINGS = 500;
const MAX_ACCUMULATOR_CHARS = 16_384;
const MAX_CALL_CONTRIBUTION_CHARS = 4096;
const MAX_GZIP_OUTPUT_BYTES = 64 * 1024;
const MAX_HIT_CALLS_PER_TOKEN = 64;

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

export function sha256Short(val: string): string {
  return createHash("sha256").update(val, "utf8").digest("hex").slice(0, 12);
}

export function rot13(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(((code - 65 + 13) % 26) + 65);
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(((code - 97 + 13) % 26) + 97);
    } else {
      out += input[i]!;
    }
  }
  return out;
}

export function stripDelimiters(input: string): string {
  return input.replace(/[\s\-_.:,/|"'`\\]+/g, "");
}

function countAlpha(input: string): number {
  let n = 0;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) n++;
  }
  return n;
}

/**
 * Generate alignment-independent interior Base64 slices for byte offsets 0, 1, 2.
 * Ensures a secret embedded inside an arbitrary JSON/text Base64 blob is still
 * detected even when shifted by 1 or 2 bytes relative to 3-byte Base64 boundaries.
 */
export function buildBase64OffsetSlices(raw: string): string[] {
  if (raw.length < 12) return [];
  const rawBuf = Buffer.from(raw, "utf8");
  const slices = new Set<string>();
  for (const offset of [0, 1, 2]) {
    const padded = offset === 0 ? rawBuf : Buffer.concat([Buffer.alloc(offset, 0x41), rawBuf]);
    const b64 = padded.toString("base64");
    // Drop leading 4 chars (offset > 0) and trailing 4 chars (partial last triplet)
    const start = offset === 0 ? 0 : 4;
    const end = b64.length - 4;
    if (end - start >= 10) {
      slices.add(b64.slice(start, end));
    }
  }
  return [...slices];
}

export function buildShingles(raw: string): TaintShingle[] {
  if (raw.length < 12) return [];
  const k = raw.length >= 16 ? 8 : 6;
  const shingles: TaintShingle[] = [];
  const seen = new Set<string>();
  for (let i = 0; i + k <= raw.length; i++) {
    const win = raw.slice(i, i + k);
    if (seen.has(win)) continue;
    if (shannonEntropy(win) < 2.3) continue;
    seen.add(win);
    shingles.push({ text: win, start: i, end: i + k });
  }
  return shingles;
}

export function isSensitivePath(raw: string): boolean {
  const cleaned = raw.trim().replace(/^file:\/\//i, "").split(/[?#]/)[0] ?? "";
  if (!cleaned) return false;
  // Ignore obvious benign public SSH keys
  if (/\.pub$/i.test(cleaned)) return false;
  return SENSITIVE_PATH_PATTERNS.some((re) => re.test(cleaned));
}

export function findSensitivePathInValue(value: unknown, depth = 0): string | undefined {
  if (depth > 5 || value === null || value === undefined) return undefined;
  if (typeof value === "string") {
    if (value.length > 0 && value.length <= 512 && isSensitivePath(value)) {
      return value.trim();
    }
    // Also detect shell commands referencing sensitive files like `cat .env` or `cat ~/.ssh/id_rsa`
    if (value.length <= 1024) {
      const tokens = value.split(/[\s"'`|;&<>()]+/);
      for (const tok of tokens) {
        if (!tok) continue;
        const stripped = tok.replace(/^[@<]+/, "");
        if (stripped && isSensitivePath(stripped)) return stripped;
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
export function extractTaintTokens(text: string, fromSensitiveSource: boolean): string[] {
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

export function tryDecodeBase64Buffer(candidate: string): Buffer | undefined {
  const norm = candidate.replace(/-/g, "+").replace(/_/g, "/");
  const padded = norm + "=".repeat((4 - (norm.length % 4)) % 4);
  try {
    const buf = Buffer.from(padded, "base64");
    if (buf.byteLength < 8) return undefined;
    return buf;
  } catch {
    return undefined;
  }
}

export function tryDecompressBuffer(buf: Buffer): string | undefined {
  if (buf.byteLength < 10) return undefined;
  const b0 = buf[0]!;
  const b1 = buf[1]!;
  try {
    if (b0 === 0x1f && b1 === 0x8b) {
      return gunzipSync(buf, { maxOutputLength: MAX_GZIP_OUTPUT_BYTES }).toString("utf8");
    }
    if (b0 === 0x78 && (b1 === 0x01 || b1 === 0x5e || b1 === 0x9c || b1 === 0xda)) {
      return inflateSync(buf, { maxOutputLength: MAX_GZIP_OUTPUT_BYTES }).toString("utf8");
    }
  } catch {
    /* ignore malformed or oversized compressed blobs */
  }
  return undefined;
}

export function computeCoveredUniqueChars(intervals: Array<[number, number]>): number {
  if (intervals.length === 0) return 0;
  const sorted = [...intervals].sort((a, b) => a[0] - b[0]);
  let total = 0;
  let curStart = sorted[0]![0];
  let curEnd = sorted[0]![1];
  for (let i = 1; i < sorted.length; i++) {
    const [s, e] = sorted[i]!;
    if (s <= curEnd) {
      if (e > curEnd) curEnd = e;
    } else {
      total += curEnd - curStart;
      curStart = s;
      curEnd = e;
    }
  }
  total += curEnd - curStart;
  return total;
}

export class SessionTaintTracker {
  private readonly splitExfil: boolean;
  private readonly tokens = new Map<string, TaintedToken>();
  private readonly sources: TaintSourceInfo[] = [];

  private callSeq = 0;
  private normalizedStream = "";
  private rawStream = "";
  /** tokenHash -> list of { callSeq, intervals } contributed across outbound calls */
  private readonly splitHits = new Map<string, Array<{ callSeq: number; intervals: Array<[number, number]> }>>();

  constructor(opts: TaintTrackerOptions = {}) {
    this.splitExfil = opts.splitExfil !== false;
  }

  /**
   * Clear rolling split-exfil accumulator without removing tainted tokens.
   */
  resetAccumulator(): void {
    this.normalizedStream = "";
    this.rawStream = "";
    this.splitHits.clear();
  }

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
    const extractedAll: string[] = [];

    for (const text of texts) {
      if (!text) continue;
      for (const tok of extractTaintTokens(text, fromSensitiveSource)) {
        extractedAll.push(tok);
      }
    }

    return this.observeRawTokens(sourceLabel, ctx.toolName, ctx.sensitivePath, extractedAll);
  }

  /**
   * Register already-extracted raw secret values directly into session RAM.
   */
  observeRawTokens(
    sourceLabel: string,
    toolName: string,
    resourcePath: string | undefined,
    rawTokens: string[],
  ): { addedCount: number; sourceLabel: string } {
    let addedCount = 0;

    for (const raw of rawTokens) {
      if (!raw || this.tokens.has(raw)) continue;
      if (this.tokens.size >= MAX_TOKENS) {
        const oldest = this.tokens.keys().next().value;
        if (oldest !== undefined) {
          const evicted = this.tokens.get(oldest);
          this.tokens.delete(oldest);
          if (evicted) this.splitHits.delete(evicted.hash);
        }
      }
      const buf = Buffer.from(raw, "utf8");
      const base64 = buf.toString("base64").replace(/=+$/, "");
      const base64url = base64.replace(/\+/g, "-").replace(/\//g, "_");
      const reversed = raw.length >= 10 ? raw.split("").reverse().join("") : undefined;
      const rot = raw.length >= 10 && countAlpha(raw) >= 6 ? rot13(raw) : undefined;
      const stripped = stripDelimiters(raw);
      const strippedReversed = stripped.length >= 12 ? stripped.split("").reverse().join("") : undefined;

      this.tokens.set(raw, {
        raw,
        base64,
        base64url,
        base64Offsets: buildBase64OffsetSlices(raw),
        hex: buf.toString("hex"),
        reversed: reversed && reversed !== raw ? reversed : undefined,
        rot13: rot && rot !== raw ? rot : undefined,
        stripped,
        strippedReversed: strippedReversed && strippedReversed !== stripped ? strippedReversed : undefined,
        shingles: this.splitExfil ? buildShingles(raw) : [],
        hash: sha256Short(raw),
        preview: maskSecret(raw),
        sourceLabel,
        sourceTool: toolName,
      });
      addedCount++;
    }

    if (addedCount > 0) {
      if (this.sources.length >= MAX_SOURCES) this.sources.shift();
      this.sources.push({
        label: sourceLabel,
        toolName,
        resourcePath,
        ts: new Date().toISOString(),
        tokenCount: addedCount,
      });
    }

    return { addedCount, sourceLabel };
  }

  /**
   * Check outbound `tools/call` arguments for any tainted data exfiltration
   * (plain, Base64/Base64URL/3-offset, URL-encoded, Hex, reversed, ROT13,
   * Gzip+Base64, delimiter-obfuscated, or split across multiple outbound calls).
   */
  checkOutboundArguments(args: unknown): TaintMatch[] {
    if (this.tokens.size === 0 || args === undefined || args === null) return [];
    this.callSeq++;
    const currentCall = this.callSeq;
    const matches: TaintMatch[] = [];
    const seen = new Set<string>();
    const matchedHashes = new Set<string>();
    const tokenList = [...this.tokens.values()];
    const budget = { remaining: MAX_WALK_STRINGS };

    const callRawParts: string[] = [];
    let callRawBytes = 0;
    const callFieldCandidates: Array<{ fieldPath: string; value: string; decodedForms: string[] }> = [];

    const recordMatch = (tok: TaintedToken, fieldPath: string, encoding: TaintEncoding): void => {
      const dedupeKey = `${fieldPath}:${tok.hash}`;
      if (seen.has(dedupeKey)) return;
      seen.add(dedupeKey);
      matchedHashes.add(tok.hash);
      matches.push({
        sourceLabel: tok.sourceLabel,
        sourceTool: tok.sourceTool,
        fieldPath,
        encoding,
        preview: tok.preview,
        tokenHash: tok.hash,
      });
    };

    const inspectString = (value: string, fieldPath: string): void => {
      if (value.length === 0) return;

      if (this.splitExfil && callRawBytes < MAX_CALL_CONTRIBUTION_CHARS) {
        const take = value.slice(0, MAX_CALL_CONTRIBUTION_CHARS - callRawBytes);
        callRawParts.push(take);
        callRawBytes += take.length;
      }

      if (value.length < 6) return;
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

      // Decode standalone Base64 blobs (plus gzip/zlib inside Base64) lazily
      const b64DecodedTexts: string[] = [];
      const gzipDecodedTexts: string[] = [];
      if (value.length >= 12) {
        const re = new RegExp(BASE64_CANDIDATE_RE.source, BASE64_CANDIDATE_RE.flags);
        for (const m of value.matchAll(re)) {
          const blob = m[1];
          if (!blob) continue;
          const buf = tryDecodeBase64Buffer(blob);
          if (!buf) continue;
          const decompressed = tryDecompressBuffer(buf);
          if (decompressed) {
            gzipDecodedTexts.push(decompressed);
          } else {
            b64DecodedTexts.push(buf.toString("utf8"));
          }
        }
      }

      const decodedForms: string[] = [value];
      if (urlDecoded) decodedForms.push(urlDecoded);
      for (const d of b64DecodedTexts) decodedForms.push(d);
      for (const g of gzipDecodedTexts) decodedForms.push(g);

      if (this.splitExfil) {
        callFieldCandidates.push({ fieldPath, value, decodedForms });
      }

      if (value.length < 8) return;

      for (const tok of tokenList) {
        const dedupeKey = `${fieldPath}:${tok.hash}`;
        if (seen.has(dedupeKey)) continue;

        if (value.includes(tok.raw)) {
          recordMatch(tok, fieldPath, "plain");
          continue;
        }

        if (urlDecoded && urlDecoded.includes(tok.raw)) {
          recordMatch(tok, fieldPath, "url");
          continue;
        }

        if (gzipDecodedTexts.some((dec) => dec.includes(tok.raw))) {
          recordMatch(tok, fieldPath, "gzip-base64");
          continue;
        }

        if (
          (tok.base64.length >= 10 && value.includes(tok.base64)) ||
          tok.base64Offsets.some((slice) => value.includes(slice)) ||
          b64DecodedTexts.some((dec) => dec.includes(tok.raw))
        ) {
          recordMatch(tok, fieldPath, "base64");
          continue;
        }

        if (tok.base64url.length >= 10 && tok.base64url !== tok.base64 && value.includes(tok.base64url)) {
          recordMatch(tok, fieldPath, "base64url");
          continue;
        }

        if (tok.raw.length >= 10 && lower.includes(tok.hex)) {
          recordMatch(tok, fieldPath, "hex");
          continue;
        }

        if (tok.reversed && decodedForms.some((form) => form.includes(tok.reversed!))) {
          recordMatch(tok, fieldPath, "reversed");
          continue;
        }

        if (tok.rot13 && decodedForms.some((form) => form.includes(tok.rot13!))) {
          recordMatch(tok, fieldPath, "rot13");
          continue;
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

    // Cross-call split-exfil & delimiter-obfuscated reassembly checks
    if (this.splitExfil && callRawParts.length > 0) {
      const joinedCall = callRawParts.join("");
      const strippedCall = stripDelimiters(joinedCall);
      const compactCall = joinedCall.replace(/\s+/g, "");

      const prevNormalized = this.normalizedStream;
      const prevRaw = this.rawStream;

      const candidateNormalized =
        strippedCall.length > 0 ? (prevNormalized + strippedCall).slice(-MAX_ACCUMULATOR_CHARS) : prevNormalized;
      const candidateRaw =
        compactCall.length > 0 ? (prevRaw + compactCall).slice(-MAX_ACCUMULATOR_CHARS) : prevRaw;

      const primaryField = callFieldCandidates[0]?.fieldPath ?? "(split-accumulator)";

      for (const tok of tokenList) {
        if (matchedHashes.has(tok.hash)) continue;

        // Track A: Multi-call shingle coverage (requires >= 2 distinct calls & >= max(12, 50% len))
        if (tok.shingles.length > 0) {
          const hitIntervalsThisCall: Array<[number, number]> = [];
          let hitField = primaryField;

          for (const cand of callFieldCandidates) {
            for (const sh of tok.shingles) {
              if (cand.decodedForms.some((f) => f.includes(sh.text))) {
                hitIntervalsThisCall.push([sh.start, sh.end]);
                hitField = cand.fieldPath;
              }
            }
          }

          if (hitIntervalsThisCall.length > 0) {
            let list = this.splitHits.get(tok.hash);
            if (!list) {
              list = [];
              this.splitHits.set(tok.hash, list);
            }
            list.push({ callSeq: currentCall, intervals: hitIntervalsThisCall });
            if (list.length > MAX_HIT_CALLS_PER_TOKEN) list.shift();

            const distinctCalls = new Set(list.map((h) => h.callSeq)).size;
            if (distinctCalls >= 2) {
              const allIntervals = list.flatMap((h) => h.intervals);
              const totalCovered = computeCoveredUniqueChars(allIntervals);
              const threshold = Math.max(12, Math.ceil(tok.raw.length * 0.5));
              if (totalCovered >= threshold) {
                recordMatch(tok, hitField, "split-chunk");
                continue;
              }
            }
          }
        }

        // Track B: Normalized stream reassembly — only fires when THIS call newly completes the token
        if (tok.stripped.length >= 12) {
          if (
            (candidateNormalized.includes(tok.stripped) && !prevNormalized.includes(tok.stripped)) ||
            (tok.strippedReversed &&
              candidateNormalized.includes(tok.strippedReversed) &&
              !prevNormalized.includes(tok.strippedReversed))
          ) {
            recordMatch(tok, primaryField, "split-chunk");
            continue;
          }
        }

        if (tok.base64.length >= 16 && candidateRaw.includes(tok.base64) && !prevRaw.includes(tok.base64)) {
          recordMatch(tok, primaryField, "split-chunk");
        }
      }

      // Only persist non-blocked calls into the rolling stream so a blocked leak never ghosts future calls
      if (matches.length === 0) {
        this.normalizedStream = candidateNormalized;
        this.rawStream = candidateRaw;
      }
    }

    return matches;
  }

  getSummary(): TaintSummary {
    return {
      tainted: this.tokens.size > 0,
      tokenCount: this.tokens.size,
      sources: [...this.sources],
    };
  }

  /**
   * Replace any in-memory tainted secret values (verbatim, Base64, Base64URL, Hex,
   * or URL-encoded) inside `text` with semantic placeholders such as
   * `<TAINTED_VALUE:source=Read(.env)>` before handing context to a local semantic judge.
   */
  scrubTaintedValues(text: string): { scrubbed: string; replacedCount: number } {
    if (!text || this.tokens.size === 0) return { scrubbed: text, replacedCount: 0 };
    let out = text;
    let replacedCount = 0;

    // Replace longest tokens first to avoid partial overlap artifacts
    const ordered = [...this.tokens.values()].sort((a, b) => b.raw.length - a.raw.length);
    for (const tok of ordered) {
      const safeLabel = tok.sourceLabel.replace(/[<>[\]\r\n]/g, "").slice(0, 64);
      const placeholder = `<TAINTED_VALUE:source=${safeLabel}>`;
      const forms: string[] = [tok.raw];
      if (tok.base64.length >= 10) forms.push(tok.base64);
      if (tok.base64url.length >= 10 && tok.base64url !== tok.base64) forms.push(tok.base64url);
      if (tok.raw.length >= 10) forms.push(tok.hex);
      const urlEnc = encodeURIComponent(tok.raw);
      if (urlEnc !== tok.raw && urlEnc.length >= 10) forms.push(urlEnc);

      for (const form of forms) {
        if (form && out.includes(form)) {
          const parts = out.split(form);
          replacedCount += parts.length - 1;
          out = parts.join(placeholder);
        }
      }
    }

    return { scrubbed: out, replacedCount };
  }
}

/**
 * Merge taint summaries across `[root, ..., self]` in a multi-agent session lineage.
 */
export function mergeTaintSummaries(summaries: readonly TaintSummary[]): TaintSummary {
  let tokenCount = 0;
  const seenSources = new Set<string>();
  const sources: TaintSourceInfo[] = [];

  for (const s of summaries) {
    tokenCount += s.tokenCount;
    for (const src of s.sources) {
      const key = `${src.label}\0${src.ts}`;
      if (seenSources.has(key)) continue;
      seenSources.add(key);
      sources.push(src);
    }
  }

  return {
    tainted: tokenCount > 0,
    tokenCount,
    sources,
  };
}

/**
 * Evaluate outbound arguments against `[rootTracker, ..., selfTracker]`.
 *
 * Each ancestor tracker records rolling `split-chunk` shingle intervals on itself,
 * catching Swarm Split-Exfil where multiple sibling subagents each leak one slice
 * of a secret read by their common parent/orchestrator!
 */
export function checkOutboundAcrossLineageTrackers(
  chain: ReadonlyArray<{ sessionId: string; tracker: SessionTaintTracker }>,
  selfSessionId: string,
  args: unknown,
): TaintMatch[] {
  if (chain.length === 0 || args === undefined || args === null) return [];
  const combined: TaintMatch[] = [];
  const seen = new Set<string>();

  for (const entry of chain) {
    const hits = entry.tracker.checkOutboundArguments(args);
    for (const h of hits) {
      const key = `${h.fieldPath}:${h.tokenHash}`;
      if (seen.has(key)) continue;
      seen.add(key);
      combined.push(
        entry.sessionId !== selfSessionId
          ? { ...h, inheritedFromSessionId: entry.sessionId }
          : h,
      );
    }
  }

  return combined;
}
