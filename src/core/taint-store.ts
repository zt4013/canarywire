import { createHash, createHmac, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { maskSecret } from "./secrets";
import {
  buildShingles,
  computeCoveredUniqueChars,
  extractTaintTokens,
  mergeTaintSummaries,
  rot13,
  sha256Short,
  stripDelimiters,
  tryDecodeBase64Buffer,
  tryDecompressBuffer,
} from "./taint";
import type { TaintEncoding, TaintMatch, TaintSourceInfo, TaintSummary } from "./taint";

/**
 * Zero-Plaintext-on-Disk HMAC Blind Fingerprint Session Store (`src/core/taint-store.ts`).
 *
 * Used by short-lived `canarywire hook` subprocesses when `canarywire daemon` is NOT
 * running, enabling cross-invocation & split-exfil taint persistence without ever
 * writing raw secret values to disk.
 *
 * Security invariants:
 * - Machine-local 256-bit HMAC key stored at `~/.canarywire/taint-hmac.key` (`0600`).
 * - Session files at `~/.canarywire/hook-sessions/<sha256>.json` (`0600`, TTL 4h) store
 *   ONLY keyed HMAC-SHA256 digests, masked previews, and integer interval offsets.
 * - No plaintext secret or outbound payload text is ever written to disk.
 */

export interface BlindTaintStoreOptions {
  /** Directory storing ephemeral hook session JSON files. */
  sessionsDir?: string;
  /** Path to the machine-local 256-bit HMAC key (`0600`). */
  keyPath?: string;
  /** Session TTL in milliseconds (default: 4 hours). */
  ttlMs?: number;
}

interface BlindTokenRecord {
  tokenHash: string;
  preview: string;
  sourceLabel: string;
  sourceTool: string;
  rawLength: number;
  strippedLength: number;
  base64Length: number;
  base64urlLength: number;
  hexLength: number;
  plainHmac: string;
  reversedHmac?: string;
  rot13Hmac?: string;
  base64Hmac: string;
  base64urlHmac?: string;
  hexHmac: string;
  strippedHmac?: string;
  strippedReversedHmac?: string;
  shingleLen: number;
  shingleHmacs: Array<{ h: string; start: number; end: number }>;
  hitCalls: Array<{ callSeq: number; intervals: Array<[number, number]> }>;
}

interface BlindSessionFile {
  schemaVersion: 1;
  updatedAt: string;
  expiresAt: string;
  callSeq: number;
  sources: TaintSourceInfo[];
  tokens: BlindTokenRecord[];
}

const DEFAULT_TTL_MS = 4 * 60 * 60 * 1000;
const MAX_TOKENS = 128;
const MAX_SOURCES = 64;
const MAX_WALK_DEPTH = 10;
const MAX_WALK_STRINGS = 250;
const MAX_WINDOW_SCAN_LEN = 4096;
const MAX_HIT_CALLS = 64;
const BASE64_CANDIDATE_RE = /(?:^|[\s"'=:,({\[])([A-Za-z0-9+/_-]{12,8192}={0,2})(?=$|[\s"'=:,)}\]])/g;

export function defaultHookSessionsDir(): string {
  if (process.env["CANARYWIRE_HOOK_SESSIONS_DIR"]) {
    return process.env["CANARYWIRE_HOOK_SESSIONS_DIR"];
  }
  return join(homedir(), ".canarywire", "hook-sessions");
}

export function defaultTaintHmacKeyPath(): string {
  if (process.env["CANARYWIRE_TAINT_KEY_PATH"]) {
    return process.env["CANARYWIRE_TAINT_KEY_PATH"];
  }
  return join(homedir(), ".canarywire", "taint-hmac.key");
}

function loadOrCreateHmacKey(keyPath: string): Buffer {
  if (existsSync(keyPath)) {
    try {
      const hex = readFileSync(keyPath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(hex)) {
        return Buffer.from(hex, "hex");
      }
    } catch {
      /* regenerate if unreadable */
    }
  }
  const key = randomBytes(32);
  mkdirSync(dirname(keyPath), { recursive: true, mode: 0o700 });
  writeFileSync(keyPath, key.toString("hex") + "\n", { encoding: "utf8", mode: 0o600 });
  return key;
}

function hmacTag(key: Buffer, domain: string, value: string, hexLen = 24): string {
  return createHmac("sha256", key).update(domain).update("\0").update(value, "utf8").digest("hex").slice(0, hexLen);
}

function sessionFilePath(sessionsDir: string, sessionId: string): string {
  const digest = createHash("sha256").update(sessionId || "default", "utf8").digest("hex").slice(0, 24);
  return join(sessionsDir, `${digest}.json`);
}

function pruneExpiredSessions(sessionsDir: string, nowMs: number): void {
  if (!existsSync(sessionsDir)) return;
  try {
    for (const entry of readdirSync(sessionsDir)) {
      if (!entry.endsWith(".json")) continue;
      const full = join(sessionsDir, entry);
      try {
        const st = statSync(full);
        if (nowMs - st.mtimeMs > DEFAULT_TTL_MS * 2) {
          rmSync(full, { force: true });
        }
      } catch {
        /* ignore individual prune error */
      }
    }
  } catch {
    /* ignore */
  }
}

export class BlindTaintSessionStore {
  private readonly sessionsDir: string;
  private readonly keyPath: string;
  private readonly ttlMs: number;

  constructor(opts: BlindTaintStoreOptions = {}) {
    this.sessionsDir = opts.sessionsDir ?? defaultHookSessionsDir();
    this.keyPath = opts.keyPath ?? defaultTaintHmacKeyPath();
    this.ttlMs = opts.ttlMs ?? DEFAULT_TTL_MS;
  }

  getSessionPath(sessionId: string): string {
    return sessionFilePath(this.sessionsDir, sessionId);
  }

  private loadSession(sessionId: string): BlindSessionFile {
    const filePath = this.getSessionPath(sessionId);
    const now = Date.now();
    if (existsSync(filePath)) {
      try {
        const parsed = JSON.parse(readFileSync(filePath, "utf8")) as Partial<BlindSessionFile>;
        if (
          parsed.schemaVersion === 1 &&
          Array.isArray(parsed.tokens) &&
          Array.isArray(parsed.sources) &&
          typeof parsed.expiresAt === "string" &&
          Date.parse(parsed.expiresAt) > now
        ) {
          return {
            schemaVersion: 1,
            updatedAt: parsed.updatedAt ?? new Date(now).toISOString(),
            expiresAt: parsed.expiresAt,
            callSeq: typeof parsed.callSeq === "number" ? parsed.callSeq : 0,
            sources: parsed.sources,
            tokens: parsed.tokens,
          };
        }
      } catch {
        /* treat corrupted file as fresh session */
      }
    }
    return {
      schemaVersion: 1,
      updatedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.ttlMs).toISOString(),
      callSeq: 0,
      sources: [],
      tokens: [],
    };
  }

  private saveSession(sessionId: string, session: BlindSessionFile): void {
    const now = Date.now();
    session.updatedAt = new Date(now).toISOString();
    session.expiresAt = new Date(now + this.ttlMs).toISOString();
    mkdirSync(this.sessionsDir, { recursive: true, mode: 0o700 });
    const target = this.getSessionPath(sessionId);
    const tmp = `${target}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    try {
      writeFileSync(tmp, JSON.stringify(session, null, 2) + "\n", {
        encoding: "utf8",
        mode: 0o600,
      });
      renameSync(tmp, target);
    } catch (err) {
      rmSync(tmp, { force: true });
      throw err;
    }
    pruneExpiredSessions(this.sessionsDir, now);
  }

  /**
   * Extract secret tokens from a tool response and store ONLY keyed HMAC
   * fingerprints + masked previews on disk.
   */
  observeResponseTexts(
    sessionId: string,
    toolName: string,
    sensitivePath: string | undefined,
    texts: string[],
  ): { addedCount: number; sourceLabel: string; summary: TaintSummary } {
    const fromSensitiveSource = Boolean(sensitivePath);
    const sourceLabel = sensitivePath ? `${toolName}(${sensitivePath})` : toolName;
    const rawTokens: string[] = [];
    for (const text of texts) {
      if (!text) continue;
      for (const tok of extractTaintTokens(text, fromSensitiveSource)) {
        rawTokens.push(tok);
      }
    }
    return this.observeRawTokens(sessionId, sourceLabel, toolName, sensitivePath, rawTokens);
  }

  observeRawTokens(
    sessionId: string,
    sourceLabel: string,
    toolName: string,
    resourcePath: string | undefined,
    rawTokens: string[],
  ): { addedCount: number; sourceLabel: string; summary: TaintSummary } {
    const session = this.loadSession(sessionId);
    if (rawTokens.length === 0) {
      return {
        addedCount: 0,
        sourceLabel,
        summary: {
          tainted: session.tokens.length > 0,
          tokenCount: session.tokens.length,
          sources: [...session.sources],
        },
      };
    }

    const key = loadOrCreateHmacKey(this.keyPath);
    const existingHashes = new Set(session.tokens.map((t) => t.tokenHash));
    let addedCount = 0;

    for (const raw of rawTokens) {
      if (!raw) continue;
      const hash = sha256Short(raw);
      if (existingHashes.has(hash)) continue;
      existingHashes.add(hash);

      if (session.tokens.length >= MAX_TOKENS) {
        session.tokens.shift();
      }

      const buf = Buffer.from(raw, "utf8");
      const base64 = buf.toString("base64").replace(/=+$/, "");
      const base64url = base64.replace(/\+/g, "-").replace(/\//g, "_");
      const hex = buf.toString("hex");
      const reversed = raw.length >= 10 ? raw.split("").reverse().join("") : undefined;
      const rot = raw.length >= 10 && /[A-Za-z].*[A-Za-z].*[A-Za-z].*[A-Za-z].*[A-Za-z].*[A-Za-z]/.test(raw) ? rot13(raw) : undefined;
      const stripped = stripDelimiters(raw);
      const strippedRev = stripped.length >= 12 ? stripped.split("").reverse().join("") : undefined;
      const shingles = buildShingles(raw);
      const shingleLen = shingles[0] ? shingles[0].end - shingles[0].start : 0;

      session.tokens.push({
        tokenHash: hash,
        preview: maskSecret(raw),
        sourceLabel,
        sourceTool: toolName,
        rawLength: raw.length,
        strippedLength: stripped.length,
        base64Length: base64.length,
        base64urlLength: base64url.length,
        hexLength: hex.length,
        plainHmac: hmacTag(key, "plain", raw),
        ...(reversed && reversed !== raw ? { reversedHmac: hmacTag(key, "rev", reversed) } : {}),
        ...(rot && rot !== raw ? { rot13Hmac: hmacTag(key, "rot13", rot) } : {}),
        base64Hmac: hmacTag(key, "b64", base64),
        ...(base64url !== base64 ? { base64urlHmac: hmacTag(key, "b64u", base64url) } : {}),
        hexHmac: hmacTag(key, "hex", hex),
        ...(stripped.length >= 12 ? { strippedHmac: hmacTag(key, "strip", stripped) } : {}),
        ...(strippedRev && strippedRev !== stripped
          ? { strippedReversedHmac: hmacTag(key, "striprev", strippedRev) }
          : {}),
        shingleLen,
        shingleHmacs: shingles.map((s) => ({
          h: hmacTag(key, "sh", s.text, 16),
          start: s.start,
          end: s.end,
        })),
        hitCalls: [],
      });
      addedCount++;
    }

    if (addedCount > 0) {
      if (session.sources.length >= MAX_SOURCES) session.sources.shift();
      session.sources.push({
        label: sourceLabel,
        toolName,
        resourcePath,
        ts: new Date().toISOString(),
        tokenCount: addedCount,
      });
      this.saveSession(sessionId, session);
    }

    return {
      addedCount,
      sourceLabel,
      summary: {
        tainted: session.tokens.length > 0,
        tokenCount: session.tokens.length,
        sources: [...session.sources],
      },
    };
  }

  /**
   * Check outbound arguments/command strings against persisted HMAC blind
   * fingerprints (updating shingle coverage intervals across calls without
   * persisting any outbound text).
   */
  checkOutboundArguments(sessionId: string, args: unknown): TaintMatch[] {
    if (args === undefined || args === null) return [];
    const session = this.loadSession(sessionId);
    if (session.tokens.length === 0) return [];

    const key = loadOrCreateHmacKey(this.keyPath);
    session.callSeq++;
    const currentCall = session.callSeq;
    let dirty = false;

    const matches: TaintMatch[] = [];
    const seen = new Set<string>();
    const matchedHashes = new Set<string>();

    // Build lookup indexes by length & HMAC for O(1) matching
    const plainIndex = new Map<string, BlindTokenRecord>();
    const revIndex = new Map<string, BlindTokenRecord>();
    const rotIndex = new Map<string, BlindTokenRecord>();
    const b64Index = new Map<string, BlindTokenRecord>();
    const b64uIndex = new Map<string, BlindTokenRecord>();
    const hexIndex = new Map<string, BlindTokenRecord>();
    const stripIndex = new Map<string, BlindTokenRecord>();
    const stripRevIndex = new Map<string, BlindTokenRecord>();
    const shingleIndex = new Map<string, Array<{ rec: BlindTokenRecord; start: number; end: number }>>();

    const rawLengths = new Set<number>();
    const b64Lengths = new Set<number>();
    const b64uLengths = new Set<number>();
    const hexLengths = new Set<number>();
    const stripLengths = new Set<number>();
    const shingleLengths = new Set<number>();

    for (const rec of session.tokens) {
      rawLengths.add(rec.rawLength);
      plainIndex.set(rec.plainHmac, rec);
      if (rec.reversedHmac) revIndex.set(rec.reversedHmac, rec);
      if (rec.rot13Hmac) rotIndex.set(rec.rot13Hmac, rec);
      if (rec.base64Length >= 10) {
        b64Lengths.add(rec.base64Length);
        b64Index.set(rec.base64Hmac, rec);
      }
      if (rec.base64urlHmac && rec.base64urlLength >= 10) {
        b64uLengths.add(rec.base64urlLength);
        b64uIndex.set(rec.base64urlHmac, rec);
      }
      if (rec.rawLength >= 10) {
        hexLengths.add(rec.hexLength);
        hexIndex.set(rec.hexHmac, rec);
      }
      if (rec.strippedHmac && rec.strippedLength >= 12) {
        stripLengths.add(rec.strippedLength);
        stripIndex.set(rec.strippedHmac, rec);
      }
      if (rec.strippedReversedHmac && rec.strippedLength >= 12) {
        stripLengths.add(rec.strippedLength);
        stripRevIndex.set(rec.strippedReversedHmac, rec);
      }
      if (rec.shingleLen > 0) {
        shingleLengths.add(rec.shingleLen);
        for (const sh of rec.shingleHmacs) {
          let arr = shingleIndex.get(sh.h);
          if (!arr) {
            arr = [];
            shingleIndex.set(sh.h, arr);
          }
          arr.push({ rec, start: sh.start, end: sh.end });
        }
      }
    }

    const recordMatch = (rec: BlindTokenRecord, fieldPath: string, encoding: TaintEncoding): void => {
      const k = `${fieldPath}:${rec.tokenHash}`;
      if (seen.has(k)) return;
      seen.add(k);
      matchedHashes.add(rec.tokenHash);
      matches.push({
        sourceLabel: rec.sourceLabel,
        sourceTool: rec.sourceTool,
        fieldPath,
        encoding,
        preview: rec.preview,
        tokenHash: rec.tokenHash,
      });
    };

    const scanFixedWindows = (
      text: string,
      lengths: Set<number>,
      domain: string,
      index: Map<string, BlindTokenRecord>,
      fieldPath: string,
      encoding: TaintEncoding,
    ): void => {
      if (index.size === 0 || text.length === 0) return;
      const bounded = text.slice(0, MAX_WINDOW_SCAN_LEN);
      for (const len of lengths) {
        if (len <= 0 || bounded.length < len) continue;
        const checked = new Set<string>();
        for (let i = 0; i + len <= bounded.length; i++) {
          const slice = bounded.slice(i, i + len);
          if (checked.has(slice)) continue;
          checked.add(slice);
          const hit = index.get(hmacTag(key, domain, slice));
          if (hit) recordMatch(hit, fieldPath, encoding);
        }
      }
    };

    const shingleHitsByToken = new Map<string, { rec: BlindTokenRecord; fieldPath: string; intervals: Array<[number, number]> }>();

    const scanShingles = (text: string, fieldPath: string): void => {
      if (shingleIndex.size === 0 || text.length < 6) return;
      const bounded = text.slice(0, MAX_WINDOW_SCAN_LEN);
      for (const k of shingleLengths) {
        if (bounded.length < k) continue;
        const checked = new Set<string>();
        for (let i = 0; i + k <= bounded.length; i++) {
          const win = bounded.slice(i, i + k);
          if (checked.has(win)) continue;
          checked.add(win);
          const hits = shingleIndex.get(hmacTag(key, "sh", win, 16));
          if (!hits) continue;
          for (const h of hits) {
            let entry = shingleHitsByToken.get(h.rec.tokenHash);
            if (!entry) {
              entry = { rec: h.rec, fieldPath, intervals: [] };
              shingleHitsByToken.set(h.rec.tokenHash, entry);
            }
            entry.intervals.push([h.start, h.end]);
          }
        }
      }
    };

    const inspectString = (value: string, fieldPath: string): void => {
      if (value.length < 6) return;

      // URL-decoded form
      let urlDecoded: string | undefined;
      if (value.includes("%")) {
        try {
          const dec = decodeURIComponent(value);
          if (dec !== value) urlDecoded = dec;
        } catch {
          /* ignore */
        }
      }

      // Base64 & Gzip+Base64 decoded forms
      const b64Decoded: string[] = [];
      const gzipDecoded: string[] = [];
      if (value.length >= 12) {
        const re = new RegExp(BASE64_CANDIDATE_RE.source, BASE64_CANDIDATE_RE.flags);
        for (const m of value.matchAll(re)) {
          const blob = m[1];
          if (!blob) continue;
          const buf = tryDecodeBase64Buffer(blob);
          if (!buf) continue;
          const decomp = tryDecompressBuffer(buf);
          if (decomp) gzipDecoded.push(decomp);
          else b64Decoded.push(buf.toString("utf8"));
        }
      }

      // Direct & encoded exact HMAC checks
      scanFixedWindows(value, rawLengths, "plain", plainIndex, fieldPath, "plain");
      if (urlDecoded) scanFixedWindows(urlDecoded, rawLengths, "plain", plainIndex, fieldPath, "url");
      for (const g of gzipDecoded) scanFixedWindows(g, rawLengths, "plain", plainIndex, fieldPath, "gzip-base64");
      for (const d of b64Decoded) scanFixedWindows(d, rawLengths, "plain", plainIndex, fieldPath, "base64");
      scanFixedWindows(value, b64Lengths, "b64", b64Index, fieldPath, "base64");
      scanFixedWindows(value, b64uLengths, "b64u", b64uIndex, fieldPath, "base64url");
      scanFixedWindows(value.toLowerCase(), hexLengths, "hex", hexIndex, fieldPath, "hex");
      scanFixedWindows(value, rawLengths, "rev", revIndex, fieldPath, "reversed");
      scanFixedWindows(value, rawLengths, "rot13", rotIndex, fieldPath, "rot13");

      // Delimiter-stripped check (catches `s-e-c-r-e-t` obfuscation)
      const stripped = stripDelimiters(value);
      if (stripped.length >= 12 && stripped !== value) {
        scanFixedWindows(stripped, stripLengths, "strip", stripIndex, fieldPath, "split-chunk");
        scanFixedWindows(stripped, stripLengths, "striprev", stripRevIndex, fieldPath, "split-chunk");
      }

      // Shingle scan for cross-invocation split-exfil
      scanShingles(value, fieldPath);
      if (urlDecoded) scanShingles(urlDecoded, fieldPath);
      for (const d of b64Decoded) scanShingles(d, fieldPath);
      for (const g of gzipDecoded) scanShingles(g, fieldPath);
    };

    const budget = { remaining: MAX_WALK_STRINGS };
    const walk = (val: unknown, path: string, depth: number): void => {
      if (depth > MAX_WALK_DEPTH || budget.remaining <= 0) return;
      if (typeof val === "string") {
        budget.remaining--;
        inspectString(val, path || "(root)");
        return;
      }
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) walk(val[i], `${path}[${i}]`, depth + 1);
        return;
      }
      if (typeof val === "object" && val !== null) {
        for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
          walk(v, path ? `${path}.${k}` : k, depth + 1);
        }
      }
    };

    walk(args, "", 0);

    // Evaluate multi-call split-chunk coverage across invocations
    for (const [hash, hit] of shingleHitsByToken.entries()) {
      if (matchedHashes.has(hash)) continue;
      hit.rec.hitCalls.push({ callSeq: currentCall, intervals: hit.intervals });
      if (hit.rec.hitCalls.length > MAX_HIT_CALLS) hit.rec.hitCalls.shift();
      dirty = true;

      const distinctCalls = new Set(hit.rec.hitCalls.map((c) => c.callSeq)).size;
      if (distinctCalls >= 2) {
        const allIntervals = hit.rec.hitCalls.flatMap((c) => c.intervals);
        const covered = computeCoveredUniqueChars(allIntervals);
        const threshold = Math.max(12, Math.ceil(hit.rec.rawLength * 0.5));
        if (covered >= threshold) {
          recordMatch(hit.rec, hit.fieldPath, "split-chunk");
        }
      }
    }

    if (dirty) {
      this.saveSession(sessionId, session);
    }

    return matches;
  }

  getSummary(sessionId: string): TaintSummary {
    const session = this.loadSession(sessionId);
    return {
      tainted: session.tokens.length > 0,
      tokenCount: session.tokens.length,
      sources: [...session.sources],
    };
  }

  /**
   * Evaluate outbound arguments across `[...ancestorIds, sessionId]` using persisted
   * `0600` keyed HMAC blind session files. Shingle hits on an ancestor token accumulate
   * directly on that ancestor's session file, catching Swarm Split-Exfil across sibling
   * subagents even when no `canarywire daemon` is running!
   */
  checkOutboundAcrossLineage(
    sessionId: string,
    ancestorIds: readonly string[],
    args: unknown,
  ): TaintMatch[] {
    if (args === undefined || args === null) return [];
    const chain = [...ancestorIds.filter((id) => id && id !== sessionId), sessionId];
    const combined: TaintMatch[] = [];
    const seen = new Set<string>();

    for (const targetId of chain) {
      const hits = this.checkOutboundArguments(targetId, args);
      for (const h of hits) {
        const key = `${h.fieldPath}:${h.tokenHash}`;
        if (seen.has(key)) continue;
        seen.add(key);
        combined.push(
          targetId !== sessionId ? { ...h, inheritedFromSessionId: targetId } : h,
        );
      }
    }

    return combined;
  }

  /**
   * Compute effective taint summary merging all ancestor blind sessions with `sessionId`.
   */
  getEffectiveSummary(sessionId: string, ancestorIds: readonly string[]): TaintSummary {
    const chain = [...ancestorIds.filter((id) => id && id !== sessionId), sessionId];
    return mergeTaintSummaries(chain.map((id) => this.getSummary(id)));
  }

  /**
   * Scrub substrings matching persisted blind HMAC shingles across `[...ancestorIds, sessionId]`
   * without ever storing or reading plaintext secrets on disk.
   */
  scrubTextAcrossLineage(
    sessionIds: readonly string[],
    text: string,
  ): { scrubbed: string; replacedCount: number } {
    if (!text || sessionIds.length === 0) return { scrubbed: text, replacedCount: 0 };
    const uniqueIds = [...new Set(sessionIds.filter(Boolean))];
    const key = loadOrCreateHmacKey(this.keyPath);

    interface MatchSpan {
      start: number;
      end: number;
      sourceLabel: string;
    }
    const spans: MatchSpan[] = [];

    for (const sid of uniqueIds) {
      const session = this.loadSession(sid);
      if (session.tokens.length === 0) continue;

      const byLen = new Map<number, Map<string, string>>();
      for (const rec of session.tokens) {
        if (!rec.shingleLen || rec.shingleHmacs.length === 0) continue;
        let lenMap = byLen.get(rec.shingleLen);
        if (!lenMap) {
          lenMap = new Map();
          byLen.set(rec.shingleLen, lenMap);
        }
        for (const sh of rec.shingleHmacs) {
          if (!lenMap.has(sh.h)) lenMap.set(sh.h, rec.sourceLabel);
        }
      }

      for (const [len, lenMap] of byLen.entries()) {
        if (text.length < len) continue;
        for (let i = 0; i <= text.length - len; i++) {
          const slice = text.slice(i, i + len);
          const tag = hmacTag(key, "sh", slice, 16);
          const sourceLabel = lenMap.get(tag);
          if (sourceLabel) {
            spans.push({ start: i, end: i + len, sourceLabel });
          }
        }
      }
    }

    if (spans.length === 0) return { scrubbed: text, replacedCount: 0 };
    spans.sort((a, b) => a.start - b.start || b.end - a.end);
    const merged: MatchSpan[] = [];
    for (const sp of spans) {
      const prev = merged[merged.length - 1];
      if (prev && sp.start <= prev.end) {
        if (sp.end > prev.end) prev.end = sp.end;
      } else {
        merged.push({ ...sp });
      }
    }

    let out = "";
    let cursor = 0;
    for (const sp of merged) {
      out += text.slice(cursor, sp.start);
      const safeLabel = sp.sourceLabel.replace(/[<>[\]\r\n]/g, "").slice(0, 64);
      out += `<TAINTED_VALUE:source=${safeLabel}>`;
      cursor = sp.end;
    }
    out += text.slice(cursor);
    return { scrubbed: out, replacedCount: merged.length };
  }
}
