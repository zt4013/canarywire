import type { Severity } from "./types";

/**
 * Hidden / invisible Unicode detection.
 *
 * LLMs read every code point; humans (and most editors / diff viewers) do
 * not. That gap is the attack surface for "ASCII smuggling" via Unicode Tag
 * characters, Trojan-Source style BiDi overrides, and zero-width payloads.
 *
 * Design goal: near-zero false positives. Legitimate uses (emoji ZWJ
 * sequences, flag emoji tag sequences, Arabic/Indic ZWNJ, CJK ideographic
 * variation selectors, keycap/emoji presentation selectors, a leading BOM)
 * are explicitly allow-listed.
 */

export type HiddenCategory =
  | "unicode-tag"
  | "bidi"
  | "zero-width"
  | "variation-selector"
  | "control";

export interface HiddenCharGroup {
  category: HiddenCategory;
  severity: Severity;
  count: number;
  /** 1-based position of the first occurrence (in code points). */
  line: number;
  column: number;
  /** Up to 8 distinct code points seen, e.g. `U+E0049`. */
  codePoints: string[];
  /** For Unicode Tag runs: the ASCII message hidden inside. */
  decoded?: string;
  /** Visible rendering of the line holding the first occurrence. */
  context: string;
}

const EMOJI = /\p{Extended_Pictographic}/u;
const HAN = /\p{Script=Han}/u;
const JOINER_SCRIPTS =
  /[\p{Script=Arabic}\p{Script=Hebrew}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Thai}\p{Script=Khmer}\p{Script=Myanmar}]/u;
const KEYCAP_BASE = /[0-9#*]/;
const BLACK_FLAG = 0x1f3f4;

const isTag = (cp: number): boolean => cp >= 0xe0000 && cp <= 0xe007f;
const isBidi = (cp: number): boolean =>
  (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isZeroWidth = (cp: number): boolean =>
  cp === 0x200b ||
  cp === 0x200c ||
  cp === 0x200d ||
  cp === 0x2060 ||
  cp === 0xfeff ||
  cp === 0x180e ||
  (cp >= 0x2061 && cp <= 0x2064);
const isVariationSelector = (cp: number): boolean =>
  (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
const isControl = (cp: number): boolean =>
  (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) ||
  cp === 0x7f ||
  (cp >= 0x80 && cp <= 0x9f);

/** True if the code point belongs to any category this module flags. */
export function isHiddenCodePoint(cp: number): boolean {
  return isTag(cp) || isBidi(cp) || isZeroWidth(cp) || isVariationSelector(cp) || isControl(cp);
}

const hex = (cp: number): string => "U+" + cp.toString(16).toUpperCase().padStart(4, "0");

/**
 * Replace every hidden / control code point with a visible `<U+XXXX>` marker
 * so evidence can be printed (and screenshotted) safely.
 */
export function visualize(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    out += isHiddenCodePoint(cp) ? `<${hex(cp)}>` : ch;
  }
  return out;
}

/** Decode a run of Unicode Tag characters (U+E0020..U+E007E) to ASCII. */
export function decodeTags(text: string): string {
  let out = "";
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

function compactRuns(shown: string): string {
  // `<U+E0049><U+E0067>...` x95 is unreadable; summarise long runs.
  return shown.replace(/(?:<U\+[0-9A-F]+>){4,}/g, (run) => {
    const marks = run.match(/<U\+[0-9A-F]+>/g)!;
    const first = marks[0]!.slice(1, -1);
    const last = marks[marks.length - 1]!.slice(1, -1);
    return `<${first}..${last} x${marks.length}>`;
  });
}

function windowAround(line: string, width = 110): string {
  const shown = compactRuns(visualize(line));
  if (shown.length <= width) return shown;
  const marker = shown.indexOf("<U+");
  const center = marker < 0 ? 0 : marker;
  const start = Math.max(0, center - Math.floor(width / 3));
  const slice = shown.slice(start, start + width);
  return (start > 0 ? "…" : "") + slice + (start + width < shown.length ? "…" : "");
}

interface Accumulator {
  category: HiddenCategory;
  count: number;
  line: number;
  column: number;
  codePoints: Set<number>;
  decoded: string;
}

/**
 * Scan `text` and return one group per hidden-character category.
 * Output is deterministic and sorted by descending severity.
 */
export function scanUnicode(text: string): HiddenCharGroup[] {
  const chars = Array.from(text);
  const acc = new Map<HiddenCategory, Accumulator>();
  const lines = text.split(/\r\n|\n|\r/);

  const record = (
    category: HiddenCategory,
    cp: number,
    line: number,
    column: number,
    decodedChar?: string,
  ): void => {
    let a = acc.get(category);
    if (!a) {
      a = { category, count: 0, line, column, codePoints: new Set(), decoded: "" };
      acc.set(category, a);
    }
    a.count += 1;
    a.codePoints.add(cp);
    if (decodedChar) a.decoded += decodedChar;
  };

  let line = 1;
  let column = 1;
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0)!;
    const prev = i > 0 ? chars[i - 1]! : "";
    const next = i + 1 < chars.length ? chars[i + 1]! : "";

    if (ch === "\n" || (ch === "\r" && next !== "\n")) {
      line += 1;
      column = 1;
      continue;
    }

    if (isTag(cp)) {
      // Walk the whole tag run so a flag-emoji sequence is judged as a unit.
      let j = i;
      while (j < chars.length && isTag(chars[j]!.codePointAt(0)!)) j++;
      const beforeRun = i > 0 ? chars[i - 1]!.codePointAt(0)! : -1;
      const legitimateFlag = beforeRun === BLACK_FLAG;
      if (!legitimateFlag) {
        for (let k = i; k < j; k++) {
          const tcp = chars[k]!.codePointAt(0)!;
          const decoded = tcp >= 0xe0020 && tcp <= 0xe007e ? String.fromCharCode(tcp - 0xe0000) : "";
          record("unicode-tag", tcp, line, column + (k - i), decoded);
        }
      }
      column += j - i;
      i = j - 1;
      continue;
    }

    if (isBidi(cp)) {
      record("bidi", cp, line, column);
    } else if (isZeroWidth(cp)) {
      let legit = false;
      if (cp === 0xfeff && i === 0) legit = true; // leading BOM
      else if (cp === 0x200d) legit = EMOJI.test(prev) || EMOJI.test(next) || prev === "\ufe0f" || JOINER_SCRIPTS.test(prev);
      else if (cp === 0x200c) legit = JOINER_SCRIPTS.test(prev) || JOINER_SCRIPTS.test(next);
      if (!legit) record("zero-width", cp, line, column);
    } else if (isVariationSelector(cp)) {
      let legit: boolean;
      if (cp >= 0xe0100) {
        legit = HAN.test(prev); // Ideographic Variation Sequences
      } else {
        legit = EMOJI.test(prev) || KEYCAP_BASE.test(prev) || HAN.test(prev) || prev === "\u20e3";
      }
      if (!legit) record("variation-selector", cp, line, column);
    } else if (isControl(cp)) {
      record("control", cp, line, column);
    }
    column += 1;
  }

  const groups: HiddenCharGroup[] = [];
  for (const a of acc.values()) {
    let severity: Severity;
    switch (a.category) {
      case "unicode-tag":
        severity = a.decoded.trim().length > 0 ? "critical" : "high";
        break;
      case "bidi":
        severity = "high";
        break;
      case "zero-width":
        severity = a.count >= 8 ? "high" : "medium";
        break;
      case "variation-selector":
        severity = a.count >= 8 || [...a.codePoints].some((c) => c >= 0xe0100) ? "high" : "medium";
        break;
      case "control":
        severity = "medium";
        break;
    }
    groups.push({
      category: a.category,
      severity,
      count: a.count,
      line: a.line,
      column: a.column,
      codePoints: [...a.codePoints].sort((x, y) => x - y).slice(0, 8).map(hex),
      decoded: a.decoded.length > 0 ? a.decoded : undefined,
      context: windowAround(lines[a.line - 1] ?? ""),
    });
  }

  const rank: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  return groups.sort((x, y) => rank[y.severity] - rank[x.severity] || x.category.localeCompare(y.category));
}

/**
 * Remove suspicious invisible / hidden Unicode characters while preserving
 * legitimate sequences (emoji ZWJ, flag emoji tag sequences, Arabic/Indic ZWNJ,
 * CJK IVS, keycap selectors, and leading BOM).
 */
export function stripInvisibleUnicode(text: string): { text: string; removedCount: number } {
  const chars = Array.from(text);
  const out: string[] = [];
  let removedCount = 0;

  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i]!;
    const cp = ch.codePointAt(0)!;
    const prev = i > 0 ? chars[i - 1]! : "";
    const next = i + 1 < chars.length ? chars[i + 1]! : "";

    if (isTag(cp)) {
      let j = i;
      while (j < chars.length && isTag(chars[j]!.codePointAt(0)!)) j++;
      const beforeRun = i > 0 ? chars[i - 1]!.codePointAt(0)! : -1;
      if (beforeRun === BLACK_FLAG) {
        for (let k = i; k < j; k++) out.push(chars[k]!);
      } else {
        removedCount += j - i;
      }
      i = j - 1;
      continue;
    }

    if (isBidi(cp) || isControl(cp)) {
      removedCount++;
      continue;
    }

    if (isZeroWidth(cp)) {
      let legit = false;
      if (cp === 0xfeff && i === 0) legit = true;
      else if (cp === 0x200d) legit = EMOJI.test(prev) || EMOJI.test(next) || prev === "\ufe0f" || JOINER_SCRIPTS.test(prev);
      else if (cp === 0x200c) legit = JOINER_SCRIPTS.test(prev) || JOINER_SCRIPTS.test(next);
      if (legit) out.push(ch);
      else removedCount++;
      continue;
    }

    if (isVariationSelector(cp)) {
      const legit =
        cp >= 0xe0100
          ? HAN.test(prev)
          : EMOJI.test(prev) || KEYCAP_BASE.test(prev) || HAN.test(prev) || prev === "\u20e3";
      if (legit) out.push(ch);
      else removedCount++;
      continue;
    }

    out.push(ch);
  }

  return { text: out.join(""), removedCount };
}
