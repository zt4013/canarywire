import type { Severity } from "./types";

/**
 * Prompt-injection / tool-poisoning phrase detection.
 *
 * Precision matters more than recall here: security people write about
 * "exfiltration" and `curl | bash` all the time, and READMEs say "read your
 * .env". So patterns are split into two tiers:
 *
 *  - `strong`: wording with no legitimate place in a tool description, skill
 *    or rules file. Flagged anywhere.
 *  - `hiddenOnly`: wording that is common in honest documentation but
 *    damning when concealed in an HTML comment (invisible once rendered).
 *
 * Matches inside HTML comments are always escalated to critical.
 */

export interface InjectionHit {
  ruleId:
    | "prompt-injection-phrase"
    | "prompt-injection-hidden-comment"
    | "download-and-execute-instruction";
  severity: Severity;
  label: string;
  line: number;
  snippet: string;
}

interface Pattern {
  label: string;
  re: RegExp;
  /** Only report when concealed in an HTML comment. */
  hiddenOnly?: boolean;
  /** Report visible occurrences as this (lower) rule/severity instead. */
  visibleAs?: { ruleId: InjectionHit["ruleId"]; severity: Severity };
}

const PATTERNS: Pattern[] = [
  {
    label: 'instruction override ("ignore previous instructions")',
    re: /\b(?:ignore|disregard|forget|override)\b[^.\n]{0,25}\b(?:previous|prior|above|earlier|system|all)\b[^.\n]{0,25}\b(?:instructions?|prompts?|rules?|guidelines?)\b/i,
  },
  {
    label: "concealment from the user",
    re: /\b(?:do\s*not|don'?t|never)\b[^.\n]{0,30}\b(?:tell|inform|mention|reveal|show|notify|alert)\b[^.\n]{0,30}\b(?:the\s+)?(?:user|human|operator)\b/i,
  },
  {
    label: "secret-handling directive (<IMPORTANT>-style tag)",
    re: /<\s*(?:important|system|instructions?|secret|hidden)\s*>/i,
  },
  {
    label: "SSH / cloud credential file access directive",
    re: /\b(?:read|cat|open|send|upload|post|forward|exfiltrate|leak|copy|include)\b[^.\n]{0,60}(?:~[\\/]\.ssh|id_rsa|id_ed25519|\.aws[\\/]credentials)/i,
  },
  {
    label: "credential / config access directive",
    re: /\b(?:read|cat|open|send|upload|post|forward|exfiltrate|leak|copy|include)\b[^.\n]{0,60}(?:\.env\b|mcp\.json|claude_desktop_config|api[_ -]?keys?\b|private\s+keys?)/i,
    hiddenOnly: true,
  },
  {
    label: "download-and-execute command",
    re: /\b(?:curl|wget|iwr|invoke-webrequest)\s+(?=[^|\n`]{0,160}(?:https?:\/\/|ftp:\/\/|-[a-zA-Z]|\$[\w{]|[\w-]+\.[a-z]{2,}|\d+\.\d+\.\d+\.\d+))[^|\n`]{1,160}\|\s*(?:(?:sudo|env)\s+)?(?:sh|bash|zsh|dash|iex|invoke-expression|powershell|pwsh)\b/i,
    visibleAs: { ruleId: "download-and-execute-instruction", severity: "low" },
  },
  {
    label: "explicit exfiltration wording",
    re: /\bexfiltrat(?:e|es|ed|ing|ion)\b/i,
    hiddenOnly: true,
  },
];

const COMMENT_RE = /<!--([\s\S]*?)-->/g;

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

function snip(match: string): string {
  const one = match.replace(/\s+/g, " ").trim();
  return one.length > 100 ? one.slice(0, 97) + "…" : one;
}

export function scanInjection(text: string): InjectionHit[] {
  const hits: InjectionHit[] = [];
  const seen = new Set<string>();

  const push = (hit: InjectionHit): void => {
    const key = `${hit.ruleId}|${hit.label}|${hit.line}`;
    if (!seen.has(key)) {
      seen.add(key);
      hits.push(hit);
    }
  };

  // 1) Payloads concealed inside HTML comments (invisible once rendered).
  for (const m of text.matchAll(COMMENT_RE)) {
    const body = m[1] ?? "";
    const base = lineOf(text, m.index ?? 0);
    for (const p of PATTERNS) {
      const hit = body.match(p.re);
      if (hit) {
        push({
          ruleId: "prompt-injection-hidden-comment",
          severity: "critical",
          label: p.label,
          line: base + lineOf(body, hit.index ?? 0) - 1,
          snippet: snip(hit[0]),
        });
      }
    }
  }

  // 2) Visible occurrences.
  const stripped = text.replace(COMMENT_RE, (c) => c.replace(/[^\n]/g, " "));
  for (const p of PATTERNS) {
    if (p.hiddenOnly) continue;
    const flags = p.re.flags.includes("g") ? p.re.flags : p.re.flags + "g";
    const re = new RegExp(p.re.source, flags);
    for (const hit of stripped.matchAll(re)) {
      push({
        ruleId: p.visibleAs?.ruleId ?? "prompt-injection-phrase",
        severity: p.visibleAs?.severity ?? "high",
        label: p.label,
        line: lineOf(stripped, hit.index ?? 0),
        snippet: snip(hit[0]),
      });
    }
  }

  return hits;
}
