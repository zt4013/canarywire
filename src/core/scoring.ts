import type { Finding, Severity } from "./types";
import { SEVERITIES } from "./types";

const BASE_PENALTY: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

export function emptyCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const c = emptyCounts();
  for (const f of findings) c[f.severity] += 1;
  return c;
}

/**
 * Deterministic score. Repeats of the same rule have diminishing impact so a
 * single noisy rule (e.g. 20 unpinned servers) cannot flatten the score on
 * its own: 1st hit full penalty, 2nd+ one third, capped at 2x base per rule.
 */
export function computeScore(findings: Finding[]): { score: number; grade: string } {
  const perRule = new Map<string, number>();
  let penalty = 0;
  for (const f of findings) {
    const base = BASE_PENALTY[f.severity];
    if (base === 0) continue;
    const seen = perRule.get(f.ruleId) ?? 0;
    const cap = base * 2;
    const add = seen === 0 ? base : Math.round(base / 3);
    const applied = Math.min(add, Math.max(0, cap - seen));
    perRule.set(f.ruleId, seen + applied);
    penalty += applied;
  }

  let score = Math.max(0, 100 - penalty);
  const counts = countBySeverity(findings);
  // A confirmed critical issue can never coexist with a flattering grade.
  if (counts.critical >= 2) score = Math.min(score, 55);
  else if (counts.critical === 1) score = Math.min(score, 65);
  else if (counts.high >= 1) score = Math.min(score, 89);

  return { score, grade: gradeFor(score, findings) };
}

export function gradeFor(score: number, findings: Finding[]): string {
  const actionable = findings.some((f) => f.severity !== "info");
  if (score >= 100 && !actionable) return "A+";
  if (score >= 97) return "A";
  if (score >= 93) return "A-";
  if (score >= 87) return "B+";
  if (score >= 83) return "B";
  if (score >= 80) return "B-";
  if (score >= 77) return "C+";
  if (score >= 73) return "C";
  if (score >= 70) return "C-";
  if (score >= 60) return "D";
  return "F";
}

export function worstSeverity(findings: Finding[]): Severity | undefined {
  for (const s of SEVERITIES) if (findings.some((f) => f.severity === s)) return s;
  return undefined;
}
