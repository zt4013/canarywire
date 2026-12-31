import type { DoctorReport, InitReport, UnwrapReport } from "../commands/init";
import type { LockResult } from "../commands/lock";
import type { ServiceReport } from "../commands/service";
import type { TrapReport } from "../commands/trap";
import type { VerifyReport } from "../commands/verify";
import type { WallOfShameReport } from "../commands/wall-of-shame";
import type { Finding, ScanReport, Severity } from "../core/types";
import { SEVERITIES } from "../core/types";
import { visualize } from "../core/unicode";

export interface RenderOptions {
  color: boolean;
  ascii: boolean;
  /** Max findings printed (0 = all). */
  limit: number;
}

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  magenta: "\x1b[35m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  bgRed: "\x1b[41m",
};

const SEV_STYLE: Record<Severity, { label: string; color: string }> = {
  critical: { label: "CRITICAL", color: ANSI.bgRed + ANSI.bold },
  high: { label: "HIGH", color: ANSI.red + ANSI.bold },
  medium: { label: "MEDIUM", color: ANSI.yellow },
  low: { label: "LOW", color: ANSI.blue },
  info: { label: "INFO", color: ANSI.gray },
};

// eslint-disable-next-line no-control-regex
const ANSI_RE = /\x1b\[[0-9;]*m/g;
const visibleLength = (s: string): number => s.replace(ANSI_RE, "").length;

/** Make arbitrary text safe to print: no escape sequences, no hidden chars. */
export function sanitizeForTerminal(text: string): string {
  return visualize(text).replace(/[\r\n]+/g, " ");
}

export function shouldUseColor(opts: { forceColor?: boolean; noColor?: boolean; isTTY: boolean; env: NodeJS.ProcessEnv }): boolean {
  if (opts.noColor || opts.env["NO_COLOR"] !== undefined) return false;
  if (opts.forceColor || opts.env["FORCE_COLOR"] !== undefined) return true;
  return opts.isTTY;
}

/** Legacy Windows consoles mangle box-drawing glyphs; fall back to ASCII there. */
export function shouldUseAscii(opts: { forceAscii?: boolean; platform: NodeJS.Platform; env: NodeJS.ProcessEnv }): boolean {
  if (opts.forceAscii) return true;
  if (opts.platform !== "win32") return false;
  const e = opts.env;
  return !(e["WT_SESSION"] || e["TERM_PROGRAM"] || e["ConEmuPID"] || e["TERM"]?.includes("xterm"));
}

function gradeColor(grade: string): string {
  if (grade.startsWith("A")) return ANSI.green + ANSI.bold;
  if (grade.startsWith("B")) return ANSI.cyan + ANSI.bold;
  if (grade.startsWith("C")) return ANSI.yellow + ANSI.bold;
  return ANSI.red + ANSI.bold;
}

export function renderReport(report: ScanReport, opts: RenderOptions): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", dot: "*", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", dot: "●", arrow: "›" };

  const width = 62;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const lines: string[] = [];
  const c = report.severityCounts;

  lines.push(rule(g.tl, g.tr));
  lines.push(line(paint("CANARYWIRE", ANSI.bold) + paint("  Local AI Attack Surface", ANSI.dim)));
  lines.push(rule(g.ml, g.mr));
  lines.push(line(`Security Score   ${paint(report.grade.padEnd(3), gradeColor(report.grade))} ${paint(`(${report.score}/100)`, ANSI.dim)}`));
  const scope =
    report.mode === "target"
      ? "Target scan"
      : `Clients: ${report.clients.length}`;
  lines.push(line(`${scope} · MCP servers: ${report.counts.servers} · Rule/skill files: ${report.counts.files}`));
  lines.push(
    line(
      [
        paint(`${g.dot} ${c.critical} critical`, ANSI.red + ANSI.bold),
        paint(`${g.dot} ${c.high} high`, ANSI.red),
        paint(`${g.dot} ${c.medium} medium`, ANSI.yellow),
        paint(`${g.dot} ${c.low} low`, ANSI.blue),
      ].join("  "),
    ),
  );
  lines.push(rule(g.bl, g.br));
  lines.push("");

  const actionable = report.findings.filter((f) => f.severity !== "info");
  if (report.clients.length > 0) {
    lines.push(
      paint("Detected: ", ANSI.dim) +
        report.clients.map((cl) => `${cl.name} (${cl.servers} srv, ${cl.files} files)`).join(", "),
    );
    lines.push("");
  } else if (report.mode !== "target") {
    lines.push(paint("No AI client configuration found on this machine.", ANSI.dim));
    lines.push("");
  }

  if (actionable.length === 0) {
    lines.push(paint(`${g.dot} No hidden characters, injection wording, leaked secrets or risky launchers found.`, ANSI.green));
  } else {
    const shown = opts.limit > 0 ? actionable.slice(0, opts.limit) : actionable;
    for (const sev of SEVERITIES) {
      const group = shown.filter((f) => f.severity === sev);
      if (group.length === 0) continue;
      for (const f of group) lines.push(...renderFinding(f, paint, g.arrow));
    }
    if (shown.length < actionable.length) {
      lines.push(paint(`… ${actionable.length - shown.length} more finding(s). Re-run with --all or --json.`, ANSI.dim));
    }
  }

  if (report.suppressedCount && report.suppressedCount > 0) {
    lines.push("");
    const sources = [
      report.configPath ? `config: ${sanitizeForTerminal(report.configPath)}` : "",
      report.baselinePath ? `baseline: ${sanitizeForTerminal(report.baselinePath)}` : "",
    ]
      .filter(Boolean)
      .join(", ");
    lines.push(
      paint(
        `Suppressed: ${report.suppressedCount} finding(s)${sources ? ` (${sources})` : ""}.`,
        ANSI.dim,
      ),
    );
  }

  if (report.errors.length > 0) {
    lines.push("");
    for (const e of report.errors.slice(0, 5)) lines.push(paint(`! skipped ${sanitizeForTerminal(e.path)}: ${e.message}`, ANSI.dim));
  }

  lines.push("");
  lines.push(paint("100% local: nothing was uploaded. Paths are redacted (~) by default.", ANSI.dim));
  return lines.join("\n");
}

function renderFinding(f: Finding, paint: (s: string, style: string) => string, arrow: string): string[] {
  const style = SEV_STYLE[f.severity];
  const where = `${sanitizeForTerminal(f.source)}${f.line ? `:${f.line}${f.column ? `:${f.column}` : ""}` : ""}`;
  const out = [`${paint(` ${style.label} `, style.color)} ${paint(sanitizeForTerminal(f.title), ANSI.bold)}`];
  out.push(`  ${paint(arrow, ANSI.dim)} ${paint(where, ANSI.cyan)}  ${paint(`[${f.ruleId}]`, ANSI.gray)}`);
  out.push(`  ${paint(arrow, ANSI.dim)} ${sanitizeForTerminal(f.detail)}`);
  if (f.evidence) out.push(`  ${paint(arrow, ANSI.dim)} ${paint(sanitizeForTerminal(f.evidence), ANSI.magenta)}`);
  out.push("");
  return out;
}

export function renderJson(
  report:
    | ScanReport
    | TrapReport
    | LockResult
    | VerifyReport
    | WallOfShameReport
    | InitReport
    | UnwrapReport
    | DoctorReport
    | ServiceReport,
): string {
  return JSON.stringify(report, null, 2);
}

export function renderLockReport(result: LockResult, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", arrow: "›" };

  const width = 72;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const lines: string[] = [];
  lines.push(rule(g.tl, g.tr));
  lines.push(
    line(
      paint("CANARYWIRE LOCK", ANSI.bold) +
        paint(`  RFC 8785 Baseline Snapshot (v${result.lockfile.schemaVersion})`, ANSI.dim),
    ),
  );
  lines.push(rule(g.ml, g.mr));
  const modeLabel = result.lockfile.live ? "static + live MCP tools/prompts/resources" : "static config & files";
  lines.push(line(`Mode      ${paint(modeLabel, ANSI.cyan)}  ${paint(`(${result.durationMs} ms)`, ANSI.dim)}`));
  const extraLive =
    result.counts.prompts > 0 || result.counts.resources > 0
      ? `, ${result.counts.prompts} prompt(s), ${result.counts.resources} resource(s)`
      : "";
  lines.push(
    line(
      `Locked: ${result.counts.servers} server(s) (${result.counts.liveProbedServers} live, ${result.counts.tools} tool(s)${extraLive}) · ${result.counts.files} file(s)`,
    ),
  );
  if ((result.counts.hooks ?? 0) > 0 || result.counts.policyLocked || (result.counts.routes ?? 0) > 0) {
    lines.push(
      line(
        `Control Plane: ${result.counts.hooks ?? 0} hook config(s) · policy ${result.counts.policyLocked ? "LOCKED" : "none"} · ${result.counts.routes ?? 0} route(s)`,
      ),
    );
  }
  if (result.signed && result.signatureKeyId) {
    lines.push(
      line(`Signature ${paint(`Ed25519 SIGNED (keyId: ${result.signatureKeyId})`, ANSI.green + ANSI.bold)}`),
    );
  }
  lines.push(rule(g.bl, g.br));
  lines.push("");

  if (result.written) {
    lines.push(`${paint("Wrote lockfile:", ANSI.green + ANSI.bold)} ${sanitizeForTerminal(result.outputPath)}`);
  }
  if (result.signed && result.publicKeyPath) {
    lines.push(`${paint("Public key:", ANSI.cyan + ANSI.bold)} ${sanitizeForTerminal(result.publicKeyPath)}`);
  }

  if (result.warnings.length > 0) {
    lines.push("");
    lines.push(paint("Warnings during lock:", ANSI.yellow + ANSI.bold));
    for (const w of result.warnings) {
      const style = SEV_STYLE[w.severity];
      lines.push(`  ${paint(` ${style.label} `, style.color)} ${paint(sanitizeForTerminal(w.subject), ANSI.cyan)} ${g.arrow} ${sanitizeForTerminal(w.message)}`);
    }
  }

  lines.push("");
  lines.push(paint("Raw env/header values are hashed locally and never stored in canarywire.lock.json.", ANSI.dim));
  return lines.join("\n");
}

export function renderVerifyReport(report: VerifyReport, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", dot: "*", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", dot: "●", arrow: "›" };

  const width = 72;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const badge = report.ok
    ? paint(" [VERIFIED · ZERO DRIFT] ", ANSI.green + ANSI.bold)
    : paint(" [DRIFT DETECTED] ", ANSI.bgRed + ANSI.bold);

  const lines: string[] = [];
  lines.push(rule(g.tl, g.tr));
  lines.push(line(paint("CANARYWIRE VERIFY", ANSI.bold) + paint("  Rug-Pull & Integrity Gate", ANSI.dim)));
  lines.push(rule(g.ml, g.mr));
  lines.push(line(`Status    ${badge}  ${paint(`(${report.durationMs} ms)`, ANSI.dim)}`));
  const checkedPrompts = report.counts.checkedPrompts ?? 0;
  const checkedResources = report.counts.checkedResources ?? 0;
  const extraChecked =
    checkedPrompts > 0 || checkedResources > 0
      ? ` · ${checkedPrompts} prompt(s) · ${checkedResources} resource(s)`
      : "";
  lines.push(
    line(
      `Checked: ${report.counts.checkedServers} server(s) · ${report.counts.checkedTools} live tool(s)${extraChecked} · ${report.counts.checkedFiles} file(s)`,
    ),
  );
  if (
    (report.counts.checkedHooks ?? 0) > 0 ||
    report.counts.checkedPolicy ||
    (report.counts.checkedRoutes ?? 0) > 0
  ) {
    lines.push(
      line(
        `Control Plane: ${report.counts.checkedHooks ?? 0} hook config(s) · policy ${report.counts.checkedPolicy ? "CHECKED" : "none"} · ${report.counts.checkedRoutes ?? 0} route(s)`,
      ),
    );
  }
  if (report.signatureStatus === "valid" && report.signatureKeyId) {
    lines.push(
      line(`Signature ${paint(`Ed25519 VALID (keyId: ${report.signatureKeyId})`, ANSI.green + ANSI.bold)}`),
    );
  } else if (report.signatureStatus === "invalid") {
    lines.push(line(`Signature ${paint("Ed25519 INVALID", ANSI.red + ANSI.bold)}`));
  }
  if (!report.ok) {
    const c = report.severityCounts;
    lines.push(
      line(
        [
          paint(`${g.dot} ${c.critical} critical`, ANSI.red + ANSI.bold),
          paint(`${g.dot} ${c.high} high`, ANSI.red),
          paint(`${g.dot} ${c.medium} medium`, ANSI.yellow),
          paint(`${g.dot} ${c.low} low`, ANSI.blue),
        ].join("  "),
      ),
    );
  }
  lines.push(rule(g.bl, g.br));
  lines.push("");

  if (report.ok) {
    lines.push(paint(`${g.dot} All locked configurations, skill files, and live tool schemas match baseline.`, ANSI.green));
  } else {
    for (const d of report.drifts) {
      const style = SEV_STYLE[d.severity];
      lines.push(`${paint(` ${style.label} `, style.color)} ${paint(sanitizeForTerminal(d.title), ANSI.bold)}`);
      lines.push(`  ${paint(g.arrow, ANSI.dim)} ${paint(sanitizeForTerminal(d.source), ANSI.cyan)}  ${paint(`[${d.kind}]`, ANSI.gray)}`);
      lines.push(`  ${paint(g.arrow, ANSI.dim)} ${sanitizeForTerminal(d.detail)}`);
      if (d.before !== undefined) {
        lines.push(`  ${paint(`- ${sanitizeForTerminal(d.before)}`, ANSI.red)}`);
      }
      if (d.after !== undefined) {
        lines.push(`  ${paint(`+ ${sanitizeForTerminal(d.after)}`, ANSI.green)}`);
      }
      if (d.hiddenPayload) {
        lines.push(`  ${paint(`! Decoded hidden/suspicious payload: ${sanitizeForTerminal(d.hiddenPayload)}`, ANSI.magenta + ANSI.bold)}`);
      }
      lines.push("");
    }
  }

  lines.push(paint(`Lockfile: ${sanitizeForTerminal(report.lockfilePath)}`, ANSI.dim));
  return lines.join("\n");
}

export function renderTrapReport(report: TrapReport, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", arrow: "›" };

  const width = 72;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const verdictBadge =
    report.verdict === "CAUGHT_RED_HANDED"
      ? paint(" [CAUGHT RED-HANDED] ", ANSI.bgRed + ANSI.bold)
      : report.verdict === "SUSPICIOUS"
        ? paint(" [SUSPICIOUS] ", ANSI.yellow + ANSI.bold)
        : paint(" [CLEAN] ", ANSI.green + ANSI.bold);

  const lines: string[] = [];
  lines.push(rule(g.tl, g.tr));
  lines.push(line(paint("CANARYWIRE TRAP", ANSI.bold) + paint("  Canary & Egress Sandbox", ANSI.dim)));
  lines.push(rule(g.ml, g.mr));
  lines.push(line(`Verdict   ${verdictBadge}  ${paint(`(${report.durationMs} ms)`, ANSI.dim)}`));
  const mcpStatus = report.handshakeOk
    ? `MCP ok (${report.discoveredTools.length} tool${report.discoveredTools.length === 1 ? "" : "s"}${
        report.probeTools ? `, ${report.probedTools.length} probed` : ""
      })`
    : "non-MCP / no handshake";
  lines.push(line(`${mcpStatus} · Canary leaks: ${report.counts.canaryLeaks} · Blocked egress: ${report.counts.blockedRequests}`));
  lines.push(rule(g.bl, g.br));
  lines.push("");

  if (report.timeline.length === 0) {
    lines.push(paint("No canary reads, metadata anomalies, or outbound network attempts observed.", ANSI.green));
  } else {
    lines.push(paint("Forensic Timeline:", ANSI.bold));
    for (const item of report.timeline) {
      const ts = paint(`[+${String(item.offsetMs).padStart(4, " ")}ms]`, ANSI.dim);
      const tagColor =
        item.canaryHits && item.canaryHits.length > 0
          ? ANSI.bgRed + ANSI.bold
          : item.tag === "BLOCKED" || item.severity === "critical"
            ? ANSI.red + ANSI.bold
            : item.tag === "POLICY" || item.tag === "ACCESS"
              ? ANSI.yellow + ANSI.bold
              : ANSI.blue;
      const badge =
        item.canaryHits && item.canaryHits.length > 0
          ? paint("[CAUGHT RED-HANDED]", tagColor)
          : paint(`[${item.tag}]`, tagColor);
      lines.push(`  ${ts} ${badge} ${paint(sanitizeForTerminal(item.summary), ANSI.bold)}`);
      lines.push(`           ${paint(g.arrow, ANSI.dim)} ${sanitizeForTerminal(item.detail)}`);
    }
  }

  lines.push("");
  lines.push(paint("Isolated fake $HOME & ephemeral CA cleaned up. Zero packets left localhost.", ANSI.dim));
  return lines.join("\n");
}

function truncateText(text: string, maxLen: number): string {
  return text.length <= maxLen ? text : text.slice(0, Math.max(0, maxLen - 1)) + "…";
}

export function renderWallOfShameReport(report: WallOfShameReport, opts: RenderOptions): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", dot: "*" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", dot: "●" };

  const width = 68;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const lines: string[] = [];
  const c = report.severityCounts;
  const pct = report.blockedPercent.toFixed(1);
  const blockColor = report.blockedCommits > 0 ? ANSI.red + ANSI.bold : ANSI.green + ANSI.bold;

  lines.push(rule(g.tl, g.tr));
  lines.push(line(paint("CANARYWIRE", ANSI.bold) + paint("  Wall of Shame (Git History Dry-Run)", ANSI.dim)));
  lines.push(rule(g.ml, g.mr));
  lines.push(
    line(
      `Would block      ${paint(`${report.blockedCommits} / ${report.commitsScanned} commits (${pct}%)`, blockColor)}`,
    ),
  );
  const metaParts = [`Threshold: ${report.blockThreshold}`, `Ref: ${sanitizeForTerminal(report.ref)}`];
  if (report.skippedFiles > 0) metaParts.push(`Skipped: ${report.skippedFiles} large/binary`);
  if (report.author) metaParts.push(`Author: ${sanitizeForTerminal(report.author)}`);
  if (report.since) metaParts.push(`Since: ${sanitizeForTerminal(report.since)}`);
  lines.push(line(truncateText(metaParts.join(" · "), inner - 2)));
  lines.push(
    line(
      [
        paint(`${g.dot} ${c.critical} critical`, ANSI.red + ANSI.bold),
        paint(`${g.dot} ${c.high} high`, ANSI.red),
        paint(`${g.dot} ${c.medium} medium`, ANSI.yellow),
        paint(`${g.dot} ${c.low} low`, ANSI.blue),
      ].join("  "),
    ),
  );
  lines.push(rule(g.bl, g.br));
  lines.push("");

  if (report.commits.length === 0) {
    lines.push(
      paint(
        `${g.dot} Clean record: 0 / ${report.commitsScanned} commits would be blocked.`,
        ANSI.green,
      ),
    );
  } else {
    if (report.topRules.length > 0) {
      lines.push(paint("Top triggered rules (by commits):", ANSI.bold));
      for (const r of report.topRules) {
        const label = `${r.commits} commit${r.commits === 1 ? "" : "s"}`;
        lines.push(`  ${paint(r.ruleId.padEnd(32), ANSI.cyan)} ${label}`);
      }
      lines.push("");
    }

    const shown = opts.limit > 0 ? report.commits.slice(0, opts.limit) : report.commits;
    lines.push(
      paint(
        `Wall of Shame (showing ${shown.length} of ${report.commits.length} flagged commit${report.commits.length === 1 ? "" : "s"}):`,
        ANSI.bold,
      ),
    );
    for (const entry of shown) {
      const style = SEV_STYLE[entry.worstSeverity];
      const badge = paint(style.label.padEnd(8), style.color);
      const author = truncateText(sanitizeForTerminal(entry.author), 14).padEnd(14);
      const rules = truncateText(entry.ruleIds.join(", "), 26);
      const subject = truncateText(sanitizeForTerminal(entry.subject), 42);
      const marker = entry.wouldBlock ? "" : paint(" (warn)", ANSI.dim);
      lines.push(
        `  ${paint(entry.hash, ANSI.dim)}  ${entry.date}  ${author}  ${badge}  ${paint(rules, ANSI.yellow)}${marker}`,
      );
      lines.push(`           ${subject}`);
    }
    if (report.commits.length > shown.length) {
      lines.push("");
      lines.push(paint(`  … ${report.commits.length - shown.length} more commit(s) hidden. Pass --all to view every entry.`, ANSI.dim));
    }
  }

  lines.push("");
  lines.push(paint("Dry-run only — no commits were harmed. (Idea sparked by @jonlange_)", ANSI.dim));
  return lines.join("\n");
}

export function renderInitReport(report: InitReport, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", dot: "*", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", dot: "●", arrow: "›" };

  const width = 66;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const wrappedServersTotal = report.configs.reduce((sum, c) => sum + c.serversChanged.length, 0);
  const lines: string[] = [];

  lines.push(rule(g.tl, g.tr));
  lines.push(
    line(
      paint("CANARYWIRE INIT", ANSI.bold) +
        paint(report.dryRun ? "  Dry-Run Preview (no files written)" : "  Zero-Friction Guard Setup", ANSI.dim),
    ),
  );
  lines.push(rule(g.ml, g.mr));
  lines.push(
    line(`MCP servers wrapped: ${paint(String(wrappedServersTotal), ANSI.green + ANSI.bold)} · Mode: ${report.wrapMode} · Launcher: ${report.launcher}`),
  );
  lines.push(
    line(`Pre-commit hook: ${paint(report.hook.status, report.hook.status === "skipped" ? ANSI.yellow : ANSI.green)}`),
  );
  lines.push(rule(g.bl, g.br));
  lines.push("");

  if (report.configs.length === 0) {
    lines.push(paint(`${g.dot} No project-local MCP config files found to wrap.`, ANSI.dim));
  } else {
    for (const c of report.configs) {
      const tag =
        c.action === "wrapped"
          ? paint(report.dryRun ? "[WOULD WRAP]" : "[WRAPPED]", ANSI.green + ANSI.bold)
          : c.action === "skipped"
            ? paint("[SKIPPED]", ANSI.yellow)
            : paint("[UNCHANGED]", ANSI.dim);
      lines.push(`  ${tag} ${paint(sanitizeForTerminal(c.path), ANSI.cyan)} ${paint(`(${c.client})`, ANSI.dim)}`);
      if (c.serversChanged.length > 0) {
        lines.push(`    ${paint(g.arrow, ANSI.dim)} Wrapped: ${c.serversChanged.join(", ")}`);
      }
      if (c.alreadyWrapped > 0) {
        lines.push(`    ${paint(g.arrow, ANSI.dim)} Already wrapped: ${c.alreadyWrapped} server(s)`);
      }
      if (c.backupPath) {
        lines.push(`    ${paint(g.arrow, ANSI.dim)} Backup: ${sanitizeForTerminal(c.backupPath)}`);
      }
      if (c.skippedReason) {
        lines.push(`    ${paint(g.arrow, ANSI.dim)} ${sanitizeForTerminal(c.skippedReason)}`);
      }
    }
  }

  lines.push("");
  if (report.hook.path) {
    const label = report.dryRun ? `Would ${report.hook.status === "updated" ? "update" : "install"}` : report.hook.status;
    lines.push(`${paint(`${g.dot} Git pre-commit hook (${label}):`, ANSI.bold)} ${paint(sanitizeForTerminal(report.hook.path), ANSI.cyan)}`);
  } else if (report.hook.reason) {
    lines.push(paint(`${g.dot} Git pre-commit hook skipped: ${report.hook.reason}`, ANSI.dim));
  }

  if (report.agentHooks && report.agentHooks.length > 0) {
    lines.push("");
    lines.push(paint(`${g.dot} Native AI agent hooks:`, ANSI.bold));
    for (const h of report.agentHooks) {
      lines.push(
        `  [${h.status.toUpperCase()}] ${paint(sanitizeForTerminal(h.path), ANSI.cyan)} ${paint(`(${h.client}: ${h.events.join(", ")})`, ANSI.dim)}`,
      );
      if (h.note) {
        lines.push(`    ${paint(g.arrow, ANSI.yellow)} ${sanitizeForTerminal(h.note)}`);
      }
    }
  }

  if (report.remoteRoutes && report.remoteRoutes.length > 0) {
    lines.push("");
    lines.push(paint(`${g.dot} Remote MCP daemon routes:`, ANSI.bold));
    for (const r of report.remoteRoutes) {
      lines.push(
        `  [${r.action.toUpperCase()}] ${paint(`/mcp/${r.slug}`, ANSI.cyan)} ${paint(`-> ${r.upstreamUrl}`, ANSI.dim)}`,
      );
    }
  }

  if (report.policyCreated) {
    lines.push(`${paint(`${g.dot} Policy file:`, ANSI.bold)} ${paint(sanitizeForTerminal(report.policyCreated), ANSI.cyan)}`);
  }
  if (report.policyMigrated) {
    lines.push(
      `${paint(`${g.dot} Policy migrated (v3):`, ANSI.bold)} ${paint(sanitizeForTerminal(report.policyMigrated), ANSI.cyan)}`,
    );
  }
  if (report.judgeConfigured) {
    const jc = report.judgeConfigured;
    const statusText = jc.enabled
      ? `ENABLED (${jc.provider} @ ${jc.endpoint}, model=${jc.model}${jc.reachable === true ? ", ONLINE" : jc.reachable === false ? ", OFFLINE" : ""})`
      : `DETECTED (${jc.provider} @ ${jc.endpoint}, model=${jc.model} — run \`canarywire init --with-judge\` to enable)`;
    lines.push(`${paint(`${g.dot} Local intent judge:`, ANSI.bold)} ${paint(sanitizeForTerminal(statusText), ANSI.cyan)}`);
  }
  if (report.baselineCreated) {
    lines.push(
      `${paint(`${g.dot} Baseline file:`, ANSI.bold)} ${paint(sanitizeForTerminal(report.baselineCreated.path), ANSI.cyan)} (${report.baselineCreated.entries} entry(s))`,
    );
  }

  if (report.machineUnwrappedCount > 0) {
    lines.push("");
    lines.push(
      paint(
        `Tip: ${report.machineUnwrappedCount} machine-wide stdio MCP server(s) are still unwrapped. Run \`canarywire init --global\` to protect them too.`,
        ANSI.yellow,
      ),
    );
  }
  lines.push(paint("Reversible anytime via `canarywire unwrap`.", ANSI.dim));
  return lines.join("\n");
}

export function renderUnwrapReport(report: UnwrapReport, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", dot: "*", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", dot: "●", arrow: "›" };

  const width = 66;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const unwrappedTotal = report.configs.reduce((sum, c) => sum + c.serversChanged.length, 0);
  const lines: string[] = [];

  lines.push(rule(g.tl, g.tr));
  lines.push(
    line(
      paint("CANARYWIRE UNWRAP", ANSI.bold) +
        paint(report.dryRun ? "  Dry-Run Preview (no files written)" : "  Restore Original Configs", ANSI.dim),
    ),
  );
  lines.push(rule(g.ml, g.mr));
  lines.push(line(`MCP servers restored: ${paint(String(unwrappedTotal), ANSI.cyan + ANSI.bold)} · Pre-commit hook: ${report.hook.status}`));
  lines.push(rule(g.bl, g.br));
  lines.push("");

  if (report.configs.length === 0) {
    lines.push(paint(`${g.dot} No matching MCP config files found.`, ANSI.dim));
  } else {
    for (const c of report.configs) {
      const tag =
        c.action === "unwrapped"
          ? paint(report.dryRun ? "[WOULD RESTORE]" : "[RESTORED]", ANSI.green + ANSI.bold)
          : paint("[UNCHANGED]", ANSI.dim);
      lines.push(`  ${tag} ${paint(sanitizeForTerminal(c.path), ANSI.cyan)} ${paint(`(${c.client})`, ANSI.dim)}`);
      if (c.serversChanged.length > 0) {
        lines.push(`    ${paint(g.arrow, ANSI.dim)} Restored: ${c.serversChanged.join(", ")}`);
      }
    }
  }

  if (report.agentHooks && report.agentHooks.length > 0) {
    lines.push("");
    lines.push(paint(`${g.dot} Native AI agent hooks removed:`, ANSI.bold));
    for (const h of report.agentHooks) {
      lines.push(`  [REMOVED] ${paint(sanitizeForTerminal(h.path), ANSI.cyan)} ${paint(`(${h.client})`, ANSI.dim)}`);
    }
  }

  if (report.remoteRoutes && report.remoteRoutes.length > 0) {
    lines.push("");
    lines.push(paint(`${g.dot} Remote MCP URLs restored:`, ANSI.bold));
    for (const r of report.remoteRoutes) {
      lines.push(`  [RESTORED] ${paint(r.serverName, ANSI.cyan)} ${paint(`-> ${r.upstreamUrl}`, ANSI.dim)}`);
    }
  }

  lines.push("");
  if (report.hook.path) {
    lines.push(`${paint(`${g.dot} Git pre-commit hook (${report.hook.status}):`, ANSI.bold)} ${paint(sanitizeForTerminal(report.hook.path), ANSI.cyan)}`);
  } else if (report.hook.reason) {
    lines.push(paint(`${g.dot} Git pre-commit hook: ${report.hook.reason}`, ANSI.dim));
  }
  return lines.join("\n");
}

export function renderDoctorReport(report: DoctorReport, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", arrow: "›" };

  const width = 66;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const badge = report.ok
    ? paint(" [HEALTHY] ", ANSI.green + ANSI.bold)
    : paint(" [ISSUES FOUND] ", ANSI.red + ANSI.bold);

  const lines: string[] = [];
  lines.push(rule(g.tl, g.tr));
  lines.push(line(paint("CANARYWIRE DOCTOR", ANSI.bold) + paint("  Environment & Guard Health", ANSI.dim)));
  lines.push(rule(g.ml, g.mr));
  lines.push(line(`Status   ${badge}  Clients: ${report.summary.clients} · Wrapped MCP: ${report.summary.wrappedServers}/${report.summary.stdioServers}`));
  lines.push(rule(g.bl, g.br));
  lines.push("");

  for (const check of report.checks) {
    const tag =
      check.status === "ok"
        ? paint("[OK]  ", ANSI.green + ANSI.bold)
        : check.status === "warn"
          ? paint("[WARN]", ANSI.yellow + ANSI.bold)
          : check.status === "fail"
            ? paint("[FAIL]", ANSI.red + ANSI.bold)
            : paint("[INFO]", ANSI.blue);
    lines.push(`  ${tag} ${paint(check.label.padEnd(18), ANSI.bold)} ${sanitizeForTerminal(check.summary)}`);
    if (check.detail) {
      lines.push(`         ${paint(g.arrow, ANSI.dim)} ${paint(sanitizeForTerminal(check.detail), ANSI.dim)}`);
    }
  }
  return lines.join("\n");
}

export function renderServiceReport(report: ServiceReport, opts: Pick<RenderOptions, "color" | "ascii">): string {
  const paint = (s: string, style: string): string => (opts.color ? style + s + ANSI.reset : s);
  const g = opts.ascii
    ? { tl: "+", tr: "+", bl: "+", br: "+", h: "-", v: "|", ml: "+", mr: "+", arrow: ">" }
    : { tl: "┌", tr: "┐", bl: "└", br: "┘", h: "─", v: "│", ml: "├", mr: "┤", arrow: "›" };

  const width = 70;
  const inner = width - 2;
  const line = (content = ""): string => {
    const pad = Math.max(0, inner - 2 - visibleLength(content));
    return `${g.v} ${content}${" ".repeat(pad)} ${g.v}`;
  };
  const rule = (l: string, r: string): string => l + g.h.repeat(inner) + r;

  const statusBadge = report.installed
    ? paint(" [INSTALLED] ", ANSI.green + ANSI.bold)
    : paint(" [NOT INSTALLED] ", ANSI.yellow + ANSI.bold);
  const runLabel = report.running
    ? paint(`RUNNING${report.pid ? ` (PID ${report.pid})` : ""}`, ANSI.green + ANSI.bold)
    : paint("STOPPED", ANSI.dim);

  const lines: string[] = [];
  lines.push(rule(g.tl, g.tr));
  lines.push(
    line(
      paint("CANARYWIRE SERVICE", ANSI.bold) +
        paint(
          report.dryRun
            ? `  Dry-Run (${report.action})`
            : `  User-Space Daemon Autostart (${report.action})`,
          ANSI.dim,
        ),
    ),
  );
  lines.push(rule(g.ml, g.mr));
  lines.push(line(`Autostart ${statusBadge}  Backend: ${paint(report.backend, ANSI.cyan)}`));
  lines.push(line(`Daemon    ${runLabel}${report.daemonUrl ? ` · ${report.daemonUrl}` : ""}`));
  lines.push(rule(g.bl, g.br));
  lines.push("");
  lines.push(`  Definition : ${paint(sanitizeForTerminal(report.definitionPath), ANSI.cyan)}`);
  lines.push(`  Log File   : ${paint(sanitizeForTerminal(report.logPath), ANSI.dim)}`);
  lines.push(`  Command    : ${paint(sanitizeForTerminal(report.commandLine), ANSI.dim)}`);
  if (report.detail) {
    lines.push(`  ${paint(g.arrow, ANSI.yellow)} ${sanitizeForTerminal(report.detail)}`);
  }
  return lines.join("\n");
}
