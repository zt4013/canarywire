import type { TrapReport } from "../commands/trap";
import type { VerifyReport } from "../commands/verify";
import type { WallOfShameReport } from "../commands/wall-of-shame";
import type { Finding, ScanReport, Severity } from "../core/types";
import { SEVERITIES } from "../core/types";
import { visualize } from "../core/unicode";

/**
 * Strictly escape arbitrary untrusted text for safe insertion into HTML text
 * nodes and attribute values. Prevents XSS when auditing untrusted skills or configs.
 */
export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function gradeTone(grade: string): string {
  if (grade.startsWith("A")) return "grade-a";
  if (grade.startsWith("B")) return "grade-b";
  if (grade.startsWith("C")) return "grade-c";
  return "grade-d";
}

function severityBadge(sev: Severity): string {
  return `<span class="badge sev-${sev}">${sev.toUpperCase()}</span>`;
}

function renderFindingCard(f: Finding): string {
  const location = `${f.source}${f.line ? `:${f.line}${f.column ? `:${f.column}` : ""}` : ""}`;
  const evidenceHtml = f.evidence
    ? `<pre class="evidence"><code>${escapeHtml(visualize(f.evidence))}</code></pre>`
    : "";
  const clientTag = f.client ? `<span class="meta-pill">${escapeHtml(f.client)}</span>` : "";

  return `
      <article class="finding-card sev-border-${f.severity}">
        <div class="finding-head">
          ${severityBadge(f.severity)}
          <h3>${escapeHtml(visualize(f.title))}</h3>
        </div>
        <div class="finding-meta">
          <code class="source-path">${escapeHtml(visualize(location))}</code>
          <span class="rule-id">${escapeHtml(f.ruleId)}</span>
          ${clientTag}
        </div>
        <p class="finding-detail">${escapeHtml(visualize(f.detail))}</p>
        ${evidenceHtml}
      </article>`;
}

/**
 * Render a zero-external-dependency, dark-themed, single-file HTML security audit report.
 * Uses a strict Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'`)
 * and escapes all untrusted strings.
 */
export function renderHtmlReport(report: ScanReport): string {
  const c = report.severityCounts;
  const actionable = report.findings.filter((f) => f.severity !== "info");
  const scoreClamped = Math.max(0, Math.min(100, Math.round(report.score)));

  const clientsRows =
    report.clients.length > 0
      ? report.clients
          .map(
            (cl) => `
          <tr>
            <td><strong>${escapeHtml(cl.name)}</strong></td>
            <td class="num">${cl.servers}</td>
            <td class="num">${cl.files}</td>
          </tr>`,
          )
          .join("")
      : `<tr><td colspan="3" class="muted">No AI client configuration detected in this scan scope.</td></tr>`;

  let findingsBody: string;
  if (actionable.length === 0) {
    findingsBody = `
      <div class="clean-banner">
        <strong>All clear.</strong> No hidden Unicode characters, prompt-injection directives, leaked secrets, or risky MCP launchers were detected.
      </div>`;
  } else {
    const cards: string[] = [];
    for (const sev of SEVERITIES) {
      if (sev === "info") continue;
      for (const f of actionable) {
        if (f.severity === sev) cards.push(renderFindingCard(f));
      }
    }
    findingsBody = `<div class="findings-list">${cards.join("\n")}</div>`;
  }

  const errorsSection =
    report.errors.length > 0
      ? `
    <section class="panel">
      <h2>Skipped / Parse Notices (${report.errors.length})</h2>
      <ul class="error-list">
        ${report.errors
          .map(
            (e) =>
              `<li><code>${escapeHtml(visualize(e.path))}</code> &mdash; ${escapeHtml(visualize(e.message))}</li>`,
          )
          .join("\n")}
      </ul>
    </section>`
      : "";

  const scopeLabel = report.mode === "demo" ? "Demo Sandbox" : report.mode === "target" ? "Target Audit" : "Full Machine";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>CanaryWire Security Audit Report (${escapeHtml(report.grade)} · ${scoreClamped}/100)</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090d16;
      --surface: #111827;
      --surface-2: #0f172a;
      --border: #1f2937;
      --text: #e5e7eb;
      --muted: #94a3b8;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #38bdf8;
      --info: #94a3b8;
      --green: #22c55e;
      --cyan: #22d3ee;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 32px 20px 56px;
      background: radial-gradient(circle at top right, #131c31 0%, var(--bg) 55%);
      color: var(--text);
      font-family: var(--sans);
      line-height: 1.55;
    }
    .container {
      max-width: 1020px;
      margin: 0 auto;
    }
    header.topbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }
    .brand {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .brand-title {
      font-size: 1.5rem;
      font-weight: 800;
      letter-spacing: 0.08em;
      color: #f8fafc;
      margin: 0;
    }
    .brand-title span {
      color: var(--cyan);
    }
    .brand-sub {
      color: var(--muted);
      font-size: 0.92rem;
      margin: 0;
    }
    .meta-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      font-family: var(--mono);
      font-size: 0.78rem;
      color: var(--muted);
    }
    .meta-pill {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 3px 10px;
      color: var(--muted);
      font-family: var(--mono);
      font-size: 0.76rem;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: 1.45fr repeat(4, 1fr);
      gap: 14px;
      margin-bottom: 24px;
    }
    @media (max-width: 820px) {
      .summary-grid {
        grid-template-columns: repeat(2, 1fr);
      }
      .score-card {
        grid-column: 1 / -1;
      }
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
    }
    .score-card {
      display: flex;
      align-items: center;
      gap: 18px;
    }
    .grade-badge {
      width: 66px;
      height: 66px;
      border-radius: 14px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 1.75rem;
      font-weight: 800;
      font-family: var(--mono);
      flex-shrink: 0;
    }
    .grade-a { background: rgba(34, 197, 94, 0.14); color: var(--green); border: 1px solid rgba(34, 197, 94, 0.4); }
    .grade-b { background: rgba(34, 211, 238, 0.14); color: var(--cyan); border: 1px solid rgba(34, 211, 238, 0.4); }
    .grade-c { background: rgba(234, 179, 8, 0.14); color: var(--medium); border: 1px solid rgba(234, 179, 8, 0.4); }
    .grade-d { background: rgba(239, 68, 68, 0.16); color: var(--critical); border: 1px solid rgba(239, 68, 68, 0.45); }
    .score-meta { flex: 1; min-width: 0; }
    .score-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
    .score-value { font-size: 1.35rem; font-weight: 700; margin: 2px 0 8px; font-family: var(--mono); }
    .bar-track { height: 7px; background: #1e293b; border-radius: 999px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--cyan), var(--green)); }
    .stat-card {
      display: flex;
      flex-direction: column;
      justify-content: center;
      border-top: 3px solid var(--border);
    }
    .stat-card.critical { border-top-color: var(--critical); }
    .stat-card.high { border-top-color: var(--high); }
    .stat-card.medium { border-top-color: var(--medium); }
    .stat-card.low { border-top-color: var(--low); }
    .stat-num { font-size: 1.9rem; font-weight: 800; font-family: var(--mono); line-height: 1.1; }
    .stat-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin-top: 4px; }
    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
      margin-bottom: 22px;
    }
    .panel h2 {
      margin: 0 0 14px;
      font-size: 1.05rem;
      letter-spacing: 0.02em;
      color: #f8fafc;
    }
    .scope-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 14px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.9rem;
    }
    th, td {
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
    }
    th {
      color: var(--muted);
      font-weight: 600;
      font-size: 0.78rem;
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }
    td.num, th.num { text-align: right; font-family: var(--mono); }
    tr:last-child td { border-bottom: none; }
    .muted { color: var(--muted); }
    .clean-banner {
      background: rgba(34, 197, 94, 0.1);
      border: 1px solid rgba(34, 197, 94, 0.35);
      color: #bbf7d0;
      padding: 16px 18px;
      border-radius: 10px;
    }
    .findings-list {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }
    .finding-card {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-left: 4px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
    }
    .sev-border-critical { border-left-color: var(--critical); }
    .sev-border-high { border-left-color: var(--high); }
    .sev-border-medium { border-left-color: var(--medium); }
    .sev-border-low { border-left-color: var(--low); }
    .sev-border-info { border-left-color: var(--info); }
    .finding-head {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 8px;
    }
    .finding-head h3 {
      margin: 0;
      font-size: 0.98rem;
      color: #f8fafc;
    }
    .badge {
      display: inline-block;
      font-family: var(--mono);
      font-size: 0.7rem;
      font-weight: 700;
      letter-spacing: 0.06em;
      padding: 3px 8px;
      border-radius: 6px;
    }
    .sev-critical { background: rgba(239, 68, 68, 0.22); color: #fecaca; border: 1px solid rgba(239, 68, 68, 0.5); }
    .sev-high { background: rgba(249, 115, 22, 0.18); color: #fed7aa; border: 1px solid rgba(249, 115, 22, 0.45); }
    .sev-medium { background: rgba(234, 179, 8, 0.16); color: #fef08a; border: 1px solid rgba(234, 179, 8, 0.4); }
    .sev-low { background: rgba(56, 189, 248, 0.16); color: #bae6fd; border: 1px solid rgba(56, 189, 248, 0.4); }
    .sev-info { background: rgba(148, 163, 184, 0.15); color: #cbd5e1; border: 1px solid rgba(148, 163, 184, 0.35); }
    .finding-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .source-path {
      font-family: var(--mono);
      font-size: 0.82rem;
      color: var(--cyan);
      word-break: break-all;
    }
    .rule-id {
      font-family: var(--mono);
      font-size: 0.76rem;
      color: var(--muted);
      background: rgba(148, 163, 184, 0.1);
      padding: 2px 7px;
      border-radius: 5px;
    }
    .finding-detail {
      margin: 0;
      font-size: 0.92rem;
      color: #cbd5e1;
    }
    .evidence {
      margin: 10px 0 0;
      padding: 10px 12px;
      background: #050810;
      border: 1px solid #1e293b;
      border-radius: 8px;
      font-family: var(--mono);
      font-size: 0.8rem;
      color: #f0abfc;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .error-list {
      margin: 0;
      padding-left: 18px;
      font-size: 0.88rem;
      color: var(--muted);
    }
    .error-list code {
      font-family: var(--mono);
      color: var(--cyan);
    }
    footer {
      text-align: center;
      color: var(--muted);
      font-size: 0.8rem;
      margin-top: 28px;
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div class="brand">
        <h1 class="brand-title">CANARY<span>WIRE</span></h1>
        <p class="brand-sub">Local AI Attack Surface &amp; MCP Security Audit Report</p>
      </div>
      <div class="meta-bar">
        <span class="meta-pill">v${escapeHtml(report.version)}</span>
        <span class="meta-pill">${escapeHtml(scopeLabel)}</span>
        <span class="meta-pill">${escapeHtml(report.platform)}</span>
        <span class="meta-pill">${escapeHtml(report.generatedAt)}</span>
      </div>
    </header>

    <section class="summary-grid" aria-label="Security Score Summary">
      <div class="card score-card">
        <div class="grade-badge ${gradeTone(report.grade)}">${escapeHtml(report.grade)}</div>
        <div class="score-meta">
          <div class="score-label">Security Score</div>
          <div class="score-value">${scoreClamped} / 100</div>
          <div class="bar-track"><div class="bar-fill" style="width: ${scoreClamped}%"></div></div>
        </div>
      </div>
      <div class="card stat-card critical">
        <div class="stat-num">${c.critical}</div>
        <div class="stat-label">Critical</div>
      </div>
      <div class="card stat-card high">
        <div class="stat-num">${c.high}</div>
        <div class="stat-label">High</div>
      </div>
      <div class="card stat-card medium">
        <div class="stat-num">${c.medium}</div>
        <div class="stat-label">Medium</div>
      </div>
      <div class="card stat-card low">
        <div class="stat-num">${c.low}</div>
        <div class="stat-label">Low</div>
      </div>
    </section>

    <section class="panel">
      <h2>Audit Scope &amp; Discovered Clients</h2>
      <div class="scope-pills">
        <span class="meta-pill">Clients: ${report.clients.length}</span>
        <span class="meta-pill">MCP Servers: ${report.counts.servers}</span>
        <span class="meta-pill">Rule &amp; Skill Files: ${report.counts.files}</span>
        <span class="meta-pill">Config Files: ${report.counts.configs}</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Client</th>
            <th class="num">MCP Servers</th>
            <th class="num">Rule &amp; Skill Files</th>
          </tr>
        </thead>
        <tbody>
          ${clientsRows}
        </tbody>
      </table>
    </section>

    <section class="panel">
      <h2>Findings (${actionable.length})</h2>
      ${findingsBody}
    </section>

    ${errorsSection}

    <footer>
      100% local &middot; Zero telemetry &middot; Zero external dependencies &middot; Generated offline by CanaryWire v${escapeHtml(report.version)}
    </footer>
  </div>
</body>
</html>`;
}

/**
 * Render a dark-themed single-file HTML forensic report for `canarywire trap`.
 */
export function renderTrapHtmlReport(report: TrapReport): string {
  const verdictTone =
    report.verdict === "CAUGHT_RED_HANDED"
      ? "grade-d"
      : report.verdict === "SUSPICIOUS"
        ? "grade-c"
        : "grade-a";
  const verdictLabel = report.verdict.replace(/_/g, " ");
  const cmdDisplay = report.command.join(" ") || "(unknown)";

  const timelineHtml =
    report.timeline.length === 0
      ? `<div class="clean-banner"><strong>All clear.</strong> No canary reads, metadata anomalies, or outbound network attempts were observed.</div>`
      : `<div class="findings-list">${report.timeline
          .map((item) => {
            const tag =
              item.canaryHits && item.canaryHits.length > 0 ? "CAUGHT RED-HANDED" : item.tag;
            const hitsHtml =
              item.canaryHits && item.canaryHits.length > 0
                ? `<div class="finding-meta">${item.canaryHits
                    .map((h) => `<span class="badge sev-critical">${escapeHtml(h.canaryId)} (${escapeHtml(h.encoding)})</span>`)
                    .join(" ")}</div>`
                : "";
            return `
      <article class="finding-card sev-border-${item.severity}">
        <div class="finding-head">
          ${severityBadge(item.severity)}
          <h3>${escapeHtml(visualize(item.summary))}</h3>
        </div>
        <div class="finding-meta">
          <span class="meta-pill">+${item.offsetMs} ms</span>
          <span class="rule-id">${escapeHtml(tag)}</span>
          <span class="meta-pill">${escapeHtml(item.category)}</span>
          ${item.blocked ? `<span class="meta-pill">blocked</span>` : ""}
        </div>
        ${hitsHtml}
        <p class="finding-detail">${escapeHtml(visualize(item.detail))}</p>
      </article>`;
          })
          .join("\n")}</div>`;

  const toolsHtml =
    report.discoveredTools.length > 0
      ? report.discoveredTools.map((t) => `<span class="meta-pill">${escapeHtml(visualize(t))}</span>`).join(" ")
      : `<span class="muted">None discovered</span>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>CanaryWire Trap Report (${escapeHtml(verdictLabel)})</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090d16; --surface: #111827; --surface-2: #0f172a; --border: #1f2937;
      --text: #e5e7eb; --muted: #94a3b8;
      --critical: #ef4444; --high: #f97316; --medium: #eab308; --low: #38bdf8; --info: #94a3b8;
      --green: #22c55e; --cyan: #22d3ee;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 32px 20px 56px; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.5; }
    .container { max-width: 1020px; margin: 0 auto; }
    .topbar { display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px; }
    .brand-title { margin: 0; font-size: 1.7rem; letter-spacing: 0.08em; }
    .brand-title span { color: var(--cyan); }
    .brand-sub { margin: 4px 0 0; color: var(--muted); font-size: 0.92rem; }
    .meta-bar { display: flex; flex-wrap: wrap; gap: 8px; }
    .meta-pill { display: inline-block; padding: 3px 9px; border-radius: 999px; font-family: var(--mono); font-size: 0.76rem; color: var(--muted); background: var(--surface-2); border: 1px solid var(--border); }
    .summary-grid { display: grid; grid-template-columns: 2fr repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    @media (max-width: 780px) { .summary-grid { grid-template-columns: repeat(2, 1fr); } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .score-card { display: flex; align-items: center; gap: 16px; }
    .verdict-pill { padding: 8px 14px; border-radius: 8px; font-family: var(--mono); font-weight: 800; font-size: 0.95rem; letter-spacing: 0.04em; }
    .grade-a { background: rgba(34,197,94,0.14); color: var(--green); border: 1px solid rgba(34,197,94,0.4); }
    .grade-c { background: rgba(234,179,8,0.14); color: var(--medium); border: 1px solid rgba(234,179,8,0.4); }
    .grade-d { background: rgba(239,68,68,0.14); color: var(--critical); border: 1px solid rgba(239,68,68,0.45); }
    .stat-card { text-align: center; }
    .stat-num { font-family: var(--mono); font-size: 1.6rem; font-weight: 700; }
    .stat-label { font-size: 0.78rem; color: var(--muted); margin-top: 2px; }
    .stat-card.critical .stat-num { color: var(--critical); }
    .stat-card.high .stat-num { color: var(--high); }
    .stat-card.medium .stat-num { color: var(--medium); }
    .stat-card.low .stat-num { color: var(--low); }
    .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    .panel h2 { margin: 0 0 12px; font-size: 1.05rem; }
    .findings-list { display: flex; flex-direction: column; gap: 12px; }
    .finding-card { background: var(--surface-2); border: 1px solid var(--border); border-left: 4px solid var(--info); border-radius: 8px; padding: 14px 16px; }
    .sev-border-critical { border-left-color: var(--critical); }
    .sev-border-high { border-left-color: var(--high); }
    .sev-border-medium { border-left-color: var(--medium); }
    .sev-border-low { border-left-color: var(--low); }
    .finding-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .finding-head h3 { margin: 0; font-size: 0.96rem; }
    .finding-meta { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
    .rule-id { font-family: var(--mono); font-size: 0.76rem; color: var(--cyan); }
    .finding-detail { margin: 8px 0 0; color: var(--muted); font-size: 0.88rem; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; }
    .sev-critical { background: rgba(239,68,68,0.18); color: #fca5a5; }
    .sev-high { background: rgba(249,115,22,0.18); color: #fdba74; }
    .sev-medium { background: rgba(234,179,8,0.18); color: #fde047; }
    .sev-low { background: rgba(56,189,248,0.18); color: #7dd3fc; }
    .sev-info { background: rgba(148,163,184,0.18); color: #cbd5e1; }
    .clean-banner { background: rgba(34,197,94,0.1); border: 1px solid rgba(34,197,94,0.35); border-radius: 8px; padding: 14px 16px; color: #bbf7d0; }
    .evidence { margin: 8px 0 0; padding: 10px 12px; background: #050811; border: 1px solid var(--border); border-radius: 6px; font-family: var(--mono); font-size: 0.8rem; white-space: pre-wrap; word-break: break-word; }
    .muted { color: var(--muted); font-size: 0.86rem; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div class="brand">
        <h1 class="brand-title">CANARY<span>WIRE</span> TRAP</h1>
        <p class="brand-sub">Dynamic Canary &amp; Egress Sandbox Forensic Report</p>
      </div>
      <div class="meta-bar">
        <span class="meta-pill">v${escapeHtml(report.version)}</span>
        <span class="meta-pill">${escapeHtml(report.mode)}</span>
        <span class="meta-pill">${report.durationMs} ms</span>
        <span class="meta-pill">${escapeHtml(report.generatedAt)}</span>
      </div>
    </header>

    <section class="summary-grid" aria-label="Trap Verdict Summary">
      <div class="card score-card">
        <div class="verdict-pill ${verdictTone}">${escapeHtml(verdictLabel)}</div>
      </div>
      <div class="card stat-card critical"><div class="stat-num">${report.counts.canaryLeaks}</div><div class="stat-label">Canary Leaks</div></div>
      <div class="card stat-card high"><div class="stat-num">${report.counts.blockedRequests}</div><div class="stat-label">Blocked Egress</div></div>
      <div class="card stat-card medium"><div class="stat-num">${report.counts.metadataAlerts}</div><div class="stat-label">Metadata Alerts</div></div>
      <div class="card stat-card low"><div class="stat-num">${report.counts.fileReads}</div><div class="stat-label">File Reads</div></div>
    </section>

    <section class="panel">
      <h2>Target &amp; MCP Handshake</h2>
      <pre class="evidence"><code>${escapeHtml(visualize(cmdDisplay))}</code></pre>
      <div class="finding-meta" style="margin-top: 12px;">
        <span class="meta-pill">Handshake: ${report.handshakeOk ? "OK" : "NONE"}</span>
        <span class="meta-pill">Active Probe: ${report.probeTools ? "enabled" : "off"}</span>
        <span class="meta-pill">Tools: ${report.discoveredTools.length}</span>
      </div>
      <div class="finding-meta" style="margin-top: 8px;">${toolsHtml}</div>
    </section>

    <section class="panel">
      <h2>Forensic Timeline (${report.timeline.length})</h2>
      ${timelineHtml}
    </section>

    <footer>
      Isolated fake $HOME &amp; ephemeral CA cleaned up &middot; Zero packets left localhost &middot; CanaryWire v${escapeHtml(report.version)}
    </footer>
  </div>
</body>
</html>`;
}

/**
 * Render a dark-themed single-file HTML integrity & rug-pull report for `canarywire verify`.
 */
export function renderVerifyHtmlReport(report: VerifyReport): string {
  const statusTone = report.ok ? "grade-a" : "grade-d";
  const statusLabel = report.ok ? "VERIFIED" : "DRIFT DETECTED";
  const c = report.severityCounts;

  const driftsHtml =
    report.drifts.length === 0
      ? `<div class="clean-banner"><strong>Verified.</strong> Zero rug-pull drift or unexpected file modifications detected against the lockfile.</div>`
      : `<div class="findings-list">${report.drifts
          .map((d) => {
            const diffLines: string[] = [];
            if (d.before !== undefined) diffLines.push(`<span class="diff-del">- ${escapeHtml(visualize(d.before))}</span>`);
            if (d.after !== undefined) diffLines.push(`<span class="diff-add">+ ${escapeHtml(visualize(d.after))}</span>`);
            const diffHtml =
              diffLines.length > 0 ? `<pre class="evidence"><code>${diffLines.join("\n")}</code></pre>` : "";
            const hiddenHtml = d.hiddenPayload
              ? `<pre class="evidence"><code>! Hidden/suspicious payload: ${escapeHtml(visualize(d.hiddenPayload))}</code></pre>`
              : "";
            return `
      <article class="finding-card sev-border-${d.severity}">
        <div class="finding-head">
          ${severityBadge(d.severity)}
          <h3>${escapeHtml(visualize(d.title))}</h3>
        </div>
        <div class="finding-meta">
          <code class="source-path">${escapeHtml(visualize(d.source))}</code>
          <span class="rule-id">${escapeHtml(d.kind)}</span>
          <span class="meta-pill">${escapeHtml(visualize(d.subject))}</span>
        </div>
        <p class="finding-detail">${escapeHtml(visualize(d.detail))}</p>
        ${diffHtml}
        ${hiddenHtml}
      </article>`;
          })
          .join("\n")}</div>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">
  <title>CanaryWire Verify Report (${escapeHtml(statusLabel)})</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #090d16; --surface: #111827; --surface-2: #0f172a; --border: #1f2937;
      --text: #e5e7eb; --muted: #94a3b8;
      --critical: #ef4444; --high: #f97316; --medium: #eab308; --low: #38bdf8; --info: #94a3b8;
      --green: #22c55e; --cyan: #22d3ee;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 32px 20px 56px; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.5; }
    .container { max-width: 1020px; margin: 0 auto; }
    .topbar { display: flex; justify-content: space-between; align-items: flex-end; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px; }
    .brand-title { margin: 0; font-size: 1.7rem; letter-spacing: 0.08em; }
    .brand-title span { color: var(--cyan); }
    .brand-sub { margin: 4px 0 0; color: var(--muted); font-size: 0.92rem; }
    .meta-bar { display: flex; flex-wrap: wrap; gap: 8px; }
    .meta-pill { display: inline-block; padding: 3px 9px; border-radius: 999px; font-family: var(--mono); font-size: 0.76rem; color: var(--muted); background: var(--surface-2); border: 1px solid var(--border); }
    .summary-grid { display: grid; grid-template-columns: 2fr repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    @media (max-width: 780px) { .summary-grid { grid-template-columns: repeat(2, 1fr); } }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .score-card { display: flex; align-items: center; gap: 16px; }
    .verdict-pill { padding: 8px 14px; border-radius: 8px; font-family: var(--mono); font-weight: 800; font-size: 0.95rem; letter-spacing: 0.04em; }
    .grade-a { background: rgba(34,197,94,0.14); color: var(--green); border: 1px solid rgba(34,197,94,0.4); }
    .grade-d { background: rgba(239,68,68,0.14); color: var(--critical); border: 1px solid rgba(239,68,68,0.45); }
    .stat-card { text-align: center; }
    .stat-num { font-family: var(--mono); font-size: 1.6rem; font-weight: 700; }
    .stat-label { font-size: 0.78rem; color: var(--muted); margin-top: 2px; }
    .stat-card.critical .stat-num { color: var(--critical); }
    .stat-card.high .stat-num { color: var(--high); }
    .stat-card.medium .stat-num { color: var(--medium); }
    .stat-card.low .stat-num { color: var(--low); }
    .panel { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-bottom: 20px; }
    .panel h2 { margin: 0 0 12px; font-size: 1.05rem; }
    .findings-list { display: flex; flex-direction: column; gap: 12px; }
    .finding-card { background: var(--surface-2); border: 1px solid var(--border); border-left: 4px solid var(--info); border-radius: 8px; padding: 14px 16px; }
    .sev-border-critical { border-left-color: var(--critical); }
    .sev-border-high { border-left-color: var(--high); }
    .sev-border-medium { border-left-color: var(--medium); }
    .sev-border-low { border-left-color: var(--low); }
    .finding-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .finding-head h3 { margin: 0; font-size: 0.96rem; }
    .finding-meta { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
    .source-path { font-family: var(--mono); font-size: 0.78rem; color: var(--text); }
    .rule-id { font-family: var(--mono); font-size: 0.76rem; color: var(--cyan); }
    .finding-detail { margin: 8px 0 0; color: var(--muted); font-size: 0.88rem; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; }
    .sev-critical { background: rgba(239,68,68,0.18); color: #fca5a5; }
    .sev-high { background: rgba(249,115,22,0.18); color: #fdba74; }
    .sev-medium { background: rgba(234,179,8,0.18); color: #fde047; }
    .sev-low { background: rgba(56,189,248,0.18); color: #7dd3fc; }
    .sev-info { background: rgba(148,163,184,0.18); color: #cbd5e1; }
    .clean-banner { background: rgba(34,197,94,0.1); border: 1px solid rgba(34,197,94,0.35); border-radius: 8px; padding: 14px 16px; color: #bbf7d0; }
    .evidence { margin: 8px 0 0; padding: 10px 12px; background: #050811; border: 1px solid var(--border); border-radius: 6px; font-family: var(--mono); font-size: 0.8rem; white-space: pre-wrap; word-break: break-word; }
    .diff-del { color: #fca5a5; }
    .diff-add { color: #86efac; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div class="brand">
        <h1 class="brand-title">CANARY<span>WIRE</span> VERIFY</h1>
        <p class="brand-sub">RFC 8785 Integrity &amp; Rug-Pull Gate Report</p>
      </div>
      <div class="meta-bar">
        <span class="meta-pill">v${escapeHtml(report.version)}</span>
        <span class="meta-pill">${report.live ? "live probe" : "static"}</span>
        <span class="meta-pill">${report.durationMs} ms</span>
        <span class="meta-pill">${escapeHtml(report.generatedAt)}</span>
      </div>
    </header>

    <section class="summary-grid" aria-label="Verify Summary">
      <div class="card score-card">
        <div class="verdict-pill ${statusTone}">${escapeHtml(statusLabel)}</div>
      </div>
      <div class="card stat-card critical"><div class="stat-num">${c.critical}</div><div class="stat-label">Critical</div></div>
      <div class="card stat-card high"><div class="stat-num">${c.high}</div><div class="stat-label">High</div></div>
      <div class="card stat-card medium"><div class="stat-num">${c.medium}</div><div class="stat-label">Medium</div></div>
      <div class="card stat-card low"><div class="stat-num">${c.low}</div><div class="stat-label">Low</div></div>
    </section>

    <section class="panel">
      <h2>Verification Scope</h2>
      <div class="finding-meta">
        <span class="meta-pill">Lockfile: ${escapeHtml(visualize(report.lockfilePath))}</span>
        <span class="meta-pill">Servers: ${report.counts.checkedServers}</span>
        <span class="meta-pill">Live Tools: ${report.counts.checkedTools}</span>
        <span class="meta-pill">Files: ${report.counts.checkedFiles}</span>
      </div>
    </section>

    <section class="panel">
      <h2>Drifts (${report.drifts.length})</h2>
      ${driftsHtml}
    </section>

    <footer>
      100% local &middot; Zero telemetry &middot; Zero external dependencies &middot; CanaryWire v${escapeHtml(report.version)}
    </footer>
  </div>
</body>
</html>`;
}

/**
 * Render a standalone, zero-dependency dark-theme HTML report for `canarywire scan --wall-of-shame`.
 * Uses a strict Content-Security-Policy and escapes all untrusted git commit metadata and findings.
 */
export function renderWallOfShameHtmlReport(report: WallOfShameReport): string {
  const c = report.severityCounts;
  const maxRuleCount = Math.max(1, ...report.topRules.map((r) => r.commits));
  const statusLabel = report.blockedCommits > 0 ? "WOULD BLOCK" : "CLEAN RECORD";
  const statusTone = report.blockedCommits > 0 ? "tone-fail" : "tone-ok";

  const topRulesHtml =
    report.topRules.length > 0
      ? report.topRules
          .map((r) => {
            const pct = Math.max(4, Math.round((r.commits / maxRuleCount) * 100));
            return `
        <div class="rule-bar-row">
          <code class="rule-id">${escapeHtml(r.ruleId)}</code>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
          <span class="bar-count">${r.commits} commit${r.commits === 1 ? "" : "s"}</span>
        </div>`;
          })
          .join("")
      : `<div class="clean-banner"><strong>Clean record.</strong> No rules triggered across ${report.commitsScanned} scanned commit(s).</div>`;

  const commitsHtml =
    report.commits.length > 0
      ? report.commits
          .map((entry) => {
            const rulesTags = entry.ruleIds
              .map((rid) => `<span class="meta-pill">${escapeHtml(rid)}</span>`)
              .join(" ");
            const findingLines = entry.findings
              .map((f) => {
                const ev = f.evidence
                  ? `<pre class="evidence"><code>${escapeHtml(visualize(f.evidence))}</code></pre>`
                  : "";
                return `
          <div class="sub-finding">
            ${severityBadge(f.severity)}
            <strong>${escapeHtml(visualize(f.title))}</strong>
            <code class="source-path">${escapeHtml(visualize(f.source))}${f.line ? `:${f.line}` : ""}</code>
            ${ev}
          </div>`;
              })
              .join("");
            const actionBadge = entry.wouldBlock
              ? `<span class="badge sev-critical">WOULD BLOCK</span>`
              : `<span class="badge sev-info">WARN</span>`;
            return `
      <article class="finding-card sev-border-${entry.worstSeverity}">
        <div class="finding-head">
          ${actionBadge}
          ${severityBadge(entry.worstSeverity)}
          <h3>${escapeHtml(visualize(entry.subject))}</h3>
        </div>
        <div class="finding-meta">
          <code class="source-path">${escapeHtml(entry.hash)}</code>
          <span class="meta-pill">${escapeHtml(entry.date)}</span>
          <span class="meta-pill">${escapeHtml(visualize(entry.author))}</span>
          ${rulesTags}
        </div>
        <div class="sub-findings">${findingLines}</div>
      </article>`;
          })
          .join("")
      : `<div class="clean-banner"><strong>0 / ${report.commitsScanned} commits would be blocked.</strong> Your Git history passed cleanly at threshold <code>${escapeHtml(report.blockThreshold)}</code>.</div>`;

  const filterChips = [
    `<span class="meta-pill">Ref: ${escapeHtml(visualize(report.ref))}</span>`,
    `<span class="meta-pill">Threshold: ${escapeHtml(report.blockThreshold)}</span>`,
    `<span class="meta-pill">Scanned: ${report.commitsScanned} / limit ${report.limit}</span>`,
    ...(report.skippedFiles > 0 ? [`<span class="meta-pill">Skipped: ${report.skippedFiles} large/binary</span>`] : []),
    ...(report.author ? [`<span class="meta-pill">Author: ${escapeHtml(visualize(report.author))}</span>`] : []),
    ...(report.since ? [`<span class="meta-pill">Since: ${escapeHtml(visualize(report.since))}</span>`] : []),
  ].join(" ");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';" />
  <title>CanaryWire Wall of Shame — ${report.blockedCommits}/${report.commitsScanned} Commits</title>
  <style>
    :root { --bg: #070b14; --panel: #0e1424; --border: #1e293b; --text: #e2e8f0; --muted: #94a3b8; --cyan: #38bdf8; --amber: #f59e0b; --green: #22c55e; --red: #ef4444; --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    * { box-sizing: border-box; }
    body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.5; }
    .container { max-width: 1080px; margin: 0 auto; padding: 32px 20px 56px; }
    .topbar { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; border-bottom: 1px solid var(--border); padding-bottom: 18px; }
    .brand-title { margin: 0; font-size: 1.5rem; letter-spacing: 0.04em; }
    .brand-title span { color: var(--amber); }
    .brand-sub { margin: 4px 0 0; color: var(--muted); font-size: 0.9rem; }
    .meta-bar { display: flex; gap: 8px; flex-wrap: wrap; }
    .meta-pill { display: inline-block; padding: 3px 9px; border-radius: 999px; background: #162036; border: 1px solid var(--border); font-size: 0.76rem; color: var(--muted); font-family: var(--mono); }
    .summary-grid { display: grid; grid-template-columns: 1.6fr repeat(4, 1fr); gap: 12px; margin: 22px 0; }
    @media (max-width: 800px) { .summary-grid { grid-template-columns: 1fr 1fr; } }
    .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .score-card { display: flex; flex-direction: column; justify-content: center; gap: 6px; }
    .verdict-pill { display: inline-block; align-self: flex-start; padding: 5px 12px; border-radius: 6px; font-weight: 700; font-family: var(--mono); font-size: 0.85rem; }
    .tone-ok { background: rgba(34,197,94,0.15); color: #86efac; border: 1px solid rgba(34,197,94,0.4); }
    .tone-fail { background: rgba(239,68,68,0.15); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }
    .big-ratio { font-size: 1.55rem; font-weight: 800; font-family: var(--mono); }
    .stat-card { text-align: center; display: flex; flex-direction: column; justify-content: center; }
    .stat-num { font-size: 1.8rem; font-weight: 800; font-family: var(--mono); }
    .stat-label { font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
    .stat-card.critical .stat-num { color: #fca5a5; }
    .stat-card.high .stat-num { color: #fdba74; }
    .stat-card.medium .stat-num { color: #fde047; }
    .stat-card.low .stat-num { color: #7dd3fc; }
    .panel { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 20px; margin-top: 18px; }
    .panel h2 { margin: 0 0 14px; font-size: 1rem; letter-spacing: 0.03em; }
    .rule-bar-row { display: grid; grid-template-columns: 260px 1fr 90px; gap: 12px; align-items: center; margin-bottom: 10px; }
    @media (max-width: 700px) { .rule-bar-row { grid-template-columns: 1fr; gap: 4px; } }
    .bar-track { height: 10px; background: #050811; border-radius: 999px; overflow: hidden; border: 1px solid var(--border); }
    .bar-fill { height: 100%; background: linear-gradient(90deg, #f59e0b, #ef4444); border-radius: 999px; }
    .bar-count { text-align: right; font-family: var(--mono); font-size: 0.8rem; color: var(--muted); }
    .finding-card { background: #090e1c; border: 1px solid var(--border); border-left-width: 4px; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
    .sev-border-critical { border-left-color: #ef4444; }
    .sev-border-high { border-left-color: #f97316; }
    .sev-border-medium { border-left-color: #eab308; }
    .sev-border-low { border-left-color: #38bdf8; }
    .sev-border-info { border-left-color: #64748b; }
    .finding-head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
    .finding-head h3 { margin: 0; font-size: 0.98rem; }
    .finding-meta { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
    .source-path { font-family: var(--mono); font-size: 0.78rem; color: var(--text); }
    .rule-id { font-family: var(--mono); font-size: 0.78rem; color: var(--cyan); }
    .sub-findings { margin-top: 10px; display: flex; flex-direction: column; gap: 8px; }
    .sub-finding { padding: 8px 10px; background: rgba(14,20,36,0.7); border: 1px solid var(--border); border-radius: 6px; font-size: 0.86rem; display: flex; flex-direction: column; gap: 4px; }
    .badge { display: inline-block; align-self: flex-start; padding: 2px 8px; border-radius: 4px; font-family: var(--mono); font-size: 0.72rem; font-weight: 700; }
    .sev-critical { background: rgba(239,68,68,0.18); color: #fca5a5; }
    .sev-high { background: rgba(249,115,22,0.18); color: #fdba74; }
    .sev-medium { background: rgba(234,179,8,0.18); color: #fde047; }
    .sev-low { background: rgba(56,189,248,0.18); color: #7dd3fc; }
    .sev-info { background: rgba(148,163,184,0.18); color: #cbd5e1; }
    .clean-banner { background: rgba(34,197,94,0.1); border: 1px solid rgba(34,197,94,0.35); border-radius: 8px; padding: 14px 16px; color: #bbf7d0; }
    .evidence { margin: 4px 0 0; padding: 8px 10px; background: #050811; border: 1px solid var(--border); border-radius: 6px; font-family: var(--mono); font-size: 0.78rem; white-space: pre-wrap; word-break: break-word; }
    footer { text-align: center; color: var(--muted); font-size: 0.8rem; margin-top: 28px; }
  </style>
</head>
<body>
  <div class="container">
    <header class="topbar">
      <div class="brand">
        <h1 class="brand-title">CANARY<span>WIRE</span> WALL OF SHAME</h1>
        <p class="brand-sub">Git History Dry-Run Audit &middot; Zero commits were harmed</p>
      </div>
      <div class="meta-bar">
        <span class="meta-pill">v${escapeHtml(report.version)}</span>
        <span class="meta-pill">${escapeHtml(report.generatedAt)}</span>
      </div>
    </header>

    <section class="summary-grid" aria-label="Wall of Shame Summary">
      <div class="card score-card">
        <div class="verdict-pill ${statusTone}">${escapeHtml(statusLabel)}</div>
        <div class="big-ratio">${report.blockedCommits} / ${report.commitsScanned} <span style="font-size:0.95rem;color:var(--muted)">(${report.blockedPercent.toFixed(1)}%)</span></div>
      </div>
      <div class="card stat-card critical"><div class="stat-num">${c.critical}</div><div class="stat-label">Critical</div></div>
      <div class="card stat-card high"><div class="stat-num">${c.high}</div><div class="stat-label">High</div></div>
      <div class="card stat-card medium"><div class="stat-num">${c.medium}</div><div class="stat-label">Medium</div></div>
      <div class="card stat-card low"><div class="stat-num">${c.low}</div><div class="stat-label">Low</div></div>
    </section>

    <section class="panel">
      <h2>Scan Scope</h2>
      <div class="finding-meta">${filterChips}</div>
    </section>

    <section class="panel">
      <h2>Top Triggered Rules (by Commits)</h2>
      ${topRulesHtml}
    </section>

    <section class="panel">
      <h2>Flagged Commits (${report.commits.length})</h2>
      ${commitsHtml}
    </section>

    <footer>
      100% local &middot; Zero telemetry &middot; Idea sparked by @jonlange_ &middot; CanaryWire v${escapeHtml(report.version)}
    </footer>
  </div>
</body>
</html>`;
}
