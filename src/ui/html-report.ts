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
