export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Finding {
  /** Stable rule identifier, e.g. `hidden-unicode-tag`. */
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  /** File (display path) the finding was raised against. */
  source: string;
  /** AI client the file belongs to (Cursor, Claude Code, ...). */
  client: string;
  /** Server name / skill name / field, when applicable. */
  subject?: string;
  line?: number;
  column?: number;
  /** Safe-to-print evidence (invisible chars visualised, secrets masked). */
  evidence?: string;
  /** Deterministic line-independent fingerprint for baselines & suppressions. */
  fingerprint?: string;
}

export interface SuppressedFinding {
  finding: Finding;
  fingerprint: string;
  via: "config" | "baseline";
  reason?: string;
}

/** One MCP server entry discovered in a client config. */
export interface ServerEntry {
  client: string;
  name: string;
  sourceFile: string;
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
}

export type TextFileKind = "rules" | "skill" | "other";

/** A rules / skill / instruction file that an agent will read as context. */
export interface TextFileEntry {
  client: string;
  kind: TextFileKind;
  path: string;
}

export interface ConfigFileEntry {
  client: string;
  path: string;
}

export interface DiscoveryResult {
  servers: ServerEntry[];
  files: TextFileEntry[];
  configs: ConfigFileEntry[];
  errors: { path: string; message: string }[];
}

export interface ScanReport {
  tool: "canarywire";
  version: string;
  generatedAt: string;
  platform: string;
  mode: "machine" | "target" | "demo";
  clients: { name: string; servers: number; files: number }[];
  counts: { servers: number; files: number; configs: number };
  findings: Finding[];
  severityCounts: Record<Severity, number>;
  score: number;
  grade: string;
  errors: { path: string; message: string }[];
  suppressedCount?: number;
  suppressed?: SuppressedFinding[];
  configPath?: string;
  baselinePath?: string;
}
