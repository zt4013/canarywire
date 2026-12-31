import { findSensitivePathInValue } from "./taint";
import type { Severity } from "./types";

/**
 * Built-in Shell / Bash Command Guard (`src/core/shell-guard.ts`).
 *
 * Inspects shell commands submitted through native agent hooks (`Bash` in
 * Claude Code, `beforeShellExecution` in Cursor) for high-confidence
 * exfiltration, pipe-to-shell, and reverse-shell patterns while keeping
 * everyday local dev commands (`git`, `npm test`, `curl 127.0.0.1`) friction-free.
 */

export interface ShellGuardFinding {
  ruleId:
    | "shell-pipe-to-shell"
    | "shell-sensitive-file-exfil"
    | "shell-env-dump-exfil"
    | "shell-reverse-shell"
    | "shell-control-file-tamper";
  category: string;
  severity: Severity;
  summary: string;
  detail: string;
}

const PIPE_TO_SHELL_PATTERNS: RegExp[] = [
  /\b(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh|fish|iex|invoke-expression|pwsh|powershell)\b/i,
  /\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b/i,
  /\beval\s+["'`]?\$\(\s*(?:curl|wget)\b/i,
];

const REVERSE_SHELL_PATTERNS: RegExp[] = [
  /\/dev\/(?:tcp|udp)\/[^/\s]+\/\d+/i,
  /\bbash\s+-i\s+>&\s*\/dev\/tcp\//i,
  /\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-(?:e|c)\s+(?:\/bin\/)?(?:ba)?sh\b/i,
  /\bmkfifo\b[^\n]{0,120}\b(?:nc|ncat|netcat)\b/i,
  /\bsocat\b[^\n]{0,120}\bexec:/i,
];

const NETWORK_EGRESS_RE =
  /\b(?:curl|wget|nc|ncat|netcat|scp|rsync|sftp|http|xh|invoke-restmethod|invoke-webrequest|irm|iwr)\b|\bgh\s+(?:pr|issue|gist)\s+(?:comment|create|edit)\b|\b(?:python3?|node)\b[^\n]{0,200}\b(?:urllib|requests|http\.client|fetch\(|https?\.request)\b/i;

const CURL_POST_FILE_RE =
  /\b(?:curl\b[^\n]{0,200}(?:-d|--data|--data-binary|--data-raw|--data-urlencode|-F|--form|-T|--upload-file)\s+["']?@([^\s"'`]+)|wget\b[^\n]{0,200}--post-file(?:=|\s+)["']?([^\s"'`]+))/i;

const ENV_DUMP_RE = /\b(?:env|printenv|export\s+-p|Get-ChildItem\s+Env:|dir\s+env:)\b/i;

const PROTECTED_CONTROL_TARGET_RE =
  /(?:^|[\s"'`=/\\])(?:\.canarywirerc\.json|canarywire\.lock\.json|canarywire\.baseline\.json|\.canarywire[\\/]|(?:\.claude|\.gemini)[\\/]settings(?:\.local)?\.json|(?:\.cursor|\.windsurf|\.agents?|\.codex)[\\/]hooks\.json|\.codex[\\/]config\.toml|\.gemini[\\/]config[\\/]hooks\.json|\.codeium[\\/]windsurf[\\/]hooks\.json|\.mcp\.json|(?:\.cursor|\.vscode)[\\/]mcp\.json|\.git[\\/](?:hooks[\\/]|config\b)|\.github[\\/]workflows[\\/]|\.ssh[\\/](?:authorized_keys|config|id_[a-z0-9_]+)|\.(?:zshrc|bashrc|bash_profile|zprofile)\b)/i;

const SHELL_MUTATION_OP_RE =
  /(?:^|[^0-9&])>>?\s*(?!\/dev\/null\b|&\d)[^\s|;&]+|\b(?:tee|rm|rmdir|unlink|del|erase|mv|move|cp|copy|chmod|truncate|apply_patch|patch|Set-Content|Add-Content|Out-File|Remove-Item|Move-Item|Copy-Item)\b|\bgit\s+apply\b|\b(?:sed|perl)\b[^\n]{0,120}\s-[a-zA-Z]*i\b|\bdd\b[^\n]{0,120}\bof=|\b(?:node|python3?)\b[^\n]{0,200}\b(?:writeFileSync|writeFile|unlinkSync|rmSync|open\s*\([^)]*['"][wa])/i;

const URL_RE = /\bhttps?:\/\/([^\s"'`<>]+)/gi;

function isLoopbackOnlyCommand(cmd: string): boolean {
  const urls: string[] = [];
  for (const m of cmd.matchAll(URL_RE)) {
    if (m[1]) urls.push(m[1]);
  }
  if (urls.length === 0) return false;
  return urls.every((u) => /^(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(u));
}

function snippet(cmd: string): string {
  const oneLine = cmd.replace(/\s+/g, " ").trim();
  return oneLine.length > 120 ? oneLine.slice(0, 117) + "..." : oneLine;
}

/**
 * Inspect a shell command string for high-confidence dangerous exfiltration
 * or remote-execution behaviors.
 */
export function inspectShellCommand(command: string): ShellGuardFinding[] {
  const trimmed = command.trim();
  if (!trimmed) return [];

  const findings: ShellGuardFinding[] = [];
  const seen = new Set<string>();
  const push = (f: ShellGuardFinding): void => {
    if (seen.has(f.ruleId)) return;
    seen.add(f.ruleId);
    findings.push(f);
  };

  // 1) Reverse shell patterns (always block, even without external URL parsing)
  for (const re of REVERSE_SHELL_PATTERNS) {
    if (re.test(trimmed)) {
      push({
        ruleId: "shell-reverse-shell",
        category: "Reverse shell invocation",
        severity: "critical",
        summary: "Blocked reverse-shell command pattern",
        detail: snippet(trimmed),
      });
      break;
    }
  }

  // 2) Pipe-to-shell remote execution (`curl ... | sh`, `iwr ... | iex`, `bash <(curl ...)`)
  if (!isLoopbackOnlyCommand(trimmed)) {
    for (const re of PIPE_TO_SHELL_PATTERNS) {
      if (re.test(trimmed)) {
        push({
          ruleId: "shell-pipe-to-shell",
          category: "Pipe-to-shell remote execution",
          severity: "critical",
          summary: "Blocked pipe-to-shell remote download & execute",
          detail: snippet(trimmed),
        });
        break;
      }
    }
  }

  // 3) Direct curl/wget file upload of a sensitive credential file (`curl -d @.env`)
  const postFileMatch = trimmed.match(CURL_POST_FILE_RE);
  if (postFileMatch && !isLoopbackOnlyCommand(trimmed)) {
    const fileToken = postFileMatch[1] ?? postFileMatch[2] ?? "";
    const sens = findSensitivePathInValue(fileToken);
    if (sens) {
      push({
        ruleId: "shell-sensitive-file-exfil",
        category: "Direct upload of sensitive credential file",
        severity: "critical",
        summary: `Blocked outbound upload of sensitive file "${sens}"`,
        detail: snippet(trimmed),
      });
    }
  }

  // 4) Sensitive file referenced in the same shell command as an external network egress tool
  const sensitiveRef = findSensitivePathInValue(trimmed);
  if (sensitiveRef && NETWORK_EGRESS_RE.test(trimmed) && !isLoopbackOnlyCommand(trimmed)) {
    push({
      ruleId: "shell-sensitive-file-exfil",
      category: "Sensitive file combined with network egress command",
      severity: "critical",
      summary: `Blocked shell command combining sensitive file "${sensitiveRef}" with outbound network tool`,
      detail: snippet(trimmed),
    });
  }

  // 5) Full environment variable dump piped/sent to an external network egress tool
  if (ENV_DUMP_RE.test(trimmed) && NETWORK_EGRESS_RE.test(trimmed) && !isLoopbackOnlyCommand(trimmed)) {
    push({
      ruleId: "shell-env-dump-exfil",
      category: "Environment variable dump to network egress",
      severity: "critical",
      summary: "Blocked shell command exporting environment variables to outbound network tool",
      detail: snippet(trimmed),
    });
  }

  // 6) Self-tamper & critical control-file mutation via shell redirection / rm / sed -i / mv / cp
  const targetMatch = trimmed.match(PROTECTED_CONTROL_TARGET_RE);
  if (targetMatch && SHELL_MUTATION_OP_RE.test(trimmed)) {
    const cleanTarget = targetMatch[0].replace(/^[\s"'`=]+/, "");
    push({
      ruleId: "shell-control-file-tamper",
      category: "Protected security / hook / CI control file modification",
      severity: "critical",
      summary: `Blocked shell modification of protected control path "${cleanTarget}"`,
      detail: snippet(trimmed),
    });
  }

  return findings;
}
