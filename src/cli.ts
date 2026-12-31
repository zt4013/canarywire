#!/usr/bin/env node
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { runInternalDemoFixture } from "./demo-fixture-runner";
import { runDaemon } from "./commands/daemon";
import { runHook } from "./commands/hook";
import { runDoctor, runInit, runUnwrap } from "./commands/init";
import type { WrapLauncher } from "./commands/init";
import { runLock } from "./commands/lock";
import { runProxy } from "./commands/proxy";
import { HOOK_CONCRETE_CLIENTS } from "./core/hook-adapter";
import type { HookClientKind, HookConcreteClient } from "./core/hook-adapter";
import { probeLocalJudgeEndpoints } from "./core/intent-judge";
import type { JudgeProbeSummary } from "./core/intent-judge";
import { packageVersion, resolveScanBaseDir, runScan } from "./commands/scan";
import { runService } from "./commands/service";
import type { ServiceAction } from "./commands/service";
import { runTrap } from "./commands/trap";
import { runVerify } from "./commands/verify";
import { runWallOfShame } from "./commands/wall-of-shame";
import { runWrap } from "./commands/wrap";
import type { DlpAction, DlpCustomPattern } from "./core/dlp";
import {
  buildBaseline,
  DEFAULT_BASELINE_FILENAME,
  discoverConfigPath,
  loadConfigFile,
  writeBaselineFile,
} from "./core/policy";
import { parseRouteFlag } from "./core/routes";
import type { ProxyRouteRecord } from "./core/routes";
import type { Severity } from "./core/types";
import { SEVERITY_ORDER } from "./core/types";
import type { OsSandboxMode } from "./sandbox/os-sandbox";
import type { WrapMode } from "./sandbox/stdio-firewall";
import { createAlertWebhookDispatcher } from "./sandbox/webhook";
import type { WebhookEndpointSpec, WebhookFormat } from "./sandbox/webhook";
import { createDemoHome, removeDemoHome } from "./demo";
import {
  renderHtmlReport,
  renderTrapHtmlReport,
  renderVerifyHtmlReport,
  renderWallOfShameHtmlReport,
} from "./ui/html-report";
import { renderSarifReport, renderTrapSarifReport, renderVerifySarifReport } from "./ui/sarif-report";
import {
  renderDoctorReport,
  renderInitReport,
  renderJson,
  renderLockReport,
  renderReport,
  renderServiceReport,
  renderTrapReport,
  renderUnwrapReport,
  renderVerifyReport,
  renderWallOfShameReport,
  shouldUseAscii,
  shouldUseColor,
} from "./ui/renderer";

const HELP = `canarywire ${packageVersion()}: Little Snitch for AI agents

USAGE
  canarywire scan [path] [options]        Audit AI clients, MCP servers, skills and rules
  canarywire trap [--demo | -- <cmd...>]  Run an MCP server/script inside the canary egress sandbox
  canarywire wrap [options] -- <cmd...>   Transparent stdio MCP runtime firewall & egress guard
  canarywire proxy [options] <url>        Local Streamable HTTP / SSE MCP reverse proxy firewall
  canarywire hook [options]               Native AI agent hook guard (Claude / Cursor / Gemini / Windsurf / Antigravity / Codex)
  canarywire daemon [options]             Local control plane & live Web Dashboard (--mode prompt)
  canarywire service <install|uninstall|status>  Zero-sudo user-space autostart for canarywire daemon
  canarywire lock [path] [options]        Pin config/skill SHA-256 & live MCP tool schemas (RFC 8785)
  canarywire verify [path] [options]      Verify against canarywire.lock.json (exit 2 on drift)
  canarywire init [path] [options]        One-command setup: wrap MCP configs + install Git pre-commit hook
  canarywire unwrap [path] [options]      Restore wrapped MCP configs & remove CanaryWire Git hook
  canarywire doctor [options]             Inspect runtime, wrapped MCP coverage, lockfile & hook health

SCAN OPTIONS
  [path]                 Scan only this file or directory
  --demo                 Run against a synthetic test environment (touches nothing on your machine)
  --json                 Machine-readable JSON report
  --sarif                SARIF 2.1.0 JSON for GitHub Code Scanning (stdout, or pass -o <file>)
  --html                 Standalone dark-theme HTML report (stdout, or pass -o <file>)
  -o, --out <file>       Write scan report (--html, --sarif, --json, or text) to a file (status line on stderr)
  --all                  Show every finding (default: top 15)
  --fail-on <sev>        Exit with code 2 if a finding of this severity or worse exists
                         (critical | high | medium | low)
  -c, --config <file>    Path to .canarywirerc.json suppression policy file
  --no-config            Ignore auto-discovered .canarywirerc.json
  --no-gitignore         Scan files/directories even when matched by .gitignore
  -b, --baseline <file>  Suppress historical findings matching a baseline JSON file
  --update-baseline      Write/update the baseline file from current active findings
  --no-redact            Show full paths instead of ~
  --wall-of-shame        Dry-run audit of git commit history (how many commits would be blocked)
  --limit <n>            Max git commits to scan with --wall-of-shame (default: 200)
  --since <expr>         Filter git commits by date expression (e.g. 30d, 2026-01-01)
  --author <pattern>     Filter git commits by author name or email
  --branch <ref>         Git ref/branch to scan with --wall-of-shame (default: HEAD)

TRAP OPTIONS
  --demo                 Run the built-in synthetic QA MCP fixture inside the sandbox
  --probe-tools          Synthesize dummy schema args and invoke tools/call inside the sandbox
  --timeout <ms>         Handshake timeout in ms (default: 4000)
  --settle <ms>          Post-handshake observation window in ms (default: 250)
  --allow-domain <host>  Allowlisted outbound domain (repeatable or comma-separated)
  --os-sandbox <mode>    OS-level process isolation: off | auto | strict (default: off)
  --isolate              Shorthand for \`--os-sandbox auto\` (Seatbelt / Bubblewrap / Win32 Job)
  --json                 Machine-readable JSON report
  --sarif                SARIF 2.1.0 JSON for GitHub Code Scanning (stdout, or pass -o <file>)
  --html                 Standalone dark-theme HTML forensic report (stdout, or pass -o <file>)
  -o, --out <file>       Write trap report (--html, --sarif, --json, or text) to a file (status line on stderr)
  --fail-on <sev>        Exit with code 2 if any timeline item meets/exceeds severity

WRAP OPTIONS
  --allow-domain <host>  Allowlisted outbound domain (repeatable or comma-separated; default: offline)
  --allow-tool <glob>    Allowlist MCP tool names (repeatable or comma-separated)
  --deny-tool <glob>     Block specific MCP tool names (repeatable or comma-separated)
  -f, --lockfile <file>  Enforce RFC 8785 tool schema baseline from canarywire.lock.json
  --server <key>         Server key inside lockfile (e.g. "Cursor:github")
  --mode <mode>          Enforcement mode: block | sanitize | audit | prompt (default: block)
  --dlp <action>         Outbound tool-arg DLP: block | redact | audit | off (inherits --mode)
  --dlp-pattern <n=re>   Custom DLP regex rule (repeatable, format: name=regex)
  --no-taint             Disable cross-tool session taint tracking (enabled by default)
  --no-path-guard        Disable built-in Self-Tamper & protected control-file write guard
  --no-network-guard     Disable egress proxy/shims (run stdio JSON-RPC firewall only)
  -c, --config <file>    Path to .canarywirerc.json runtime capability & webhook policy
  --no-config            Ignore auto-discovered .canarywirerc.json
  --daemon <url>         Explicit canarywire daemon URL (auto-discovers ~/.canarywire/daemon.json)
  --daemon-token <tok>   Explicit canarywire daemon bearer token override
  --prompt-timeout <ms>  Interactive approval timeout in --mode prompt (default: 30000, fail-closed)
  --os-sandbox <mode>    OS-level process isolation: off | auto | strict (default: off)
  --isolate              Shorthand for \`--os-sandbox auto\` (Seatbelt / Bubblewrap / Win32 Job)
  --webhook <https-url>  Opt-in redacted alert webhook URL (repeatable; zero telemetry if omitted)
  --webhook-format <f>   Webhook payload format: auto | slack | discord | feishu | generic
  --webhook-secret-env <V>  Env var holding HMAC-SHA256 signing secret for X-CanaryWire-Signature
  --webhook-secret <sec> Direct HMAC-SHA256 webhook secret (prefer --webhook-secret-env)
  --audit-log <file>     Append structured NDJSON runtime security events to a file
  --quiet                Suppress stderr alert banners (keep --audit-log if set)

PROXY OPTIONS
  <url> | --upstream <u> Remote MCP server URL (Streamable HTTP or Legacy HTTP+SSE)
  --port <n>             Local listen port (default: 8787)
  --host <addr>          Local bind address (default: 127.0.0.1)
  --header <K: V>        Static upstream HTTP header, e.g. "Authorization: Bearer ..." (repeatable)
  --timeout <ms>         Upstream request timeout in ms (default: 30000)
  --allow-tool <glob>    Allowlist MCP tool names (repeatable or comma-separated)
  --deny-tool <glob>     Block specific MCP tool names (repeatable or comma-separated)
  -f, --lockfile <file>  Enforce RFC 8785 tool schema baseline from canarywire.lock.json
  --server <key>         Server key inside lockfile (e.g. "Cursor:remote-mcp")
  --mode <mode>          Enforcement mode: block | sanitize | audit | prompt (default: block)
  --dlp <action>         Outbound tool-arg DLP: block | redact | audit | off (inherits --mode)
  --dlp-pattern <n=re>   Custom DLP regex rule (repeatable, format: name=regex)
  --no-taint             Disable cross-tool session taint tracking (enabled by default)
  --no-path-guard        Disable built-in Self-Tamper & protected control-file write guard
  -c, --config <file>    Path to .canarywirerc.json runtime capability & webhook policy
  --no-config            Ignore auto-discovered .canarywirerc.json
  --daemon <url>         Explicit canarywire daemon URL (auto-discovers ~/.canarywire/daemon.json)
  --daemon-token <tok>   Explicit canarywire daemon bearer token override
  --prompt-timeout <ms>  Interactive approval timeout in --mode prompt (default: 30000, fail-closed)
  --webhook <https-url>  Opt-in redacted alert webhook URL (repeatable; zero telemetry if omitted)
  --webhook-format <f>   Webhook payload format: auto | slack | discord | feishu | generic
  --webhook-secret-env <V>  Env var holding HMAC-SHA256 signing secret for X-CanaryWire-Signature
  --webhook-secret <sec> Direct HMAC-SHA256 webhook secret (prefer --webhook-secret-env)
  --audit-log <file>     Append structured NDJSON runtime security events to a file
  --quiet                Suppress stderr alert banners (keep --audit-log if set)

HOOK OPTIONS
  --client <kind>        Hook dialect: auto | claude | cursor | gemini | windsurf | antigravity | codex
  --mode <mode>          Enforcement mode: block | sanitize | audit | prompt (default: block)
  --dlp <action>         Outbound tool-arg DLP: block | redact | audit | off (inherits --mode)
  --dlp-pattern <n=re>   Custom DLP regex rule (repeatable, format: name=regex)
  --no-taint             Disable cross-tool session taint tracking (enabled by default)
  --no-shell-guard       Disable built-in Bash / shell exfiltration & pipe-to-shell guard
  --no-path-guard        Disable built-in Self-Tamper & protected control-file write guard
  --strict-exit          Return exit code 2 (stderr) on deny instead of JSON permissionDecision
  -c, --config <file>    Path to .canarywirerc.json runtime capability & webhook policy
  --no-config            Ignore auto-discovered .canarywirerc.json
  --webhook <https-url>  Opt-in redacted alert webhook URL (repeatable; zero telemetry if omitted)
  --webhook-format <f>   Webhook payload format: auto | slack | discord | feishu | generic
  --webhook-secret-env <V>  Env var holding HMAC-SHA256 signing secret for X-CanaryWire-Signature
  --webhook-secret <sec> Direct HMAC-SHA256 webhook secret (prefer --webhook-secret-env)
  --daemon <url>         Explicit canarywire daemon URL (auto-discovers ~/.canarywire/daemon.json)
  --daemon-token <tok>   Explicit canarywire daemon bearer token override
  --prompt-timeout <ms>  Interactive approval timeout in --mode prompt (default: 30000, fail-closed)
  --audit-log <file>     Append structured NDJSON runtime security events to a file
  --quiet                Suppress stderr alert banners

DAEMON OPTIONS
  --port <n>             Local dashboard & IPC port (default: 8788)
  --host <addr>          Local bind address (default: 127.0.0.1)
  --route <slug=url>     Mount a remote MCP server at /mcp/<slug> (repeatable)
  --routes-file <file>   Custom routes registry JSON (default: ~/.canarywire/routes.json)
  --mode <mode>          Default mode for --route entries: block | sanitize | audit | prompt
  -c, --config <file>    Path to .canarywirerc.json runtime capability & webhook policy
  --no-config            Ignore auto-discovered .canarywirerc.json
  --webhook <https-url>  Opt-in redacted alert webhook URL (repeatable; zero telemetry if omitted)
  --webhook-format <f>   Webhook payload format: auto | slack | discord | feishu | generic
  --webhook-secret-env <V>  Env var holding HMAC-SHA256 signing secret for X-CanaryWire-Signature
  --webhook-secret <sec> Direct HMAC-SHA256 webhook secret (prefer --webhook-secret-env)
  --no-notify            Disable native desktop notifications on --mode prompt
  --audit-log <file>     Append all aggregated NDJSON events to a file
  --quiet                Suppress stderr startup/prompt banners

SERVICE OPTIONS
  <install|uninstall|status>  Manage zero-sudo user-space autostart for canarywire daemon
  --port <n>             Daemon port persisted in autostart definition (default: 8788)
  --host <addr>          Daemon bind address persisted in autostart definition (default: 127.0.0.1)
  --routes-file <file>   Custom routes registry JSON passed to daemon
  --audit-log <file>     Append daemon NDJSON audit events to a file
  --webhook <https-url>  Opt-in redacted alert webhook URL passed to daemon (repeatable)
  --webhook-format <f>   Webhook payload format: auto | slack | discord | feishu | generic
  --webhook-secret-env <V>  Env var holding HMAC-SHA256 signing secret for X-CanaryWire-Signature
  --dry-run              Preview autostart definition changes without writing or spawning
  --no-redact            Show unredacted paths in status output
  --json                 Machine-readable JSON status/install report
  -o, --out <file>       Write service report (--json or text) to a file (status line on stderr)

LOCK OPTIONS
  [path]                 Lock a specific skill or project directory
  --live / --no-live     Probe stdio & remote HTTP/SSE MCP servers to lock tools/prompts/resources
  --sign                 Sign canarywire.lock.json with local Ed25519 private key (schemaVersion: 3)
  --key <file>           Ed25519 private key PEM path for \`lock --sign\` (default: ~/.canarywire/signing-key.pem)
  --routes-file <file>   Custom remote MCP routes JSON to include in schemaVersion: 3 lockfile
  -f, --lockfile <file>  Output lockfile path (default: ./canarywire.lock.json)
  -o, --out <file>       Write lock execution report (--json or text) to a file (status line on stderr)
  --timeout <ms>         Live probe handshake timeout in ms (default: 3500)
  --settle <ms>          Live probe settle window in ms (default: 120)
  --allow-domain <host>  Allowlisted outbound domain stored in lockfile
  --fail-on <sev>        Exit with code 2 if probe warnings meet/exceed severity
  --json                 Machine-readable JSON lock summary (stdout, or pass -o <file>)
  --no-redact            Store unredacted paths

VERIFY OPTIONS
  [path]                 Verify a specific skill or project directory
  --live / --no-live     Probe stdio & remote HTTP/SSE MCP servers to verify tools/prompts/resources
  --public-key <file>    Trusted Ed25519 public key PEM path (enforces signature check)
  --require-signature    Fail with exit code 2 if lockfile is unsigned
  --allow-v2             Allow legacy schemaVersion: 2 lockfiles during v3.0.0 migration
  --routes-file <file>   Custom remote MCP routes JSON verified against lockfile
  -f, --lockfile <file>  Lockfile path to verify against (default: ./canarywire.lock.json)
  -o, --out <file>       Write verification report (--sarif, --html, --json, or text) to a file (status line on stderr)
  --timeout <ms>         Live probe handshake timeout in ms (default: 3500)
  --settle <ms>          Live probe settle window in ms (default: 120)
  --json                 Machine-readable JSON report (stdout, or pass -o <file>)
  --sarif                SARIF 2.1.0 JSON report (stdout, or pass -o <file>)
  --html                 Standalone dark-theme HTML report (stdout, or pass -o <file>)
  --no-redact            Compare unredacted paths

INIT OPTIONS
  [path]                 Target project directory or MCP config file (default: current directory)
  --global               Include machine-wide AI client configs (~/.cursor, Claude Desktop, etc.)
  --hooks                Install native agent hooks (\`canarywire hook\`)
  --hook-clients <list>  Target hook clients: claude,cursor,gemini,windsurf,antigravity,codex or \`all\`
  --proxy-remote         Register remote HTTP/SSE MCP servers on daemon \`/mcp/<slug>\`
  --isolate              Include \`--isolate\` OS-sandbox flag in wrapped stdio entries
  --all-guards           Shorthand for \`--hooks --proxy-remote --isolate\`
  --routes-file <file>   Custom daemon routes registry JSON (default: ~/.canarywire/routes.json)
  --hook-only            Only install/update the Git pre-commit hook
  --wrap-only            Only wrap stdio MCP server configs
  --dry-run              Preview planned config/hook changes without writing to disk
  --mode <mode>          Wrap mode: block | sanitize | audit | prompt (default: block)
  --launcher <bin>       Launcher written to MCP configs: canarywire | npx (default: canarywire)
  --with-baseline        Create .canarywirerc.json + initial canarywire.baseline.json
  --update-baseline      Alias for --with-baseline
  --with-judge           Auto-probe local 127.0.0.1 Ollama/llama.cpp and enable intentJudge in .canarywirerc.json
  --migrate              Upgrade existing .canarywirerc.json to policyVersion: 3 (preserves all v2 rules)
  --fail-on <sev>        Severity threshold written to pre-commit hook & .canarywirerc.json (default: high)
  --no-redact            Show full paths instead of ~
  --json                 Machine-readable JSON output
  -o, --out <file>       Write init report (--json or text) to a file (status line on stderr)

UNWRAP OPTIONS
  [path]                 Target project directory or MCP config file (default: current directory)
  --global               Include machine-wide AI client configs (~/.cursor, Claude Desktop, etc.)
  --keep-hook            Keep the Git pre-commit hook intact
  --routes-file <file>   Custom daemon routes registry JSON (default: ~/.canarywire/routes.json)
  --dry-run              Preview planned unwrap changes without writing to disk
  --no-redact            Show full paths instead of ~
  --json                 Machine-readable JSON output
  -o, --out <file>       Write unwrap report (--json or text) to a file (status line on stderr)

DOCTOR OPTIONS
  --routes-file <file>   Custom daemon routes registry JSON (default: ~/.canarywire/routes.json)
  --no-redact            Show full paths instead of ~
  --json                 Machine-readable JSON health report
  -o, --out <file>       Write doctor report (--json or text) to a file (status line on stderr)

COMMON OPTIONS
  --ascii                Plain ASCII box drawing
  --color / --no-color
  -v, --version          Print version
  -h, --help             Show help (pass \`canarywire <command> --help\` for command-specific options & examples)

100% local. No telemetry. Zero outbound packets in default trap mode.`;

const FAIL_LEVELS = new Set(["critical", "high", "medium", "low"]);
const DLP_ACTIONS = new Set(["block", "redact", "audit", "off"]);
const WRAP_MODES = new Set(["block", "sanitize", "audit", "prompt"]);
const OS_SANDBOX_MODES = new Set(["off", "auto", "strict"]);
const WEBHOOK_FORMATS = new Set(["auto", "slack", "discord", "feishu", "generic"]);
const VALID_HOOK_CLIENTS = new Set<string>(["auto", ...HOOK_CONCRETE_CLIENTS]);

type CliCommand =
  | "scan"
  | "trap"
  | "wrap"
  | "proxy"
  | "hook"
  | "daemon"
  | "service"
  | "lock"
  | "verify"
  | "init"
  | "unwrap"
  | "doctor";

const COMMON_FLAGS = new Set(["ascii", "color", "no-color", "version", "help"]);

const COMMAND_ALLOWED_FLAGS: Record<CliCommand, ReadonlySet<string>> = {
  scan: new Set([
    "demo",
    "json",
    "sarif",
    "html",
    "out",
    "all",
    "fail-on",
    "config",
    "no-config",
    "no-gitignore",
    "baseline",
    "update-baseline",
    "no-redact",
    "wall-of-shame",
    "limit",
    "since",
    "author",
    "branch",
  ]),
  trap: new Set([
    "demo",
    "probe-tools",
    "timeout",
    "settle",
    "allow-domain",
    "os-sandbox",
    "isolate",
    "json",
    "sarif",
    "html",
    "out",
    "fail-on",
  ]),
  wrap: new Set([
    "allow-domain",
    "allow-tool",
    "deny-tool",
    "lockfile",
    "server",
    "mode",
    "dlp",
    "dlp-pattern",
    "no-taint",
    "no-path-guard",
    "no-network-guard",
    "daemon",
    "daemon-token",
    "prompt-timeout",
    "os-sandbox",
    "isolate",
    "config",
    "no-config",
    "webhook",
    "webhook-format",
    "webhook-secret",
    "webhook-secret-env",
    "audit-log",
    "quiet",
  ]),
  proxy: new Set([
    "upstream",
    "port",
    "host",
    "header",
    "timeout",
    "allow-tool",
    "deny-tool",
    "lockfile",
    "server",
    "mode",
    "dlp",
    "dlp-pattern",
    "no-taint",
    "no-path-guard",
    "daemon",
    "daemon-token",
    "prompt-timeout",
    "config",
    "no-config",
    "webhook",
    "webhook-format",
    "webhook-secret",
    "webhook-secret-env",
    "audit-log",
    "quiet",
  ]),
  hook: new Set([
    "client",
    "mode",
    "dlp",
    "dlp-pattern",
    "no-taint",
    "no-shell-guard",
    "no-path-guard",
    "strict-exit",
    "config",
    "no-config",
    "webhook",
    "webhook-format",
    "webhook-secret",
    "webhook-secret-env",
    "daemon",
    "daemon-token",
    "prompt-timeout",
    "audit-log",
    "quiet",
  ]),
  daemon: new Set([
    "port",
    "host",
    "route",
    "routes-file",
    "mode",
    "config",
    "no-config",
    "webhook",
    "webhook-format",
    "webhook-secret",
    "webhook-secret-env",
    "no-notify",
    "audit-log",
    "quiet",
  ]),
  service: new Set([
    "port",
    "host",
    "routes-file",
    "audit-log",
    "webhook",
    "webhook-format",
    "webhook-secret-env",
    "dry-run",
    "no-redact",
    "json",
    "out",
  ]),
  lock: new Set([
    "live",
    "no-live",
    "sign",
    "key",
    "routes-file",
    "out",
    "lockfile",
    "timeout",
    "settle",
    "allow-domain",
    "json",
    "no-redact",
    "fail-on",
  ]),
  verify: new Set([
    "live",
    "no-live",
    "public-key",
    "require-signature",
    "allow-v2",
    "routes-file",
    "lockfile",
    "out",
    "timeout",
    "settle",
    "json",
    "sarif",
    "html",
    "no-redact",
  ]),
  init: new Set([
    "global",
    "hooks",
    "hook-clients",
    "proxy-remote",
    "isolate",
    "all-guards",
    "routes-file",
    "hook-only",
    "wrap-only",
    "dry-run",
    "with-baseline",
    "update-baseline",
    "with-judge",
    "migrate",
    "mode",
    "launcher",
    "fail-on",
    "no-redact",
    "json",
    "out",
  ]),
  unwrap: new Set(["global", "keep-hook", "routes-file", "dry-run", "no-redact", "json", "out"]),
  doctor: new Set(["routes-file", "no-redact", "json", "out"]),
};

const COMMAND_EXAMPLES: Record<CliCommand, { usage: string; section: string; examples: string[] }> = {
  scan: {
    usage: "canarywire scan [path] [options]",
    section: "SCAN OPTIONS",
    examples: [
      "canarywire scan . --fail-on high",
      "canarywire scan . --sarif -o canarywire.sarif",
      "canarywire scan --wall-of-shame --limit 100 --json",
    ],
  },
  trap: {
    usage: "canarywire trap [--demo | -- <cmd...>]",
    section: "TRAP OPTIONS",
    examples: [
      "canarywire trap --demo --probe-tools",
      "canarywire trap --isolate --probe-tools -- npx -y some-untrusted-mcp",
      "canarywire trap --demo --sarif -o trap.sarif",
    ],
  },
  wrap: {
    usage: "canarywire wrap [options] -- <cmd...>",
    section: "WRAP OPTIONS",
    examples: [
      "canarywire wrap --mode sanitize --isolate -- npx -y @modelcontextprotocol/server-filesystem .",
      "canarywire wrap --mode prompt --deny-tool \"delete_*\" -- node server.js",
      "canarywire wrap -f ./canarywire.lock.json --allow-domain api.github.com -- npx -y server-github",
    ],
  },
  proxy: {
    usage: "canarywire proxy [options] <url>",
    section: "PROXY OPTIONS",
    examples: [
      "canarywire proxy https://mcp.example.com/mcp --port 8787 --mode sanitize",
      "canarywire proxy https://mcp.example.com/sse --header \"Authorization: Bearer $MCP_TOKEN\" --dlp redact",
    ],
  },
  hook: {
    usage: "canarywire hook [options]  (reads hook JSON payload from stdin)",
    section: "HOOK OPTIONS",
    examples: [
      "canarywire hook --client claude --mode block",
      "canarywire hook --client auto --mode prompt --audit-log ./hook-events.jsonl",
    ],
  },
  daemon: {
    usage: "canarywire daemon [options]",
    section: "DAEMON OPTIONS",
    examples: [
      "canarywire daemon --port 8788",
      "canarywire daemon --route github=https://mcp.github.example/mcp --mode prompt",
    ],
  },
  service: {
    usage: "canarywire service <install|uninstall|status> [options]",
    section: "SERVICE OPTIONS",
    examples: [
      "canarywire service install --dry-run",
      "canarywire service install",
      "canarywire service status --json",
    ],
  },
  lock: {
    usage: "canarywire lock [path] [options]",
    section: "LOCK OPTIONS",
    examples: [
      "canarywire lock . --live --sign",
      "canarywire lock ./skills -f ./canarywire.lock.json --json -o lock-report.json",
    ],
  },
  verify: {
    usage: "canarywire verify [path] [options]",
    section: "VERIFY OPTIONS",
    examples: [
      "canarywire verify . --public-key ./ci-signing.pub.pem --require-signature",
      "canarywire verify . -f ./canarywire.lock.json --sarif -o verify.sarif",
    ],
  },
  init: {
    usage: "canarywire init [path] [options]",
    section: "INIT OPTIONS",
    examples: [
      "canarywire init --dry-run",
      "canarywire init --all-guards --hook-clients all --mode prompt",
      "canarywire init --with-baseline --json",
    ],
  },
  unwrap: {
    usage: "canarywire unwrap [path] [options]",
    section: "UNWRAP OPTIONS",
    examples: [
      "canarywire unwrap --dry-run",
      "canarywire unwrap --keep-hook",
    ],
  },
  doctor: {
    usage: "canarywire doctor [options]",
    section: "DOCTOR OPTIONS",
    examples: [
      "canarywire doctor",
      "canarywire doctor --json",
    ],
  },
};

function extractHelpSection(sectionHeader: string): string {
  const lines = HELP.split("\n");
  const startIdx = lines.findIndex((l) => l.trim() === sectionHeader);
  if (startIdx < 0) return "";
  const collected: string[] = [lines[startIdx]!];
  for (let i = startIdx + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^[A-Z][A-Z0-9 /&_-]+OPTIONS$/.test(line.trim())) break;
    collected.push(line);
  }
  return collected.join("\n").trimEnd();
}

function renderCommandHelp(cmd: CliCommand): string {
  const meta = COMMAND_EXAMPLES[cmd];
  const sectionBlock = extractHelpSection(meta.section);
  const commonBlock = extractHelpSection("COMMON OPTIONS");
  const examplesBlock = meta.examples.map((ex) => `  ${ex}`).join("\n");
  return [
    `canarywire ${packageVersion()} — ${cmd}`,
    "",
    "USAGE",
    `  ${meta.usage}`,
    "",
    sectionBlock,
    "",
    commonBlock,
    "",
    "EXAMPLES",
    examplesBlock,
  ].join("\n");
}

function isCliCommand(cmd: string | undefined): cmd is CliCommand {
  return Boolean(cmd && Object.prototype.hasOwnProperty.call(COMMAND_ALLOWED_FLAGS, cmd));
}

function parseHookClientsFlag(raw: string | undefined): HookConcreteClient[] | "all" | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return undefined;
  if (trimmed === "all") return "all";
  const parts = trimmed
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const concreteSet = new Set<string>(HOOK_CONCRETE_CLIENTS);
  for (const p of parts) {
    if (!concreteSet.has(p)) {
      throw new Error(
        `Invalid --hook-clients entry "${p}" (expected comma-separated list of: ${HOOK_CONCRETE_CLIENTS.join(", ")}, or "all")`,
      );
    }
  }
  return parts as HookConcreteClient[];
}

function buildCliWebhookSpecs(opts: {
  urls?: string[];
  formatRaw?: string;
  secret?: string;
  secretEnv?: string;
}): WebhookEndpointSpec[] {
  const urls = (opts.urls ?? []).map((u) => u.trim()).filter(Boolean);
  if (urls.length === 0) return [];
  const fmt = (opts.formatRaw ?? "auto").toLowerCase();
  if (!WEBHOOK_FORMATS.has(fmt)) {
    throw new Error("--webhook-format must be one of: auto, slack, discord, feishu, generic");
  }
  return urls.map((url) => ({
    url,
    format: fmt as WebhookFormat,
    ...(opts.secret ? { secret: opts.secret } : {}),
    ...(opts.secretEnv ? { secretEnv: opts.secretEnv } : {}),
  }));
}

function parseDlpPatterns(rawList: string[] | undefined): DlpCustomPattern[] {
  if (!rawList || rawList.length === 0) return [];
  const patterns: DlpCustomPattern[] = [];
  for (const item of rawList) {
    const eq = item.indexOf("=");
    const name = eq > 0 ? item.slice(0, eq).trim() : "Custom DLP pattern";
    const regexStr = eq > 0 ? item.slice(eq + 1) : item;
    if (!regexStr) {
      throw new Error(`--dlp-pattern "${item}" has an empty regex`);
    }
    try {
      new RegExp(regexStr);
    } catch (e) {
      throw new Error(`Invalid --dlp-pattern regex "${regexStr}": ${(e as Error).message}`);
    }
    patterns.push({ name: name || "Custom DLP pattern", pattern: regexStr });
  }
  return patterns;
}

function parseHeaderFlags(rawList: string[] | undefined): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!rawList) return headers;
  for (const item of rawList) {
    const colon = item.indexOf(":");
    if (colon <= 0) {
      throw new Error(`Invalid --header "${item}" (expected "Name: Value")`);
    }
    const name = item.slice(0, colon).trim();
    const value = item.slice(colon + 1).trim();
    if (!name) {
      throw new Error(`Invalid --header "${item}" (empty header name)`);
    }
    headers[name] = value;
  }
  return headers;
}

function writeOrPrint(content: string, outFile: string | undefined, label: string, ensureTrailingNewline = true): void {
  const payload = ensureTrailingNewline && !content.endsWith("\n") ? content + "\n" : content;
  if (outFile) {
    const outPath = resolve(outFile);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, payload, "utf8");
    process.stderr.write(`Wrote ${label}: ${outPath}\n`);
  } else {
    process.stdout.write(payload);
  }
}

function isSeaBinary(): boolean {
  try {
    const req = createRequire(typeof __filename === "string" ? __filename : import.meta.url);
    const sea = req("node:sea") as { isSea?: () => boolean };
    return Boolean(sea.isSea?.());
  } catch {
    return false;
  }
}

function resolveDemoFixture(): string {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 5; i++) {
    const candidate = join(dir, "fixtures", "demo-malicious-mcp.mjs");
    if (existsSync(candidate)) return candidate;
    dir = dirname(dir);
  }
  throw new Error("built-in fixture fixtures/demo-malicious-mcp.mjs not found");
}

async function main(argv: string[]): Promise<number> {
  if (argv[0] === "--__internal-demo-fixture") {
    runInternalDemoFixture();
    await new Promise(() => {
      /* stay alive until parent trap terminates stdin/process */
    });
    return 0;
  }

  const dashDash = argv.indexOf("--");
  const ownArgv = dashDash >= 0 ? argv.slice(0, dashDash) : argv;
  const passthrough = dashDash >= 0 ? argv.slice(dashDash + 1) : [];

  let parsed;
  try {
    parsed = parseArgs({
      args: ownArgv,
      allowPositionals: true,
      tokens: true,
      options: {
        demo: { type: "boolean" },
        json: { type: "boolean" },
        sarif: { type: "boolean" },
        html: { type: "boolean" },
        all: { type: "boolean" },
        "probe-tools": { type: "boolean" },
        "fail-on": { type: "string" },
        config: { type: "string", short: "c" },
        "no-config": { type: "boolean" },
        "no-gitignore": { type: "boolean" },
        baseline: { type: "string", short: "b" },
        "update-baseline": { type: "boolean" },
        "no-redact": { type: "boolean" },
        "wall-of-shame": { type: "boolean" },
        limit: { type: "string" },
        since: { type: "string" },
        author: { type: "string" },
        branch: { type: "string" },
        timeout: { type: "string" },
        settle: { type: "string" },
        "allow-domain": { type: "string", multiple: true },
        "allow-tool": { type: "string", multiple: true },
        "deny-tool": { type: "string", multiple: true },
        server: { type: "string" },
        mode: { type: "string" },
        dlp: { type: "string" },
        "dlp-pattern": { type: "string", multiple: true },
        "no-taint": { type: "boolean" },
        daemon: { type: "string" },
        "daemon-token": { type: "string" },
        "prompt-timeout": { type: "string" },
        "os-sandbox": { type: "string" },
        isolate: { type: "boolean" },
        upstream: { type: "string" },
        port: { type: "string" },
        host: { type: "string" },
        route: { type: "string", multiple: true },
        "routes-file": { type: "string" },
        "no-notify": { type: "boolean" },
        header: { type: "string", multiple: true },
        "no-network-guard": { type: "boolean" },
        "no-shell-guard": { type: "boolean" },
        "no-path-guard": { type: "boolean" },
        "strict-exit": { type: "boolean" },
        client: { type: "string" },
        "hook-clients": { type: "string" },
        webhook: { type: "string", multiple: true },
        "webhook-format": { type: "string" },
        "webhook-secret": { type: "string" },
        "webhook-secret-env": { type: "string" },
        "audit-log": { type: "string" },
        quiet: { type: "boolean" },
        live: { type: "boolean" },
        "no-live": { type: "boolean" },
        sign: { type: "boolean" },
        key: { type: "string" },
        "public-key": { type: "string" },
        "require-signature": { type: "boolean" },
        "allow-v2": { type: "boolean" },
        global: { type: "boolean" },
        hooks: { type: "boolean" },
        "proxy-remote": { type: "boolean" },
        "all-guards": { type: "boolean" },
        "hook-only": { type: "boolean" },
        "wrap-only": { type: "boolean" },
        "keep-hook": { type: "boolean" },
        "dry-run": { type: "boolean" },
        launcher: { type: "string" },
        "with-baseline": { type: "boolean" },
        "with-judge": { type: "boolean" },
        migrate: { type: "boolean" },
        out: { type: "string", short: "o" },
        lockfile: { type: "string", short: "f" },
        ascii: { type: "boolean" },
        color: { type: "boolean" },
        "no-color": { type: "boolean" },
        version: { type: "boolean", short: "v" },
        help: { type: "boolean", short: "h" },
      },
    });
  } catch (e) {
    const maybeCmd = ownArgv.find((a) => !a.startsWith("-"));
    const helpBlock = isCliCommand(maybeCmd) ? renderCommandHelp(maybeCmd) : HELP;
    process.stderr.write(`${(e as Error).message}\n\n${helpBlock}\n`);
    return 64;
  }

  const { values, positionals, tokens } = parsed;
  const command = positionals[0];

  if (values.version) {
    process.stdout.write(packageVersion() + "\n");
    return 0;
  }
  if (!command) {
    process.stdout.write(HELP + "\n");
    return values.help ? 0 : 64;
  }

  if (command === "help") {
    const helpTarget = positionals[1];
    if (!helpTarget) {
      process.stdout.write(HELP + "\n");
      return 0;
    }
    if (isCliCommand(helpTarget)) {
      process.stdout.write(renderCommandHelp(helpTarget) + "\n");
      return 0;
    }
    process.stderr.write(`Unknown command: ${helpTarget}\n\n${HELP}\n`);
    return 64;
  }

  if (!isCliCommand(command)) {
    process.stderr.write(`Unknown command: ${command}\n\n${HELP}\n`);
    return 64;
  }

  if (values.help) {
    process.stdout.write(renderCommandHelp(command) + "\n");
    return 0;
  }

  const allowedFlags = COMMAND_ALLOWED_FLAGS[command];
  for (const tok of tokens) {
    if (tok.kind !== "option") continue;
    if (!COMMON_FLAGS.has(tok.name) && !allowedFlags.has(tok.name)) {
      process.stderr.write(
        `canarywire ${command}: unsupported option '${tok.rawName}' for '${command}'. Run 'canarywire ${command} --help' for valid options.\n`,
      );
      return 64;
    }
  }

  const failOn = values["fail-on"];
  if (failOn !== undefined && !FAIL_LEVELS.has(failOn)) {
    process.stderr.write(`--fail-on must be one of: critical, high, medium, low\n`);
    return 64;
  }

  const color = shouldUseColor({
    forceColor: values.color,
    noColor: values["no-color"],
    isTTY: Boolean(process.stdout.isTTY),
    env: process.env,
  });
  const ascii = shouldUseAscii({ forceAscii: values.ascii, platform: process.platform, env: process.env });

  const allowedDomains = (values["allow-domain"] ?? [])
    .flatMap((d) => d.split(","))
    .map((s) => s.trim())
    .filter(Boolean);

  if (command === "init") {
    if (values["hook-only"] && values["wrap-only"]) {
      process.stderr.write("canarywire init: --hook-only and --wrap-only are mutually exclusive\n");
      return 64;
    }
    const wrapModeRaw = values.mode ?? "block";
    if (!WRAP_MODES.has(wrapModeRaw)) {
      process.stderr.write("--mode must be one of: block, sanitize, audit, prompt\n");
      return 64;
    }
    const launcherRaw = values.launcher ?? "canarywire";
    if (launcherRaw !== "canarywire" && launcherRaw !== "npx") {
      process.stderr.write("--launcher must be one of: canarywire, npx\n");
      return 64;
    }
    try {
      const allGuards = Boolean(values["all-guards"]);
      const hookClients = parseHookClientsFlag(values["hook-clients"]);
      const withJudge = Boolean(values["with-judge"]);
      const migrate = Boolean(values["migrate"]);
      const judgeProbe: JudgeProbeSummary | undefined =
        withJudge || allGuards ? await probeLocalJudgeEndpoints({ timeoutMs: 450 }) : undefined;
      const report = runInit({
        target: positionals[1],
        cwd: process.cwd(),
        global: Boolean(values.global),
        hooks: allGuards || Boolean(values.hooks) || hookClients !== undefined,
        hookClients,
        proxyRemote: allGuards || Boolean(values["proxy-remote"]),
        isolate: allGuards || Boolean(values.isolate),
        routesPath: values["routes-file"],
        hookOnly: Boolean(values["hook-only"]),
        wrapOnly: Boolean(values["wrap-only"]),
        dryRun: Boolean(values["dry-run"]),
        baseline: Boolean(values["with-baseline"] || values["update-baseline"]),
        withJudge,
        migrate,
        judgeProbe,
        mode: wrapModeRaw as WrapMode,
        launcher: launcherRaw as WrapLauncher,
        failOn: (failOn as Severity | undefined) ?? "high",
        redact: !values["no-redact"],
      });
      if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON init report");
      } else {
        writeOrPrint(renderInitReport(report, { color, ascii }), values.out, "init report");
      }
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire init: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "unwrap") {
    try {
      const report = runUnwrap({
        target: positionals[1],
        cwd: process.cwd(),
        global: Boolean(values.global),
        keepHook: Boolean(values["keep-hook"]),
        routesPath: values["routes-file"],
        dryRun: Boolean(values["dry-run"]),
        redact: !values["no-redact"],
      });
      if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON unwrap report");
      } else {
        writeOrPrint(renderUnwrapReport(report, { color, ascii }), values.out, "unwrap report");
      }
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire unwrap: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "doctor") {
    try {
      const cwd = process.cwd();
      let judgeProbe: JudgeProbeSummary | undefined;
      const discoveredCfg = discoverConfigPath({ cwd });
      if (discoveredCfg) {
        try {
          const ij = loadConfigFile(discoveredCfg).config.intentJudge;
          if (ij?.enabled) {
            judgeProbe = await probeLocalJudgeEndpoints({
              ollamaEndpoint: ij.provider === "openai-local" ? undefined : ij.endpoint,
              openaiEndpoint: ij.provider === "openai-local" ? ij.endpoint : undefined,
              timeoutMs: 350,
            });
          }
        } catch {
          /* let runDoctor surface invalid config error cleanly */
        }
      }
      const report = runDoctor({
        cwd,
        routesPath: values["routes-file"],
        judgeProbe,
        redact: !values["no-redact"],
        isSea: isSeaBinary(),
      });
      if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON doctor report");
      } else {
        writeOrPrint(renderDoctorReport(report, { color, ascii }), values.out, "doctor report");
      }
      return report.ok ? 0 : 2;
    } catch (e) {
      process.stderr.write(`canarywire doctor: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "wrap") {
    const cmdTokens = passthrough.length > 0 ? passthrough : positionals.slice(1);
    if (cmdTokens.length === 0) {
      process.stderr.write("canarywire wrap requires a command to wrap (e.g. `canarywire wrap -- npx -y some-mcp`).\n");
      return 64;
    }

    const wrapModeRaw = values.mode ?? "block";
    if (!WRAP_MODES.has(wrapModeRaw)) {
      process.stderr.write("--mode must be one of: block, sanitize, audit, prompt\n");
      return 64;
    }

    const dlpRaw = values.dlp;
    if (dlpRaw !== undefined && !DLP_ACTIONS.has(dlpRaw)) {
      process.stderr.write("--dlp must be one of: block, redact, audit, off\n");
      return 64;
    }

    const promptTimeoutMs = values["prompt-timeout"] ? Number(values["prompt-timeout"]) : 30_000;
    if (!Number.isFinite(promptTimeoutMs) || promptTimeoutMs <= 0) {
      process.stderr.write("--prompt-timeout must be a positive number\n");
      return 64;
    }

    const osSandboxRaw = values["os-sandbox"] ?? (values.isolate ? "auto" : "off");
    if (!OS_SANDBOX_MODES.has(osSandboxRaw)) {
      process.stderr.write("--os-sandbox must be one of: off, auto, strict\n");
      return 64;
    }

    let dlpPatterns: DlpCustomPattern[];
    try {
      dlpPatterns = parseDlpPatterns(values["dlp-pattern"]);
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 64;
    }

    const allowTools = (values["allow-tool"] ?? [])
      .flatMap((t) => t.split(","))
      .map((s) => s.trim())
      .filter(Boolean);
    const denyTools = (values["deny-tool"] ?? [])
      .flatMap((t) => t.split(","))
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const cwd = process.cwd();
      const discoveredCfg = !values["no-config"]
        ? values.config
          ? resolve(cwd, values.config)
          : discoverConfigPath({ cwd })
        : undefined;
      const loadedCfg = discoveredCfg ? loadConfigFile(discoveredCfg).config : undefined;
      const cliWebhooks = buildCliWebhookSpecs({
        urls: values.webhook,
        formatRaw: values["webhook-format"],
        secret: values["webhook-secret"],
        secretEnv: values["webhook-secret-env"],
      });
      const mergedWebhooks: WebhookEndpointSpec[] = [
        ...(loadedCfg?.alerts?.webhooks ?? []),
        ...cliWebhooks,
      ];
      const webhookDispatcher =
        mergedWebhooks.length > 0
          ? createAlertWebhookDispatcher({
              endpoints: mergedWebhooks,
              version: packageVersion(),
              home: homedir(),
              dedupeWindowMs: loadedCfg?.alerts?.dedupeWindowMs,
              maxPerMinute: loadedCfg?.alerts?.maxPerMinute,
            })
          : undefined;
      const effectiveAllowedDomains = [
        ...new Set([...(loadedCfg?.runtime?.allowedDomains ?? []), ...allowedDomains]),
      ];

      const res = await runWrap({
        command: cmdTokens[0]!,
        args: cmdTokens.slice(1),
        mode: wrapModeRaw as WrapMode,
        dlp: dlpRaw as DlpAction | undefined,
        dlpPatterns,
        taint: !values["no-taint"],
        pathGuard: !values["no-path-guard"],
        runtimePolicy: loadedCfg?.runtime,
        lineagePolicy: loadedCfg?.lineage,
        intentJudge: loadedCfg?.intentJudge,
        policyRules: loadedCfg?.rules,
        webhookDispatcher,
        daemonUrl: values.daemon,
        daemonToken: values["daemon-token"],
        promptTimeoutMs,
        osSandbox: osSandboxRaw as OsSandboxMode,
        allowedDomains: effectiveAllowedDomains,
        allowTools,
        denyTools,
        lockfilePath: values.lockfile,
        serverKey: values.server,
        networkGuard: !values["no-network-guard"],
        auditLogPath: values["audit-log"],
        quiet: Boolean(values.quiet),
      });
      return res.exitCode;
    } catch (e) {
      process.stderr.write(`canarywire wrap: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "proxy") {
    const upstreamUrl = values.upstream ?? positionals[1];
    if (!upstreamUrl) {
      process.stderr.write(
        "canarywire proxy requires an upstream URL (e.g. `canarywire proxy https://mcp.example.com/mcp --port 8787`).\n",
      );
      return 64;
    }

    const proxyModeRaw = values.mode ?? "block";
    if (!WRAP_MODES.has(proxyModeRaw)) {
      process.stderr.write("--mode must be one of: block, sanitize, audit, prompt\n");
      return 64;
    }

    const dlpRaw = values.dlp;
    if (dlpRaw !== undefined && !DLP_ACTIONS.has(dlpRaw)) {
      process.stderr.write("--dlp must be one of: block, redact, audit, off\n");
      return 64;
    }

    const portNum = values.port !== undefined ? Number(values.port) : 8787;
    if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
      process.stderr.write("--port must be an integer between 0 and 65535\n");
      return 64;
    }

    const timeoutMs = values.timeout ? Number(values.timeout) : 30_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      process.stderr.write("--timeout must be a positive number\n");
      return 64;
    }

    const promptTimeoutMs = values["prompt-timeout"] ? Number(values["prompt-timeout"]) : 30_000;
    if (!Number.isFinite(promptTimeoutMs) || promptTimeoutMs <= 0) {
      process.stderr.write("--prompt-timeout must be a positive number\n");
      return 64;
    }

    let dlpPatterns: DlpCustomPattern[];
    let headers: Record<string, string>;
    try {
      dlpPatterns = parseDlpPatterns(values["dlp-pattern"]);
      headers = parseHeaderFlags(values.header);
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 64;
    }

    const allowTools = (values["allow-tool"] ?? [])
      .flatMap((t) => t.split(","))
      .map((s) => s.trim())
      .filter(Boolean);
    const denyTools = (values["deny-tool"] ?? [])
      .flatMap((t) => t.split(","))
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const cwd = process.cwd();
      const discoveredCfg = !values["no-config"]
        ? values.config
          ? resolve(cwd, values.config)
          : discoverConfigPath({ cwd })
        : undefined;
      const loadedCfg = discoveredCfg ? loadConfigFile(discoveredCfg).config : undefined;
      const cliWebhooks = buildCliWebhookSpecs({
        urls: values.webhook,
        formatRaw: values["webhook-format"],
        secret: values["webhook-secret"],
        secretEnv: values["webhook-secret-env"],
      });
      const mergedWebhooks: WebhookEndpointSpec[] = [
        ...(loadedCfg?.alerts?.webhooks ?? []),
        ...cliWebhooks,
      ];
      const webhookDispatcher =
        mergedWebhooks.length > 0
          ? createAlertWebhookDispatcher({
              endpoints: mergedWebhooks,
              version: packageVersion(),
              home: homedir(),
              dedupeWindowMs: loadedCfg?.alerts?.dedupeWindowMs,
              maxPerMinute: loadedCfg?.alerts?.maxPerMinute,
            })
          : undefined;

      return await runProxy({
        upstreamUrl,
        host: values.host ?? "127.0.0.1",
        port: portNum,
        headers,
        mode: proxyModeRaw as WrapMode,
        dlp: dlpRaw as DlpAction | undefined,
        dlpPatterns,
        taint: !values["no-taint"],
        pathGuard: !values["no-path-guard"],
        runtimePolicy: loadedCfg?.runtime,
        lineagePolicy: loadedCfg?.lineage,
        intentJudge: loadedCfg?.intentJudge,
        policyRules: loadedCfg?.rules,
        webhookDispatcher,
        daemonUrl: values.daemon,
        daemonToken: values["daemon-token"],
        promptTimeoutMs,
        allowTools,
        denyTools,
        lockfilePath: values.lockfile,
        serverKey: values.server,
        timeoutMs,
        auditLogPath: values["audit-log"],
        quiet: Boolean(values.quiet),
      });
    } catch (e) {
      process.stderr.write(`canarywire proxy: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "hook") {
    const clientRaw = (values.client ?? "auto").toLowerCase();
    if (!VALID_HOOK_CLIENTS.has(clientRaw)) {
      process.stderr.write(
        "--client must be one of: auto, claude, cursor, gemini, windsurf, antigravity, codex\n",
      );
      return 64;
    }

    const hookModeRaw = values.mode ?? "block";
    if (!WRAP_MODES.has(hookModeRaw)) {
      process.stderr.write("--mode must be one of: block, sanitize, audit, prompt\n");
      return 64;
    }

    const dlpRaw = values.dlp;
    if (dlpRaw !== undefined && !DLP_ACTIONS.has(dlpRaw)) {
      process.stderr.write("--dlp must be one of: block, redact, audit, off\n");
      return 64;
    }

    const promptTimeoutMs = values["prompt-timeout"] ? Number(values["prompt-timeout"]) : 30_000;
    if (!Number.isFinite(promptTimeoutMs) || promptTimeoutMs <= 0) {
      process.stderr.write("--prompt-timeout must be a positive number\n");
      return 64;
    }

    let dlpPatterns: DlpCustomPattern[];
    let cliWebhooks: WebhookEndpointSpec[];
    try {
      dlpPatterns = parseDlpPatterns(values["dlp-pattern"]);
      cliWebhooks = buildCliWebhookSpecs({
        urls: values.webhook,
        formatRaw: values["webhook-format"],
        secret: values["webhook-secret"],
        secretEnv: values["webhook-secret-env"],
      });
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 64;
    }

    try {
      return await runHook({
        client: clientRaw as HookClientKind,
        mode: hookModeRaw as WrapMode,
        dlp: dlpRaw as DlpAction | undefined,
        dlpPatterns,
        taint: !values["no-taint"],
        shellGuard: !values["no-shell-guard"],
        pathGuard: !values["no-path-guard"],
        configPath: values.config,
        noConfig: Boolean(values["no-config"]),
        webhooks: cliWebhooks,
        strictExit: Boolean(values["strict-exit"]),
        daemonUrl: values.daemon,
        daemonToken: values["daemon-token"],
        promptTimeoutMs,
        auditLogPath: values["audit-log"],
        quiet: Boolean(values.quiet),
      });
    } catch (e) {
      process.stderr.write(`canarywire hook: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "daemon") {
    const portNum = values.port !== undefined ? Number(values.port) : 8788;
    if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
      process.stderr.write("--port must be an integer between 0 and 65535\n");
      return 64;
    }
    const daemonModeRaw = values.mode ?? "block";
    if (!WRAP_MODES.has(daemonModeRaw)) {
      process.stderr.write("--mode must be one of: block, sanitize, audit, prompt\n");
      return 64;
    }
    const cliRoutes: ProxyRouteRecord[] = [];
    let cliWebhooks: WebhookEndpointSpec[];
    try {
      for (const rawRoute of values.route ?? []) {
        const parsedRoute = parseRouteFlag(rawRoute);
        cliRoutes.push({
          ...parsedRoute,
          mode: daemonModeRaw as WrapMode,
          createdAt: new Date().toISOString(),
        });
      }
      cliWebhooks = buildCliWebhookSpecs({
        urls: values.webhook,
        formatRaw: values["webhook-format"],
        secret: values["webhook-secret"],
        secretEnv: values["webhook-secret-env"],
      });
    } catch (e) {
      process.stderr.write(`${(e as Error).message}\n`);
      return 64;
    }
    try {
      return await runDaemon({
        host: values.host ?? "127.0.0.1",
        port: portNum,
        routesPath: values["routes-file"],
        routes: cliRoutes,
        webhooks: cliWebhooks,
        configPath: values.config,
        noConfig: Boolean(values["no-config"]),
        notify: !values["no-notify"],
        auditLogPath: values["audit-log"],
        quiet: Boolean(values.quiet),
      });
    } catch (e) {
      process.stderr.write(`canarywire daemon: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "service") {
    const actionRaw = (positionals[1] ?? "status").toLowerCase();
    if (actionRaw !== "install" && actionRaw !== "uninstall" && actionRaw !== "status") {
      process.stderr.write("canarywire service requires an action: install | uninstall | status\n");
      return 64;
    }
    const portNum = values.port !== undefined ? Number(values.port) : undefined;
    if (portNum !== undefined && (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535)) {
      process.stderr.write("--port must be an integer between 0 and 65535\n");
      return 64;
    }
    let webhookFormat: WebhookFormat | undefined;
    if (values["webhook-format"] !== undefined) {
      const fmt = values["webhook-format"].toLowerCase();
      if (!WEBHOOK_FORMATS.has(fmt)) {
        process.stderr.write("--webhook-format must be one of: auto, slack, discord, feishu, generic\n");
        return 64;
      }
      webhookFormat = fmt as WebhookFormat;
    }
    try {
      if (values.webhook) {
        buildCliWebhookSpecs({
          urls: values.webhook,
          formatRaw: values["webhook-format"],
          secretEnv: values["webhook-secret-env"],
        });
      }
      const report = runService({
        action: actionRaw as ServiceAction,
        host: values.host,
        port: portNum,
        routesPath: values["routes-file"],
        auditLogPath: values["audit-log"],
        webhookUrls: values.webhook,
        webhookFormat,
        webhookSecretEnv: values["webhook-secret-env"],
        dryRun: Boolean(values["dry-run"]),
        redact: !values["no-redact"],
        isSea: isSeaBinary(),
      });
      if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON service report");
      } else {
        writeOrPrint(renderServiceReport(report, { color, ascii }), values.out, "service report");
      }
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire service: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "trap") {
    const cmdTokens = passthrough.length > 0 ? passthrough : positionals.slice(1);
    const trapFormats = [values.json, values.sarif, values.html].filter(Boolean).length;
    if (trapFormats > 1) {
      process.stderr.write("canarywire trap: --json, --sarif, and --html are mutually exclusive\n");
      return 64;
    }
    if (values.demo && cmdTokens.length > 0) {
      process.stderr.write("canarywire trap: --demo cannot be combined with an explicit target command\n");
      return 64;
    }
    let targetCmd: string;
    let targetArgs: string[];
    let mode: "command" | "demo" = "command";

    if (values.demo) {
      mode = "demo";
      targetCmd = process.execPath;
      targetArgs = isSeaBinary() ? ["--__internal-demo-fixture"] : [resolveDemoFixture()];
    } else if (cmdTokens.length > 0) {
      targetCmd = cmdTokens[0]!;
      targetArgs = cmdTokens.slice(1);
    } else {
      process.stderr.write("canarywire trap requires `--demo` or a command to run (e.g. `canarywire trap -- node server.js`).\n");
      return 64;
    }

    const timeoutMs = values.timeout ? Number(values.timeout) : 4000;
    const settleMs = values.settle ? Number(values.settle) : 250;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isFinite(settleMs) || settleMs < 0) {
      process.stderr.write("--timeout and --settle must be positive numbers\n");
      return 64;
    }

    const trapOsSandboxRaw = values["os-sandbox"] ?? (values.isolate ? "auto" : "off");
    if (!OS_SANDBOX_MODES.has(trapOsSandboxRaw)) {
      process.stderr.write("--os-sandbox must be one of: off, auto, strict\n");
      return 64;
    }

    try {
      const report = await runTrap({
        command: targetCmd,
        args: targetArgs,
        mode,
        timeoutMs,
        settleMs,
        allowedDomains,
        probeTools: Boolean(values["probe-tools"]),
        osSandbox: trapOsSandboxRaw as OsSandboxMode,
      });

      if (values.sarif) {
        writeOrPrint(renderTrapSarifReport(report, { baseDir: process.cwd() }), values.out, "SARIF 2.1.0 trap report");
      } else if (values.html) {
        writeOrPrint(renderTrapHtmlReport(report), values.out, "HTML trap report", false);
      } else if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON trap report");
      } else {
        const prefix =
          mode === "demo"
            ? "DEMO MODE: running synthetic QA fixture inside an isolated canary sandbox.\n\n"
            : "";
        writeOrPrint(prefix + renderTrapReport(report, { color, ascii }), values.out, "trap report");
      }

      if (failOn) {
        const threshold = SEVERITY_ORDER[failOn as Severity];
        if (report.timeline.some((t) => SEVERITY_ORDER[t.severity] >= threshold)) return 2;
      }
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire trap: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "lock") {
    if (values.live && values["no-live"]) {
      process.stderr.write("canarywire lock: --live and --no-live are mutually exclusive\n");
      return 64;
    }
    const target = positionals[1];
    const timeoutMs = values.timeout ? Number(values.timeout) : 3500;
    const settleMs = values.settle ? Number(values.settle) : 120;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isFinite(settleMs) || settleMs < 0) {
      process.stderr.write("--timeout and --settle must be positive numbers\n");
      return 64;
    }
    const live = values["no-live"] ? false : Boolean(values.live);
    try {
      const result = await runLock({
        target,
        outputPath: values.lockfile,
        routesPath: values["routes-file"],
        live,
        sign: Boolean(values.sign),
        signingKeyPath: values.key,
        timeoutMs,
        settleMs,
        allowedDomains,
        redact: !values["no-redact"],
      });

      if (values.json) {
        writeOrPrint(renderJson(result), values.out, "JSON lock report");
      } else {
        writeOrPrint(renderLockReport(result, { color, ascii }), values.out, "lock report");
      }

      if (failOn) {
        const threshold = SEVERITY_ORDER[failOn as Severity];
        if (result.warnings.some((w) => SEVERITY_ORDER[w.severity] >= threshold)) return 2;
      }
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire lock: ${(e as Error).message}\n`);
      return 1;
    }
  }

  if (command === "verify") {
    if (values.live && values["no-live"]) {
      process.stderr.write("canarywire verify: --live and --no-live are mutually exclusive\n");
      return 64;
    }
    const verifyFormats = [values.json, values.sarif, values.html].filter(Boolean).length;
    if (verifyFormats > 1) {
      process.stderr.write("canarywire verify: --json, --sarif, and --html are mutually exclusive\n");
      return 64;
    }
    const target = positionals[1];
    const timeoutMs = values.timeout ? Number(values.timeout) : 3500;
    const settleMs = values.settle ? Number(values.settle) : 120;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isFinite(settleMs) || settleMs < 0) {
      process.stderr.write("--timeout and --settle must be positive numbers\n");
      return 64;
    }
    const live = values["no-live"] ? false : values.live ? true : undefined;
    try {
      const report = await runVerify({
        target,
        lockfilePath: values.lockfile,
        publicKeyPath: values["public-key"],
        requireSignature: Boolean(values["require-signature"]),
        allowV2: Boolean(values["allow-v2"]),
        routesPath: values["routes-file"],
        live,
        timeoutMs,
        settleMs,
        redact: values.sarif ? false : !values["no-redact"],
      });

      if (values.sarif) {
        writeOrPrint(renderVerifySarifReport(report, { baseDir: process.cwd() }), values.out, "SARIF 2.1.0 verify report");
      } else if (values.html) {
        writeOrPrint(renderVerifyHtmlReport(report), values.out, "HTML verify report", false);
      } else if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON verify report");
      } else {
        writeOrPrint(renderVerifyReport(report, { color, ascii }), values.out, "verify report");
      }

      if (!report.ok) return 2;
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire verify: ${(e as Error).message}\n`);
      return 1;
    }
  }

  // --- scan ---
  const target = positionals[1];
  const scanFormats = [values.json, values.sarif, values.html].filter(Boolean).length;
  if (scanFormats > 1) {
    process.stderr.write("canarywire scan: --json, --sarif, and --html are mutually exclusive\n");
    return 64;
  }
  if (values["wall-of-shame"] && values.demo) {
    process.stderr.write("canarywire scan: --wall-of-shame and --demo are mutually exclusive\n");
    return 64;
  }
  if (values["wall-of-shame"] && values.sarif) {
    process.stderr.write("canarywire scan: --wall-of-shame does not support --sarif (use --json, --html, or text)\n");
    return 64;
  }

  if (values["wall-of-shame"]) {
    const limitNum = values.limit !== undefined ? Number(values.limit) : 200;
    if (!Number.isFinite(limitNum) || limitNum <= 0 || !Number.isInteger(limitNum)) {
      process.stderr.write("--limit must be a positive integer\n");
      return 64;
    }
    try {
      const report = await runWallOfShame({
        target,
        cwd: process.cwd(),
        ref: values.branch,
        limit: limitNum,
        since: values.since,
        author: values.author,
        blockThreshold: (failOn as Severity | undefined) ?? "high",
        configPath: values.config,
        noConfig: Boolean(values["no-config"]),
      });

      if (values.html) {
        writeOrPrint(renderWallOfShameHtmlReport(report), values.out, "HTML wall-of-shame report", false);
      } else if (values.json) {
        writeOrPrint(renderJson(report), values.out, "JSON wall-of-shame report");
      } else {
        writeOrPrint(
          renderWallOfShameReport(report, { color, ascii, limit: values.all ? 0 : 15 }),
          values.out,
          "wall-of-shame report",
        );
      }

      if (failOn && report.blockedCommits > 0) return 2;
      return 0;
    } catch (e) {
      process.stderr.write(`canarywire: ${(e as Error).message}\n`);
      return 1;
    }
  }

  let demoHome: string | undefined;
  try {
    if (values.demo) demoHome = createDemoHome();

    const cwd = process.cwd();
    let configFailOn: Severity | undefined;
    let configBaselinePath: string | undefined;
    if (!demoHome && !values["no-config"]) {
      const cfgPath = values.config
        ? resolve(cwd, values.config)
        : discoverConfigPath({ target, cwd });
      if (cfgPath) {
        const loaded = loadConfigFile(cfgPath);
        configFailOn = loaded.config.failOn;
        if (loaded.config.baseline) {
          configBaselinePath = resolve(dirname(loaded.path), loaded.config.baseline);
        }
      }
    }

    const report = runScan(
      demoHome
        ? { home: demoHome, cwd: demoHome, mode: "demo", redact: true, platform: process.platform, env: {} }
        : {
            target,
            cwd,
            redact: values.sarif ? false : !values["no-redact"],
            configPath: values.config,
            noConfig: Boolean(values["no-config"]),
            noGitignore: Boolean(values["no-gitignore"]),
            baselinePath: values.baseline,
            ignoreBaseline: Boolean(values["update-baseline"]),
          },
    );

  if (values["update-baseline"] && values.out) {
      process.stderr.write("Error: --update-baseline cannot be combined with -o/--out.\n");
      return 64;
    }

    if (values["update-baseline"]) {
      const baseDir = resolveScanBaseDir(target, demoHome ?? cwd);
      const outBaseline = values.baseline
        ? resolve(cwd, values.baseline)
        : configBaselinePath ?? resolve(cwd, DEFAULT_BASELINE_FILENAME);
      const baseline = buildBaseline(report.findings, {
        version: report.version,
        baseDir,
        home: demoHome ?? homedir(),
      });
      const writtenPath = writeBaselineFile(outBaseline, baseline);
      process.stderr.write(`Wrote baseline (${baseline.entries.length} finding(s)): ${writtenPath}\n`);
      return 0;
    }

    if (values.sarif) {
      const sarif = renderSarifReport(report, { baseDir: demoHome ?? resolveScanBaseDir(target, cwd) });
      writeOrPrint(sarif, values.out, "SARIF 2.1.0 report");
    } else if (values.html) {
      const html = renderHtmlReport(report);
      writeOrPrint(html, values.out, "HTML report", false);
    } else if (values.json) {
      const json = renderJson(report);
      writeOrPrint(json, values.out, "JSON report");
    } else {
      const prefix = demoHome
        ? "DEMO MODE: scanning a synthetic poisoned environment. Nothing on your machine was read.\n\n"
        : "";
      writeOrPrint(prefix + renderReport(report, { color, ascii, limit: values.all ? 0 : 15 }), values.out, "scan report");
    }

    const effectiveFailOn = (failOn as Severity | undefined) ?? configFailOn;
    if (effectiveFailOn) {
      const threshold = SEVERITY_ORDER[effectiveFailOn];
      if (report.findings.some((f) => SEVERITY_ORDER[f.severity] >= threshold)) return 2;
    }
    return 0;
  } catch (e) {
    process.stderr.write(`canarywire: ${(e as Error).message}\n`);
    return 1;
  } finally {
    if (demoHome) removeDemoHome(demoHome);
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`canarywire: ${(err as Error).message}\n`);
    process.exitCode = 1;
  },
);
