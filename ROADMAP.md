# CanaryWire Roadmap

## Milestone: `v3.0.0` (Multi-Agent Provenance, OpenAI Codex 6th Client, Local `127.0.0.1` Semantic Judge & Full-Control-Plane Lockfile `v3`) — ✅ Implemented

### Phase 3.1 & 3.1B — Multi-Agent Session Lineage, Swarm Split-Exfil, Monotonic Cap Attenuation & OpenAI Codex — ✅ Implemented
- **4-Channel Multi-Agent Lineage & Swarm Split-Exfil (`src/core/lineage.ts`, `src/core/taint.ts`, `src/core/taint-store.ts`, `src/commands/daemon.ts`)**: tracks parent/child DAGs across `explicit`, `handoff` (`Task`/`Agent`/`invoke_subagent`/`swarm`/`spawn_agent`/`send_message`/`send_input` + `parent_tool_use_id`), signed `CANARYWIRE_CAP_CEILING` env propagation, and optional `workspace-strict` fallback; blocks transitive taint laundering and parallel sibling Swarm Split-Exfil in both Daemon RAM and offline `0600` zero-plaintext HMAC blind stores, enforcing $C_{\text{child}} = C_{\text{parent}} \sqcap C_{\text{role}}$.
- **OpenAI Codex First-Class 6th Client (`src/core/hook-adapter.ts`, `src/core/path-guard.ts`, `src/core/shell-guard.ts`, `src/commands/init.ts`)**: adds `--client codex` & `.codex/hooks.json` / `$CODEX_HOME/hooks.json` support, `apply_patch` V4A / unified diff path guard, `.codex/*` self-tamper protection, array-command shell normalization, and comment-preserving lossless TOML MCP wrapping & unwrapping.

### Phase 3.2 — Local `127.0.0.1` Two-Stage Semantic Intent Judge & `policyVersion: 3` — ✅ Implemented
- **Zero-Dependency Local Semantic Judge (`src/core/intent-judge.ts`)**: pure `node:http` Ollama + OpenAI-local (`llama.cpp` / LM Studio) judge disabled by default (`enabled: false`), strictly loopback-locked, Stage-1 `<0.2ms` deterministic fast gate, pre-judge DLP + taint-placeholder scrubbing, `UserPromptSubmit` goal anchoring, LRU cache, and `init --with-judge` / `--migrate` + `doctor` auto-probing.
- **Declarative `policyVersion: 3` Rules (`src/core/policy.ts`)**: `when -> then` conditional rule engine (`block > prompt > judge > audit > allow`) with full `v2` `.canarywirerc.json` backward compatibility.

### Phase 3.3 — `schemaVersion: 3` Full-Control-Plane Ed25519 Lockfiles, CLI `3.0` & Reproducible `.vsix` `3.0.0` — ✅ Implemented
- **Full-Control-Plane Lockfile `v3` (`src/core/lockfile.ts`, `lock.ts`, `verify.ts`)**: pins 6-client native hook configs (`hooks`), `.canarywirerc.json` (`policy`), and `/mcp/<slug>` routes (`routes`) alongside MCP primitives & skills under one Ed25519 signature (`--allow-v2` transitional migration flag).
- **CLI `3.0` Contract & Byte-for-Byte Reproducible `.vsix` (`src/cli.ts`, `scripts/build-vscode.mjs`, `packages/vscode-shield`)**: orthogonal `-f` (lockfile) vs `-o` (report), `stderr`-only `Wrote ...` confirmations, mutually exclusive exit-`64` validation, programmatic `tsup` `build()`, deterministic `.vsix` `3.0.0` archive hashing, and multi-agent lineage status-bar telemetry.

---

## Milestone: `v2.2.0` (Universal Native Hooks, Self-Tamper Guard, Autostart Service & Opt-In HMAC Webhooks) — ✅ Implemented

### Phase 2.2A — 5-Client Native Hook Matrix & Zero-Sudo Background Service (`canarywire service`) — ✅ Implemented
- **5-Client Hook Protocol Normalization (`src/core/hook-adapter.ts`, `src/commands/init.ts`)**: expands `canarywire hook` and `init --hooks` (`--hook-clients claude,cursor,gemini,windsurf,antigravity|all`) across **Claude Code**, **Cursor**, **Gemini CLI** (`BeforeTool`/`AfterTool`), **Windsurf Cascade** (enforcing mandatory Exit Code `2` + `stderr` on block), and **Antigravity** (enforcing strict camelCase protojson without unknown keys).
- **Zero-Sudo User-Space Autostart (`src/commands/service.ts`)**: `canarywire service install | uninstall | status` manages macOS `LaunchAgents` plist, Linux `systemd --user` unit, and Windows `HKCU\...\Run` via `reg.exe` (zero inline PowerShell/C# AMSI triggers), surfaced in `canarywire doctor`.

### Phase 2.2B — Self-Tamper Guard & Runtime Path Capability Rules — ✅ Implemented
- **Anti-Self-Tamper & Critical Path Guard (`src/core/path-guard.ts`, `src/core/shell-guard.ts`)**: blocks prompt-injected agents from modifying `.canarywirerc.json`, `canarywire.lock.json`, 5-client hook/MCP configs, `.git/hooks/**`, `.github/workflows/**`, `~/.ssh/**`, and shell startup profiles via structured file tools (`-32005`) or shell redirection / `rm` / `sed -i` (`shell-control-file-tamper`), closing `..` traversal and mixed-case bypasses.
- **Granular Capability Policy & Live Shield Persistence (`src/core/policy.ts`, `src/commands/daemon.ts`)**: supports `runtime.fsAllowWrite`, `fsDenyWrite`, `fsDenyRead`, `allowedDomains`, `deniedDomains` in `.canarywirerc.json`, plus authenticated `POST /api/policy/rules` persistence.

### Phase 2.2C — 100% Opt-In Redacted HMAC-Signed Alert Webhooks — ✅ Implemented
- **Zero-Telemetry-by-Default Alert Dispatcher (`src/sandbox/webhook.ts`)**: strictly disabled unless `--webhook <https-url>` or `alerts.webhooks` is explicitly configured; enforces HTTPS on remote endpoints, applies secondary secret & `$HOME` scrubbing, auto-formats Slack Block Kit / Discord Embeds / Feishu Cards / Generic SIEM JSON, signs payloads with `X-CanaryWire-Signature` (`HMAC-SHA256`), and enforces 60s deduplication + rate limiting.

### Phase 2.2D — Universal IDE Status-Bar Shield Extension (`packages/vscode-shield`) — ✅ Implemented
- **Zero-Dependency `34.0 KB` `.vsix` Extension (`packages/vscode-shield/`, `scripts/build-vscode.mjs`)**: auto-discovers `~/.canarywire/daemon.json` (`0600`), streams real-time session taint & security events over `127.0.0.1:8788/api/stream` (`X-CanaryWire-Token`), renders live `CLEAN` / `TAINTED` / `APPROVALS` status-bar badges across **VS Code, Cursor, Windsurf, and Antigravity IDE**, and resolves `--mode prompt` pauses (`Allow Once`, `Allow Tool (Session)`, `Deny`) natively inside the editor.

---

## Milestone: `v2.1.0` (Full-Stack AI Agent Runtime Firewall) — ✅ Implemented

### Phase 2.1A — Split-Exfil & Transformed Taint Engine + Zero-Plaintext HMAC Store — ✅ Implemented
- **Split-Exfil & Encoding Hardening (`src/core/taint.ts`)**: expands cross-tool taint detection to cover `reversed`, `rot13`, `base64url`, 3-offset aligned Base64, bounded `gzip-base64`, delimiter-stuffed strings, and multi-call chunked exfiltration (`split-chunk`) via rolling shingle coverage & stream reassembly.
- **Zero-Plaintext Blind Fingerprint Store (`src/core/taint-store.ts`)**: persists only keyed HMAC-SHA256 digests, masked previews, and integer interval offsets (`~/.canarywire/hook-sessions/*.json`, `0600`, TTL 4h) so short-lived hook subprocesses maintain cross-invocation taint even without a running daemon.

### Phase 2.1B — `canarywire hook` & Built-in Shell Guard — ✅ Implemented
- **Native Agent Hook Command (`src/commands/hook.ts`, `src/core/hook-adapter.ts`)**: guards built-in tools (`Bash`, `Read`, `Write`, `Edit`, `WebFetch`, MCP) for **Claude Code** (`PreToolUse` / `PostToolUse`) and **Cursor** (`beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile` / `afterFileEdit`), wired into Shell Guard, Outbound DLP, Cross-Tool Split-Exfil Taint, and Live Shield `--mode prompt` approvals.
- **Built-in Shell Guard (`src/core/shell-guard.ts`)**: blocks pipe-to-shell downloads, sensitive credential file exfil (`.env` / SSH key uploads), env-dump egress, and reverse shells while keeping everyday local dev commands zero-false-positive.

### Phase 2.1C — Daemon Multi-Upstream Proxy Router, Notifications & Audit Export — ✅ Implemented
- **Multi-Upstream `/mcp/<slug>` Router (`src/commands/daemon.ts`, `src/core/routes.ts`)**: extracts reusable `createMcpProxyHandler()` from `proxy.ts` so a single `canarywire daemon` hosts unlimited remote Streamable HTTP / Legacy SSE MCP servers at `http://127.0.0.1:8788/mcp/<slug>` (`~/.canarywire/routes.json`, `--route slug=url`, `/api/routes`), strictly stripping `X-CanaryWire-Token` before upstream forwarding.
- **Hook RAM Taint IPC + Live Shield Upgrade (`src/sandbox/notifier.ts`)**: adds `/api/hook/taint/observe` & `/api/hook/taint/check`, best-effort OS/Web prompt notifications (zero AMSI-risky Windows PowerShell P/Invoke), live event search, mounted route cards, and `/api/events/export?format=json|html`.

### Phase 2.1D — Unified `init` / `unwrap` / `doctor` — ✅ Implemented
- **`init --hooks --proxy-remote --isolate --all-guards` & `unwrap`**: idempotently installs/removes Claude Code & Cursor native hooks (with `.canarywire.bak` backups), registers & rewrites remote MCP URLs to `/mcp/<slug>` (fully restorable on `unwrap`), and surfaces `Agent Native Hooks` + `Daemon Proxy Routes` in `canarywire doctor`.

---

## Milestone: `v2.0.0` (Full-Spectrum Runtime Shield) — ✅ Implemented

### Phase 2.1 — Outbound DLP & Remote HTTP/SSE MCP Firewall Proxy — ✅ Implemented
- **Outbound Tool Argument DLP (`src/core/dlp.ts`)**: `block | redact | audit | off` scanning of `tools/call` arguments for vendor keys, PEM private keys, DB connection URIs, JWTs, Base64-encoded secrets, credential fields, and custom `--dlp-pattern` rules.
- **`canarywire proxy <url>` (`src/commands/proxy.ts`)**: localhost transparent reverse proxy for Streamable HTTP & Legacy HTTP+SSE remote MCP servers with tool policies, DLP, lockfile/pagination-aware TOFU rug-pull defense, output Unicode sanitization, and cross-origin redirect/SSE SSRF blocking.

### Phase 2.2 — Cross-Tool Taint Tracking, Control Daemon & `--mode prompt` — ✅ Implemented
- **Cross-Tool Taint Engine (`src/core/taint.ts`)**: tracks custom/non-prefixed secrets read from `.env`, `~/.ssh/*`, `~/.aws/*`, `.npmrc`, and PEM resources in local memory and intercepts plaintext, Base64, URL-encoded, and Hex outbound exfiltration.
- **`canarywire daemon` (`src/commands/daemon.ts`)**: 100% local SSE Web Dashboard (`CANARYWIRE LIVE SHIELD`) with token auth, DNS-rebinding/CSRF protection, taint radar, and real-time `--mode prompt` interactive approvals (`Allow Once` / `Allow Session` / fail-closed `Deny`).

### Phase 2.3 — `schemaVersion: 2` Lockfile & Native Ed25519 Signing — ✅ Implemented
- **Full MCP Primitive Locking**: live RFC 8785 digests for `tools/list`, `prompts/list`, and `resources/list` across `stdio` and remote HTTP/SSE servers (with full `schemaVersion: 1` backward compatibility).
- **Cryptographic Attestation**: zero-dependency `node:crypto` Ed25519 signing (`canarywire lock --sign`) and trusted public-key verification (`canarywire verify --public-key`, `--require-signature`).

### Phase 2.4 — OS-Native Process & Network Isolation — ✅ Implemented
- **Kernel/OS Sandboxing (`--isolate` / `--os-sandbox <off|auto|strict>`)**: macOS Seatbelt (`sandbox-exec`), Linux Bubblewrap (`bwrap`) / `unshare`, and Windows process-tree + isolated scratch/env containment (`win32-job-restricted`), surfaced automatically in `canarywire doctor`.

---

## Milestone: `v1.0.0` (Production Release)

### 1. Zero-Friction Onboarding (`init` / `unwrap` / `doctor`) — ✅ Implemented
- **`canarywire init`**:
  - Discover configured `stdio` MCP servers across all 8 supported AI clients and optionally wrap them transparently with `canarywire wrap` (always creating a safe `.canarywire.bak` backup first, idempotent so already-wrapped entries are never double-wrapped).
  - Install a non-destructive Git `pre-commit` hook (`canarywire verify` + `canarywire scan --fail-on high`) with fenced markers so existing user hooks are preserved and cleanly removable.
  - Optionally scaffold `.canarywirerc.json` and `canarywire.baseline.json` so legacy repos adopt CanaryWire with zero Day-1 alert fatigue.
  - Support `--dry-run`, `--hook-only`, `--wrap-only`, `--with-baseline`, `--mode <block|sanitize|audit|prompt>`, and `--json`.
- **`canarywire unwrap`**:
  - Safely strip `canarywire wrap` wrappers from AI client MCP configs (restoring original `command` and `args` cleanly, or restoring from `.bak`) and optionally remove CanaryWire's fenced block from `.git/hooks/pre-commit`.
- **`canarywire doctor`**:
  - One-command health check reporting runtime mode (Node vs standalone SEA), `git` availability, detected AI clients, wrapped vs unprotected stdio MCP server counts, `canarywire.lock.json` status, `.canarywirerc.json` / baseline status, and Git `pre-commit` hook status.

### 2. Reporting & Audit Closure — ✅ Implemented
- Add `--html` standalone dark report for `canarywire scan --wall-of-shame` (top-rules chart, commit leaderboard, shareable summary card).
- Expand `--wall-of-shame` MCP config snapshot scanning to run full `inspectServer` checks (catching historical `curl | sh`, plain-HTTP endpoints, and overbroad filesystem roots).
- Clean up `DEP0190` test warning and harden CI matrix stability across Linux / macOS / Windows (Node 20 & 22).

### 3. `v1.0.0` Stability Contract & Open-Source Polish — ✅ Implemented
- Freeze SemVer stability guarantees for CLI commands, flags, exit codes (`0`, `1`, `2`, `64`), `canarywire.lock.json` (`schemaVersion: 1`), `.canarywirerc.json`, `canarywire.baseline.json`, and JSON report schemas.
- Add full `CHANGELOG.md` (`v0.2.0` → `v3.0.0`) and `SECURITY.md` (responsible disclosure policy).

### 4. Release-Grade Distribution — ✅ Implemented
- Automated five-target SEA binary builds (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`) with `doctor --json` + `init --dry-run --json` smoke checks, `SHA256SUMS.txt`, and `Formula/canarywire.rb`.
- Provide verified install instructions (checksum-enforced, never blind `curl | sh`).

---

## Shipped (`v0.7.0`)

### `--wall-of-shame` Flag & Standalone SEA Binaries — ✅ Shipped
- **Origin**: Inspired by an X thread with Jon Lange (`@jonlange_`) on 2026-12-23 — *"I'd want to see how many of my own commits his tool would block before turning it on."*
- **Highlights**:
  - `canarywire scan --wall-of-shame` with `--limit`, `--since`, `--author`, `--branch`, `--all`, `--json`, streaming `git log -p -U0` (`shell: false`), added-line attribution, secret masking, and dry-run exit code `0`.
  - Five native standalone Node.js SEA binaries (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`) + `SHA256SUMS.txt` + `Formula/canarywire.rb`.
  - UTF-16LE/BE BOM decoding in `readTextFile` to eliminate PowerShell control-character false positives.
