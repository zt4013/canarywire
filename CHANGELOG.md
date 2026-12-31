# Changelog

All notable changes to **CanaryWire** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and starting with `v1.0.0`, CanaryWire adheres to [Semantic Versioning](https://semver.org/).

## [3.0.0] - 2026-12-31

### Added
- **Multi-Agent Session Lineage, Swarm Split-Exfil & Monotonic Capability Attenuation (`src/core/lineage.ts`)**:
  - 4-channel parent/child Session Lineage DAG (`explicit` hook parent IDs, `handoff` pre-registration on `Task` / `Agent` / `invoke_subagent` / `swarm` / `spawn_agent` / `send_message` / `send_input` with `parent_tool_use_id` precision binding and multi-slot `swarm n:k` fan-out, `env` process-tree `CANARYWIRE_PARENT_SESSION` & HMAC-SHA256 signed `CANARYWIRE_CAP_CEILING`, and optional `workspace-strict` mode).
  - Transitive ancestor taint inheritance + root-level **Swarm Split-Exfil** interval aggregation in both Live Shield Daemon RAM (`/api/lineage`, `/api/lineage/handoff`) and offline `0600` zero-plaintext HMAC blind stores (`~/.canarywire/hook-sessions/lineage.json`).
  - Monotonic capability ceiling lattice ($C_{\text{child}} = C_{\text{parent}} \sqcap C_{\text{role}}$) with exact multi-layer `fsAllowWrite` / `allowTools` glob intersection, built-in read-only/offline subagent role presets (`research`, `explorer`, `auditor`, `reviewer`, etc.), custom `.canarywirerc.json` `lineage.roles`, and fail-closed rejection of tampered `CANARYWIRE_CAP_CEILING` tokens (`-32006` / exit `2`).
- **OpenAI Codex First-Class Runtime Support (6-Client Native Matrix)**:
  - Expands native hook support from 5 to **6 coding agent dialects** (`--client codex`, `--hook-clients ...,codex|all`): Claude Code, Cursor, Gemini CLI, Windsurf Cascade, Antigravity, and **OpenAI Codex** (`.codex/hooks.json` & `$CODEX_HOME/hooks.json`, auto-surfacing `/hooks` trust guidance in `init` and `doctor`).
  - Adds Codex V4A `apply_patch` (`*** Add/Update/Delete File:`, `*** Move to:`) & unified diff target-path extraction, array-valued `shell` command normalization, `.codex/hooks.json` + `.codex/config.toml` self-tamper protection, and comment-preserving lossless TOML MCP wrapping, `--proxy-remote`, and `unwrap`.
- **100% Local `127.0.0.1` Two-Stage Semantic Intent Judge & `policyVersion: 3` Conditional Engine (`src/core/intent-judge.ts`, `src/core/policy.ts`)**:
  - Zero-dependency `node:http` local model judge supporting `ollama` (`:11434`) and `openai-local` (`:1234` — llama.cpp / LM Studio / vLLM), **disabled by default** (`enabled: false`), strictly loopback-locked (`127.0.0.1`/`localhost`/`[::1]`), with Stage-1 deterministic fast gate (`0` HTTP calls for ordinary dev actions), pre-judge DLP + `SessionTaintTracker.scrubTaintedValues()` placeholder scrubbing, random anti-injection tags, LRU decision cache, `UserPromptSubmit` / `beforeSubmitPrompt` / `pre_user_prompt` goal anchoring, and `init --with-judge` / `--migrate` + `doctor` probing.
  - Declarative `policyVersion: 3` `rules[]` (`when -> then` across `tainted`, `toolName`, `toolCategory`, `path`, `domain`, `agentRole`, `phase`, `minDepth` with deterministic `block > prompt > judge > audit > allow` precedence), seamlessly reading legacy `v2` `.canarywirerc.json` files.
- **`schemaVersion: 3` Full-Control-Plane Ed25519 Lockfiles (`src/core/lockfile.ts`, `lock.ts`, `verify.ts`)**:
  - Pins canonical RFC 8785 digests of 6-client native hook configs (`hooks`), `.canarywirerc.json` (`policy`), and remote MCP `/mcp/<slug>` routes (`routes`) alongside MCP tools/prompts/resources and skills under one Ed25519 signature — catching `hook-config-tampered`, `policy-modified`, and `route-modified` drift in CI (`exit 2`).
- **Deterministic Reproducible `.vsix` `3.0.0` & Programmatic `tsup` Builds (`scripts/build-vscode.mjs`, `scripts/build-sea.mjs`, `tests/global-setup.ts`)**:
  - Eliminates internal `node_modules/tsup/dist/cli-default.js` coupling in favor of official programmatic `tsup` `build()`, fixes ZIP archive timestamps (`SOURCE_DATE_EPOCH` / deterministic UTC epoch) for byte-for-byte identical `.vsix` builds, and upgrades `packages/vscode-shield` to `3.0.0` with multi-agent lineage taint badges (`TAINTED (1 root + N subagents)`), semantic judge block details, and local `canarywire` PATH detection.

### Breaking Changes
- **Lockfile `schemaVersion: 1` removed; `schemaVersion: 3` is now default**: `canarywire lock` writes `schemaVersion: 3`. `canarywire verify` rejects `schemaVersion: 1` and prompts upgrading `schemaVersion: 2` (`canarywire lock --sign`), while offering a transitional `--allow-v2` flag (and `allow-v2: "true"` in `action.yml`).
- **Orthogonal `-f, --lockfile` vs `-o, --out` CLI contract & pure `stdout`**: Across all 12 commands, `-f, --lockfile` exclusively specifies the lockfile path (including `canarywire lock -f <path>`), while `-o, --out` exclusively writes command reports (JSON, SARIF, HTML, or text) and prints `Wrote <label>: <path>` exclusively to **`stderr`**. Mutually exclusive flags (e.g. `scan --wall-of-shame --demo`, `init --hook-only --wrap-only`, `lock --live --no-live`) fail fast with exit code `64`.

## [2.2.0] - 2026-12-27

### Added
- **5-Client Native Hook Matrix (`hook-adapter.ts`, `init --hooks`, `--hook-clients`)**:
  - Extends `canarywire hook` (`--client auto|claude|cursor|gemini|windsurf|antigravity`) and `canarywire init --hooks` / `unwrap` / `doctor` across **Claude Code**, **Cursor**, **Gemini CLI** (`.gemini/settings.json` `BeforeTool`/`AfterTool`), **Windsurf Cascade** (`.windsurf/hooks.json`, enforcing mandatory Exit Code `2` + `stderr` on pre-hook blocks), and **Antigravity** (`.agents/hooks.json`, enforcing strict camelCase protojson responses without unknown keys).
- **Zero-Sudo User-Space Background Service Manager (`canarywire service`)**:
  - `canarywire service install | uninstall | status` configures user-level login autostart for `canarywire daemon` without `sudo`/Administrator: macOS `~/Library/LaunchAgents/*.plist` (`launchctl`), Linux `~/.config/systemd/user/canarywire-daemon.service` (`systemctl --user` with container background fallback), and Windows `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` via `reg.exe` (zero inline PowerShell/C# AMSI latency).
  - `canarywire doctor` now checks `Daemon Autostart` status alongside all 5 native hook clients.
- **Self-Tamper Guard & Runtime Filesystem Capability Engine (`path-guard.ts`, `shell-guard.ts`, `policy.ts`)**:
  - Enabled by default (`--no-path-guard` to disable): blocks prompt-injected agents from overwriting or deleting `.canarywirerc.json`, `canarywire.lock.json`, `canarywire.baseline.json`, `~/.canarywire/**`, 5-client hook/MCP configs, `.git/hooks/**`, `.github/workflows/**`, `~/.ssh/**`, and shell startup profiles via structured file tools (`-32005` in MCP `wrap`/`proxy`) or shell redirection / `rm` / `sed -i` (`shell-control-file-tamper`).
  - Extends `.canarywirerc.json` with optional `runtime` capability rules (`selfTamperGuard`, `fsAllowWrite`, `fsDenyWrite`, `fsDenyRead`, `allowedDomains`, `deniedDomains`) and adds `POST /api/policy/rules` on `canarywire daemon` for persisting rules cleanly.
- **100% Opt-In Redacted HMAC-Signed Alert Webhooks (`webhook.ts`, `--webhook`, `--webhook-secret-env`)**:
  - Zero telemetry by default (0 network calls unless `--webhook <url>` or `alerts.webhooks` is explicitly configured); enforces HTTPS on non-loopback endpoints, applies secondary secret & `$HOME` redaction, auto-formats **Slack Block Kit**, **Discord Embeds**, **Feishu/Lark Cards**, or **Generic SIEM JSON**, signs payloads with `X-CanaryWire-Timestamp` + `X-CanaryWire-Signature: sha256=<hmac>`, and enforces 60s sliding-window deduplication + 20-msg/min rate limiting.
- **Universal Zero-Dependency IDE Status-Bar Shield Extension (`packages/vscode-shield`, `scripts/build-vscode.mjs`, `publish-vscode.yml`)**:
  - Ships a single-file `13.7 KB` CJS bundle (`34.0 KB` `.vsix` including `128×128` PNG icon & changelog, packaged via pure Node `node:zlib` OPC writer without `@vscode/vsce` bloat) compatible across **VS Code, Cursor, Windsurf, and Antigravity IDE**.
  - Auto-discovers `~/.canarywire/daemon.json` (`0600`, PID-checked, strict `http://127.0.0.1` SSE origin), renders live `CLEAN` / `TAINTED (N)` / `N APPROVALS` status-bar telemetry, and resolves `--mode prompt` pauses (`Deny` / `Allow Once` / `Allow Tool (Session)`) natively inside the editor.
- **`.gitignore`-Aware Target Scanning & Action Ed25519 Verification (`discover.ts`, `injection.ts`, `action.yml`)**:
  - `canarywire scan <dir>` now respects `.gitignore` rules by default (`--no-gitignore` to scan ignored paths) and refines `download-and-execute-instruction` to eliminate bare prose `` `curl | sh` `` false positives; `action.yml` adds `public-key` and `require-signature` inputs for Ed25519-signed lockfiles.

## [2.1.0] - 2026-12-27

### Added
- **Native AI Agent Hook Guard (`canarywire hook`)**:
  - Intercepts built-in tools (`Bash`, `Read`, `Write`, `Edit`, `WebFetch`, MCP) for **Claude Code** (`PreToolUse` / `PostToolUse`) and **Cursor** (`beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile` / `afterFileEdit`) via `stdin`/`stdout` JSON (`--client auto|claude|cursor`, `--strict-exit`).
  - Built-in **Shell Guard (`shell-guard.ts`)** blocks pipe-to-shell downloads, direct `.env` / `~/.ssh` uploads, env-dump egress, and reverse shells while keeping everyday local commands friction-free.
  - `PostToolUse` inspects returned outputs for hidden `U+E0000` Unicode Tags & indirect prompt injection, injecting `additionalContext` / `agent_message` warnings.
  - Dual-tier zero-plaintext cross-invocation taint persistence: in-memory daemon RAM (`/api/hook/taint/observe`, `/api/hook/taint/check`) when `canarywire daemon` is running, falling back seamlessly to a local `0600` keyed HMAC-SHA256 blind fingerprint cache (`src/core/taint-store.ts`).
- **Split-Exfil & Transformed Taint Hardening (`taint.ts`)**:
  - Adds detection for `reversed`, `rot13`, `base64url`, 3-offset aligned Base64, bounded `gzip-base64`, delimiter-obfuscated strings, and cross-call chunked exfiltration (`split-chunk`) with strict multi-call coverage thresholds to prevent false positives.
- **Daemon Multi-Upstream Reverse Proxy Router, Notifications & Audit Export (`daemon.ts`, `routes.ts`)**:
  - Mounts multiple remote Streamable HTTP / Legacy SSE MCP servers under a single `canarywire daemon` at `http://127.0.0.1:8788/mcp/<slug>` (`~/.canarywire/routes.json`, `--route slug=url`, `/api/routes`), stripping `X-CanaryWire-Token` before upstream forwarding and prefix-rewriting Legacy SSE `event: endpoint`.
  - Adds `/api/events/export?format=json|html` (strict-CSP dark export), Live Shield search box & mounted routes panel, Browser Notification API + audible chime + tab title alert, and macOS/Linux OS prompt notifications (`--no-notify` to disable).
- **Unified Onboarding (`init --hooks --proxy-remote --isolate --all-guards`, `unwrap`, `doctor`)**:
  - Idempotently installs/restores Claude Code & Cursor native hooks and rewritten daemon remote MCP URLs (always preserving pre-existing user hooks and original URLs), with `Agent Native Hooks` and `Daemon Proxy Routes` diagnostics in `canarywire doctor`.

## [2.0.0] - 2026-12-25

### Added
- **Outbound Tool Argument DLP Engine (`--dlp`, `--dlp-pattern`)**:
  - Scans `tools/call` arguments before execution in both `canarywire wrap` and `canarywire proxy` (`block | redact | audit | off`, inheriting from `--mode` by default).
  - Detects vendor API keys (Anthropic, OpenAI, GitHub, AWS, Google, Slack, Stripe, npm, HuggingFace), PEM private keys, database connection URIs with embedded passwords, JWTs, Base64-smuggled secrets, high-entropy credential-named fields, and custom regex rules (`-32002` on block; non-mutating `[REDACTED:<TAG>]` rewriting on redact).
- **Remote MCP Reverse Proxy Firewall (`canarywire proxy <url>`)**:
  - Local `127.0.0.1` transparent reverse proxy for Streamable HTTP (`2025-03-26`) and Legacy HTTP+SSE (`2024-11-05`) remote MCP servers, sharing `StdioMcpFirewall` with `wrap` (single & batch JSON-RPC, `Mcp-Session-Id`, streaming SSE output sanitization, `DELETE` teardown, `/_canarywire/health`).
  - Built-in SSRF & credential-leak protection: blocks cross-origin HTTP `3xx` redirects (`502`), blocks cross-origin SSE `event: endpoint` announcements, and rewrites same-origin SSE endpoints back through the local proxy.
  - Pagination-aware mid-session TOFU pinning across multi-page `tools/list` (`nextCursor`) responses.
- **Cross-Tool Session Taint Tracking (`taint.ts`, `--no-taint`)**:
  - Fingerprints high-signal secrets entering agent context via sensitive `tools/call` or `resources/read` targets (`.env*`, `~/.ssh/*`, `id_rsa`, `~/.aws/credentials`, `.npmrc`, `.kube/config`, `*.pem`/`*.key`) strictly in local memory and intercepts subsequent outbound exfiltration across plaintext, Base64, URL, and Hex encodings (`-32004`).
- **Local Control Daemon, Live Shield Web Dashboard & Interactive Approvals (`canarywire daemon`, `--mode prompt`)**:
  - Zero-dependency localhost control plane (`127.0.0.1:8788`) with real-time SSE dashboard (`CANARYWIRE LIVE SHIELD`), 256-bit token auth (`~/.canarywire/daemon.json`, `0600`), Host-header DNS-rebinding defense, and Origin CSRF defense.
  - Real-time `--mode prompt` interactive approval queue (`Allow Once`, `Allow Tool (Session)`, `Deny`) with fail-closed timeout (`--prompt-timeout`).
- **`schemaVersion: 2` Lockfiles & Native Ed25519 Signing (`lock --sign`, `verify --public-key`)**:
  - `canarywire lock --live` now locks `prompts/list` and `resources/list` alongside `tools/list` across both `stdio` and remote HTTP/SSE MCP servers (remaining backward-compatible with `schemaVersion: 1` lockfiles in `verify`, `wrap`, `proxy`, and `doctor`).
  - Pure `node:crypto` Ed25519 signing and verification over RFC 8785 canonical JSON (`--sign`, `--key`, `--public-key`, `--require-signature`), blocking tampering and untrusted key substitution.
- **OS-Native Process & Network Isolation (`--os-sandbox <off|auto|strict>`, `--isolate`)**:
  - Defense-in-depth process wrappers for `wrap` and `trap`: macOS Seatbelt (`/usr/bin/sandbox-exec` localhost-only socket rule + real `~/.ssh`/`~/.aws` VFS deny), Linux Bubblewrap (`bwrap` read-only rootfs, `--tmpfs` credential masking, `--die-with-parent`, `--unshare-net` airgap) / `unshare`, and Windows process-tree & scratch/env containment (`taskkill /T`, isolated `TEMP`/`TMP`, and strict ambient secret scrubbing).
  - `canarywire doctor` now inspects OS sandbox backend capabilities, `schemaVersion: 2` + Ed25519 lockfile status, and running `canarywire daemon` health.

## [1.0.0] - 2026-12-25

### Added
- **Zero-friction onboarding (`init` / `unwrap` / `doctor`)**:
  - `canarywire init [path]` wraps project-local (or `--global` machine-wide) `stdio` MCP server configs with `canarywire wrap`, creates a `.canarywire.bak` backup, stays strictly idempotent, installs a fenced, non-destructive Git `pre-commit` hook, and optionally scaffolds `.canarywirerc.json` + `canarywire.baseline.json` (`--with-baseline`).
  - `canarywire unwrap [path]` restores original `command`/`args` and removes only CanaryWire's fenced block from `.git/hooks/pre-commit`.
  - `canarywire doctor` checks runtime mode (Node vs standalone SEA), Git availability, wrapped vs unprotected `stdio` MCP server coverage, lockfile validity, policy/baseline config, and `pre-commit` hook status.
- **`--wall-of-shame --html` standalone dark report**: zero-dependency, CSP-hardened, XSS-escaped HTML report with summary ratio card, severity stats, rule leaderboard bars, and per-commit findings (supports `-o <file>`).
- **Historical MCP config snapshot auditing in `--wall-of-shame`**: runs full `inspectServer` checks on committed MCP configs (`mcp.json`, `.mcp.json`, `settings.json`, `config.toml`, etc.) and diffs against `<hash>^:<path>` so only newly introduced server rules (`pipe-to-shell`, `insecure-remote-url`, `overbroad-fs-root`, etc.) are blamed.
- **v1.0.0 Stability Contract & Open-Source Governance**: added `CHANGELOG.md`, `SECURITY.md`, and formal SemVer guarantees for CLI flags, exit codes (`0`, `1`, `2`, `64`), and JSON/lockfile/policy/baseline schemas.
- **SEA smoke coverage in Release workflow**: verifies `doctor --json` and `init --dry-run --json` on every standalone binary target (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`).

### Fixed
- Removed `DEP0190` deprecation warning in `tests/wall-of-shame.test.ts` by invoking `tsup` directly with Node when needed instead of `shell: true`.

## [0.7.0] - 2026-12-24

### Added
- **`canarywire scan --wall-of-shame`**: 100% local, zero-telemetry Git history dry-run audit using a single streaming `git log -p -U0` (`shell: false`), added-line attribution, noise filtering, secret masking, and dry-run exit code `0` (`2` only when `--fail-on` is passed). Inspired by `@jonlange_`.
- **Standalone Node.js SEA binaries** for Linux (`x64`, `arm64`), macOS (`arm64`, `x64`), and Windows (`x64`) with `SHA256SUMS.txt` and `Formula/canarywire.rb`.

### Fixed
- Decoded UTF-16LE/BE BOM text files in `readTextFile` to prevent false `hidden-unicode-control` alerts on Windows PowerShell output files.

## [0.6.0] - 2026-12-22

### Added
- **`canarywire wrap`**: transparent `stdio` MCP runtime firewall with `block | sanitize | audit` modes, `--allow-tool` / `--deny-tool` glob enforcement, `--lockfile` tool-schema verification, selective egress control, and NDJSON `--audit-log`.

## [0.5.0] - 2026-12-21

### Added
- Standalone dark-theme `--html` and SARIF 2.1.0 `--sarif` exports for `trap` and `verify` (with `-o <file>`).

## [0.4.0] - 2026-12-20

### Added
- `.canarywirerc.json` suppression policies with glob matching and auto-expiring ISO waivers.
- Line-independent, secret-free `canarywire.baseline.json` support (`--baseline` / `--update-baseline`).
- Official GitHub Action (`action.yml`) with SARIF Code Scanning upload support.
- Active `--probe-tools` `tools/call` probing in `trap`.

## [0.3.0] - 2026-12-18

### Added
- Remote Streamable HTTP / SSE MCP live probing for `lock` and `verify` without leaking auth headers.
- SARIF 2.1.0 report output for `scan`.

## [0.2.0] - 2026-12-16

### Added
- Initial public release with `scan`, `trap` (ephemeral ECDSA P-256 Root CA + fake `$HOME` + canary vault + user-space shims), `lock`, and `verify` (RFC 8785 JCS SHA-256 digests).
