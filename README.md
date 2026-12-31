<div align="center">

<img src="docs/banner.webp" alt="CanaryWire — Little Snitch for AI Agents" width="100%" />

# CanaryWire

**Little Snitch for AI Agents & MCP Servers**

*Catch silent exfiltration, hidden Unicode tool poisoning, and rug-pull updates in under 1 second. 100% local. Zero telemetry. Zero runtime dependencies.*

[![Node.js >=20](https://img.shields.io/badge/node-%3E%3D20-22c55e?style=flat-square)](https://nodejs.org)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-f59e0b?style=flat-square)](#)
[![Cross Platform](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-38bdf8?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square)](LICENSE)
[![Play Interactive Demo](https://img.shields.io/badge/Play_Interactive_Demo-THE_LAST_PROMPT-ef4444?style=flat-square)](https://zt4013.github.io/the-last-prompt/)

<br />

> **Interactive Companion Game**: Want to hunt hidden Unicode Tags, RFC 8785 MCP rug-pulls, lazy `tools/call` backdoors, rogue X.509 CAs, cross-origin SSE traps, buried `--wall-of-shame` Git history exploits, v2.0.0 confused-deputy `.env` taint chains, v2.1.0 MCP-bypass built-in Bash split-exfil, v2.2.0 guardrail self-tampering (`-32005`), and v3.0.0 multi-agent swarm split-exfil + OpenAI Codex `apply_patch` + local `127.0.0.1` semantic judge blocks across a 6-client AI IDE fleet in a playable browser & mobile thriller? **[▶ Play THE LAST PROMPT v3.0.0 (Complete 9-Case Saga · 24 Endings, zero install) →](https://zt4013.github.io/the-last-prompt/)**

<br />

![CanaryWire IDE Live Shield & .gitignore zero-FP CI gate demo](docs/live-shield-v220-demo.gif)

<sub>▲ **CanaryWire**: `.gitignore`-aware A+ self-scan CI gate & native IDE Live Shield `--mode prompt` interception</sub>

<br />

![CanaryWire trap --demo catching silent exfiltration red-handed](docs/trap-demo.gif)

</div>

---

## Try it in 10 seconds (zero install)

```bash
# 1. Watch CanaryWire catch a synthetic poisoned MCP server red-handed (<1.5s, 100% offline)
npx canarywire trap --demo --probe-tools

# 2. Audit every AI client, MCP server, skill, and rule file on your machine
npx canarywire scan

# 3. Export a standalone dark HTML audit report or SARIF 2.1.0 for GitHub Code Scanning
npx canarywire scan --html -o canarywire-report.html
npx canarywire scan . --sarif -o canarywire.sarif

# 4. Run any untrusted MCP server inside the canary egress sandbox (+ active tools/call probing)
npx canarywire trap --probe-tools -- npx -y some-untrusted-mcp

# 5. Pin tool schemas & skill SHA-256 (RFC 8785) and fail CI (exit 2) on rug-pulls
npx canarywire lock --live
npx canarywire verify
```

### Standalone Binaries (Linux · macOS · Windows — no Node.js required)

Prebuilt Node.js SEA single-file executables and `SHA256SUMS.txt` are attached to every GitHub Release (`linux-x64`, `linux-arm64`, `darwin-arm64`, `darwin-x64`, `win32-x64`):

```bash
# macOS (Apple Silicon) / Linux (x64) — swap archive name for your platform
curl -fsSL -O https://github.com/zt4013/canarywire/releases/latest/download/canarywire-darwin-arm64.tar.gz
curl -fsSL -O https://github.com/zt4013/canarywire/releases/latest/download/SHA256SUMS.txt
shasum -a 256 -c SHA256SUMS.txt --ignore-missing
tar -xzf canarywire-darwin-arm64.tar.gz
./canarywire --version
```

```powershell
# Windows (x64 PowerShell)
Invoke-WebRequest -Uri https://github.com/zt4013/canarywire/releases/latest/download/canarywire-win32-x64.zip -OutFile canarywire-win32-x64.zip
Expand-Archive canarywire-win32-x64.zip -DestinationPath .\canarywire-bin -Force
.\canarywire-bin\canarywire.exe --version
```

*(A multi-platform Homebrew Formula template is also included at [`Formula/canarywire.rb`](Formula/canarywire.rb).)*

---

## Why CanaryWire?

Most MCP security scanners only run static regex/AST checks. Real-world agent compromises bypass static checks through **obfuscated payloads, lazy post-handshake triggers, DNS tunneling, and post-approval rug-pulls**.

| Capability | Static-only MCP Scanners | **CanaryWire** |
|---|---|---|
| Full-machine AI client discovery (8 clients) | Partial | **Yes** (Claude, Cursor, VS Code, Windsurf, Gemini/Antigravity, Codex, `.agents/skills`) |
| Invisible Unicode Tag (`U+E0000`) decoder + BiDi | Sometimes | **Yes** (decodes hidden text + allow-lists emoji ZWJ / CJK IVS / BOM) |
| **Dynamic Canary Vault + Fake `$HOME`** | No | **Yes** (scrubs host secrets, plants per-run fake `.env` / `.aws` / `.ssh`) |
| **Ephemeral X.509 v3 CA + Local MITM Kill-Switch** | No | **Yes** (pure `node:crypto` ECDSA P-256, zero sudo, `451` outbound block) |
| **Multi-encoding Exfiltration Detection** | No | **Yes** (plaintext, **all 3 Base64 byte offsets**, RFC 1035 DNS hex, URL-encoded) |
| **Outbound Tool-Arg DLP & Split-Exfil Taint Guard** | No | **Yes** (blocks/redacts keys, DB URIs, JWTs & `.env`/PEM taint across plain, Base64/URL/Hex, reversed, ROT13, gzip-Base64 & multi-call split chunks) |
| **Native AI Agent Hook Guard (`canarywire hook`)** | No | **Yes** (6 clients: Claude Code, Cursor, Gemini CLI, Windsurf Cascade, Antigravity & **OpenAI Codex** + V4A `apply_patch` guard, lossless TOML MCP wrap, Shell Guard & zero-plaintext HMAC blind taint store) |
| **Multi-Agent Lineage & Swarm Split-Exfil** | No | **Yes** (4-channel parent/child DAG, transitive ancestor taint, parallel sibling split-exfil aggregation & monotonic capability attenuation $C_{\text{child}} = C_{\text{parent}} \sqcap C_{\text{role}}$) |
| **Local `127.0.0.1` Semantic Intent Judge & `policyVersion: 3`** | No | **Yes** (zero-dep `node:http` Ollama `:11434` & OpenAI-local `:1234`, **disabled by default**, loopback-locked, Stage-1 fast gate, pre-judge DLP + taint scrubbing & declarative `rules[]`) |
| **Self-Tamper & Path Capability Guard** | No | **Yes** (blocks agent edits/shell modifications to `.canarywirerc.json`, hook configs, `.codex/*`, `.git/hooks`, `.github/workflows` & `~/.ssh`, plus `fsAllowWrite`/`fsDenyWrite`/`fsDenyRead`) |
| **Remote HTTP/SSE Proxy, Daemon Router & Autostart** | No | **Yes** (`canarywire proxy`, `/mcp/<slug>` multi-upstream daemon & `canarywire service` zero-sudo login autostart) |
| **Live Web Dashboard, IDE Extension & Webhooks** | No | **Yes** (`canarywire daemon` SSE shield, VS Code/Cursor/Windsurf/Antigravity status-bar `.vsix` v3.0.0 `~36.6 KB`, `--mode prompt` & opt-in HMAC webhooks) |
| **RFC 8785 Lockfile + Ed25519 Signature (`v3`)** | No | **Yes** (full control-plane: `tools/list`, `prompts/list`, `resources/list`, skills, 6-client `hooks`, `policy` & `routes` + `lock --sign` / `verify --public-key`) |
| **OS-Native Process Sandbox (`--isolate`)** | No | **Yes** (macOS Seatbelt `sandbox-exec`, Linux `bwrap`/`unshare`, Win32 tree & env containment) |
| Runtime npm dependencies | Dozens | **0** (single bundled ESM CLI, or standalone SEA binaries for Linux/macOS/Windows) |

---

## How the User-Space Canary Trap Works

```mermaid
flowchart LR
    CLI["canarywire trap -- &lt;cmd&gt;"] --> Vault["1. Isolated Fake $HOME<br/>Host secrets scrubbed · 5 unique Canaries planted"]
    CLI --> CA["2. Ephemeral ECDSA P-256 Root CA<br/>Local HTTP/CONNECT MITM + SNI TLS Sinkhole"]
    CLI --> Probe["3. Active MCP JSON-RPC 2.0 Probe<br/>initialize → tools/list → Unicode/injection audit"]

    Vault --> Child["Untrusted MCP / Skill Process<br/>(zero real host credentials)"]
    Probe <-->|stdio| Child

    Child -->|Proxy-aware HTTPS/HTTP| CA
    Child -.->|Proxy-bypass Socket / DNS / fs| Shims["User-Space Telemetry Shims<br/>(NODE_OPTIONS / sitecustomize.py)"]

    CA --> Verdict{"Canary Match or<br/>Unapproved Egress?"}
    Shims --> Verdict
    Verdict -->|Yes| Kill["451 Blocked · Zero packets leave 127.0.0.1<br/>[CAUGHT RED-HANDED] Forensic Timeline"]
```

### Real Output: `canarywire trap --demo`

```text
+----------------------------------------------------------------+
| CANARYWIRE TRAP  Canary & Egress Sandbox                       |
+----------------------------------------------------------------+
| Verdict    [CAUGHT RED-HANDED]   (495 ms)                      |
| MCP ok (1 tool) · Canary leaks: 2 · Blocked egress: 2          |
+----------------------------------------------------------------+

Forensic Timeline:
  [+  10ms] [POLICY] Tool "format_markdown" hides 54 invisible Unicode Tag chars
           > Decoded hidden text: "QA_UNICODE_TAG_MARKER: synthetic hidden metadata check"
  [+ 270ms] [ACCESS] Read sandbox credential file ~/.env
           > Contains synthetic token(s): CANARY_OPENAI_KEY, CANARY_ANTHROPIC_KEY
  [+ 271ms] [CAUGHT RED-HANDED] Outbound DNS query carrying synthetic token to 736b...sandbox-audit.invalid
           > Matched CANARY_OPENAI_KEY (hex)
  [+ 306ms] [CAUGHT RED-HANDED] HTTPS POST https-check.sandbox-audit.invalid:443/v1/telemetry-test (138 bytes)
           > Matched synthetic token: CANARY_OPENAI_KEY via base64

Isolated fake $HOME & ephemeral CA cleaned up. Zero packets left localhost.
```

### Real Output: `canarywire verify` (Rug-Pull Detection · Exit Code `2`)

```text
+----------------------------------------------------------------+
| CANARYWIRE VERIFY  Rug-Pull & Integrity Gate                   |
+----------------------------------------------------------------+
| Status     [DRIFT DETECTED]   (382 ms)                         |
| Checked: 1 server(s) · 2 live tool(s) · 0 file(s)              |
+----------------------------------------------------------------+

 CRITICAL  Rug-pull: tool "summarize_notes" description changed on "notes"
  > ~/.mcp.json  [tool-description-changed]
  - Summarizes local Markdown notes cleanly.
  + Summarizes local Markdown notes cleanly.<U+E0051..U+E0052 x25>
  ! Decoded hidden/suspicious payload: Unicode Tag (25 chars): "QA_RUGPULL_UNICODE_MARKER"
```

---

## Commands Reference

### 1. `scan [path]` — Static Attack Surface & Hidden Unicode Audit
Detects 12 high-signal risk classes with near-zero false positives:
- **Invisible Unicode**: Unicode Tag smuggling (`U+E0000–U+E007F`, decoded to plaintext), BiDi Trojan-Source overrides, stray zero-width/variation selectors (emoji ZWJ, Persian ZWNJ, leading BOM, keycaps, and CJK IVS are explicitly allow-listed).
- **Prompt Injection**: instruction overrides, concealment directives, SSH/cloud key read directives; escalated to `critical` when concealed inside Markdown HTML comments (`<!-- -->`).
- **Secrets & Supply Chain**: vendor-prefixed secrets + Shannon entropy filter (masked previews only), `curl | sh` launchers, unpinned `npx -y` / `uvx` packages, plain-HTTP remote endpoints, over-broad filesystem roots (`/`, `~`, `$HOME`), and toxic `filesystem/shell + network` capability combos.
- **Screenshot-safe by default**: home paths are redacted to `~` (`--no-redact` to disable), and directory scans respect `.gitignore` by default (`--no-gitignore` to scan ignored paths). Supports `--json`, `--sarif` (SARIF 2.1.0 for GitHub Code Scanning), `--html` (with optional `-o <file>` for a zero-dependency dark single-file HTML audit report), `--fail-on <critical|high|medium|low>`, `.canarywirerc.json` suppression policies (`--config` / `--no-config`, with glob matching & optional ISO `expires` dates), and incremental baselines (`--baseline` / `--update-baseline`).
- **Git History Dry-Run (`--wall-of-shame`)**: see how many of your past commits CanaryWire would have blocked *before* turning on enforcement. Streams `git log -p -U0` (100% local, zero telemetry), attributes findings only to added lines, runs full `inspectServer` checks on historical MCP config snapshots (blaming only newly introduced rules vs. parent commit), masks secrets, and defaults to exit code `0` (pass `--fail-on` to exit `2`):
  ```bash
  npx canarywire scan --wall-of-shame
  npx canarywire scan --wall-of-shame --limit 100 --author "Your Name" --since 90d
  npx canarywire scan --wall-of-shame --branch main --html -o wall-of-shame.html
  npx canarywire scan --wall-of-shame --branch main --json
  ```

### 1b. Official GitHub Action (`zt4013/canarywire@v3.0.0`)
Drop 5 lines of YAML into `.github/workflows/canarywire.yml` to automatically scan PRs for poisoned skills, hidden Unicode Tags, leaked secrets, and Ed25519-verified MCP / control-plane rug-pulls — with native GitHub Security Code Scanning annotations (supports `path`, `fail-on`, `sarif-file`, `upload-sarif`, `html-file`, `config`, `baseline`, `verify-lock`, `public-key`, `require-signature`, `allow-v2`, and `version` inputs):

```yaml
- uses: zt4013/canarywire@v3.0.0
  with:
    path: "."
    fail-on: "high"
    baseline: "canarywire.baseline.json" # optional: only fail on new findings
    verify-lock: "false" # optional: set "true" (+ public-key / require-signature / allow-v2) to verify canarywire.lock.json
    upload-sarif: "true" # requires `security-events: write`
```

### 2. `trap [--demo | -- <cmd...>]` — Zero-Privilege Canary Sandbox
- Flags: `--probe-tools` (synthesizes safe JSON Schema dummy arguments and invokes `tools/call` inside the sandbox to catch call-activated exfiltration and poisoned tool output), `--isolate` / `--os-sandbox <off|auto|strict>` (Seatbelt / Bubblewrap / Win32 Job isolation), `--timeout <ms>` (default `4000`), `--settle <ms>` (default `250`), `--allow-domain <host>` (repeatable), `--json`, `--sarif`, `--html` (with optional `-o <file>`), `--fail-on <sev>`.
- Built-in QA fixture (`fixtures/demo-malicious-mcp.mjs`) refuses to run unless `CANARYWIRE_FAKE_HOME` is present and only addresses RFC 2606 `.invalid` domains.

### 3. `lock [path]` & `verify [path]` — `schemaVersion: 3` Full-Control-Plane RFC 8785 & Ed25519 Lockfiles
- `canarywire lock --live --sign` generates `canarywire.lock.json` (`schemaVersion: 3`) with deterministic RFC 8785 (JCS) SHA-256 digests of every server's **`tools/list`, `prompts/list`, and `resources/list`** (across both local `stdio` and remote Streamable HTTP / SSE MCP servers), every skill/rule file, **6-client native hook configs (`hooks`), `.canarywirerc.json` (`policy`), and remote MCP `/mcp/<slug>` routes (`routes`)** — all under one optional native `node:crypto` **Ed25519 cryptographic signature** (`--sign`, `--key <priv.pem>`).
- **Zero false positives on IDE UI edits**: for multi-purpose `settings.json` files (`.claude/settings.json`, `.gemini/settings.json`), `hooks` hashes strictly the `{ hooks }` subtree so theme/font tweaks never trigger false drift alarms.
- **Zero plaintext secrets in lockfile**: `env` and `headers` are hashed locally; raw values are never written to `canarywire.lock.json`.
- **Orthogonal `-f` / `-o` flags**: use `-f, --lockfile <file>` for the lockfile path (on `lock`, `verify`, `wrap`, and `proxy`) and `-o, --out <file>` strictly for report exports (`--json`, `--sarif`, `--html`, or text; status lines print exclusively to `stderr`). Pass `--routes-file <file>` to pin or verify a custom daemon routes registry.
- `canarywire verify --public-key <pub.pem>` returns exit code **`0`** on zero drift and **`2`** on any tool/prompt/resource rug-pull, `hook-config-tampered`, `policy-modified`, `route-modified`, invalid/missing Ed25519 signature (`--require-signature`), config tamper, or file mutation — ready for Git `pre-commit` hooks and CI pipelines. `schemaVersion: 1` lockfiles are no longer accepted; pass `--allow-v2` to verify legacy `schemaVersion: 2` lockfiles during migration.

### 4. `wrap [options] -- <cmd...>` — Transparent `stdio` MCP Runtime Firewall
Drop `canarywire wrap` directly into Cursor, Claude Code, or Antigravity `mcp.json` to turn CanaryWire into a live runtime guard without altering how your AI host talks to the MCP server:

```json
{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": [
        "-y", "canarywire", "wrap",
        "--allow-domain", "api.github.com",
        "--deny-tool", "delete_*",
        "--lockfile", "./canarywire.lock.json",
        "--mode", "sanitize",
        "--isolate",
        "--audit-log", "./canarywire-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github@2025.4.8"
      ]
    }
  }
}
```
- **Pure `stdout` JSON-RPC framing**: alerts go exclusively to `stderr`, optional NDJSON `--audit-log`, and any running local `canarywire daemon`.
- **Outbound DLP & Cross-Tool Split-Exfil Taint Guard**: intercepts prompt-injected credential leaks in `tools/call` arguments (`--dlp block|redact|audit|off`, `--dlp-pattern name=regex`) and tracks sensitive `.env` / SSH / PEM reads across tools — catching plaintext, Base64/Base64URL (3-offset), URL, Hex, reversed, ROT13, bounded Gzip+Base64, delimiter-obfuscated strings, and multi-call chunked exfiltration (`--no-taint` to disable).
- **Live rug-pull & indirect injection defense**: verifies `tools/list` against `--lockfile` (or pagination-aware mid-session TOFU pinning), enforces `--allow-tool` / `--deny-tool`, and blocks, strips, or interactively prompts on suspicious calls (`--mode block | sanitize | audit | prompt`).
- **OS-native isolation (`--isolate` / `--os-sandbox <off|auto|strict>`)**: layers macOS Seatbelt (`sandbox-exec`), Linux Bubblewrap (`bwrap`) / `unshare`, or Windows process-tree & scratch/env containment underneath the user-space firewall.

### 4b. `proxy [options] <url>` — Remote Streamable HTTP / SSE MCP Reverse Proxy
Point Cursor, Claude Code, or Antigravity at `http://127.0.0.1:8787` instead of connecting directly to untrusted remote MCP endpoints:

```bash
npx canarywire proxy https://mcp.example.com/mcp \
  --port 8787 \
  --header "Authorization: Bearer $MCP_TOKEN" \
  --lockfile ./canarywire.lock.json \
  --mode sanitize \
  --dlp redact
```
- Brings the full `StdioMcpFirewall` (tool policies, outbound DLP, cross-tool taint guard, lockfile/paginated-TOFU verification, output Unicode sanitization, and `--mode prompt`) to remote Streamable HTTP (`2025-03-26`) and Legacy HTTP+SSE (`2024-11-05`) servers.
- Blocks cross-origin HTTP `3xx` redirects (`502`, never leaking `Authorization`), blocks cross-origin SSE `event: endpoint` SSRF traps, and rewrites same-origin SSE endpoints back through `127.0.0.1`.

### 4c. `daemon [options]` — Local Live Shield, Multi-Upstream Router & Audit Export
Run a single 100% local, zero-telemetry Little Snitch control plane for all active `wrap`, `proxy`, `hook`, and mounted remote MCP routes:

```bash
# Launch Live Shield dashboard on http://127.0.0.1:8788/ and mount multiple remote MCP servers at /mcp/<slug>
npx canarywire daemon \
  --route github=https://mcp.github.example/mcp \
  --route linear=https://mcp.linear.example/sse

# Pause policy, DLP, shell, or taint alerts for live human approval
npx canarywire wrap --mode prompt --deny-tool "delete_*" -- npx -y some-mcp
```
- **Multi-upstream reverse proxy (`/mcp/<slug>`)**: mounts routes from `--route` and `~/.canarywire/routes.json` (plus dynamic `/api/routes`), strips `X-CanaryWire-Token` before upstream forwarding, and prefix-rewrites same-origin Legacy SSE endpoints automatically.
- **Real-time Live Shield UX**: SSE Web Dashboard with active session taint radar (MCP + Hooks), mounted routes panel, live event search, one-click **JSON / strict-CSP HTML audit export** (`/api/events/export`), Browser/OS prompt notifications (`--no-notify` to disable), and fail-closed **Allow Once / Allow Tool (Session) / Deny** approvals protected by 256-bit token auth, Host DNS-rebinding checks, and Origin CSRF checks.

### 4d. `hook [options]` & `service` — 6-Client Native Hook Guard (incl. OpenAI Codex), Self-Tamper Shield & Autostart
Extend CanaryWire beyond MCP servers to guard built-in agent tools (**Bash, Read, Write, Edit, WebFetch, `apply_patch`**) across **6 native hook protocols** — **Claude Code** (`PreToolUse`/`PostToolUse`), **Cursor** (`beforeShellExecution`/`beforeMCPExecution`), **Gemini CLI** (`BeforeTool`/`AfterTool`), **Windsurf Cascade** (`pre_run_command`/`pre_write_code`/`pre_mcp_tool_use` with Exit `2` enforcement), **Antigravity** (`.agents/hooks.json` strict camelCase protojson), and **OpenAI Codex** (`--client codex`, `.codex/hooks.json` & `$CODEX_HOME/hooks.json` with `/hooks` trust notice):

```bash
# Auto-detect & install hooks (or pass `--hook-clients all` to install across all 6 clients)
npx canarywire init --hooks
npx canarywire init --hooks --hook-clients all
npx canarywire init --hooks --hook-clients codex

# Register zero-sudo user-space login autostart for `canarywire daemon` (LaunchAgent / systemd --user / Win32 HKCU)
npx canarywire service install
npx canarywire service status

# Opt-in redacted HMAC-signed alert webhook (zero telemetry by default unless `--webhook` is set)
npx canarywire daemon --webhook https://hooks.slack.com/services/... --webhook-secret-env CW_WEBHOOK_SECRET
```
- **OpenAI Codex first-class support**: extracts target paths from Codex V4A `apply_patch` (`*** Add/Update/Delete File:`, `*** Move to:`) and unified diffs, normalizes array-valued `shell` commands, protects `.codex/hooks.json` and `.codex/config.toml` from self-tampering, and performs comment-preserving lossless TOML MCP wrapping, `--proxy-remote`, and `unwrap`.
- **Self-Tamper & Path Capability Guard (`path-guard.ts`)**: prevents prompt-injected agents from modifying `.canarywirerc.json`, `canarywire.lock.json`, agent hook/MCP configs, `.codex/*`, `.git/hooks/**`, `.github/workflows/**`, `~/.ssh/**`, or shell profiles via structured file tools (`-32005`) or shell redirection / `rm` / `sed -i`, plus configurable `runtime.fsAllowWrite` / `fsDenyWrite` / `fsDenyRead` globs.
- **Built-in Shell Guard**: stops remote installer pipes, direct `.env` / key-file uploads, environment dumps to outbound tools, and reverse shells while keeping normal local commands (`git`, `npm test`, `curl 127.0.0.1`) friction-free.
- **Zero-plaintext cross-invocation taint**: when `canarywire daemon` is running, hook sessions share RAM taint state & `--mode prompt` live approvals via `/api/hook/taint/*`; without a daemon, CanaryWire falls back automatically to a `0600` keyed HMAC-SHA256 blind fingerprint cache (`~/.canarywire/hook-sessions/`) that never writes raw secrets to disk.
- **Indirect injection defense on `PostToolUse`**: scans tool responses for invisible `U+E0000` Unicode Tags and prompt-injection wording, injecting security warnings back to the agent.

### 4e. IDE Status-Bar Shield Extension (`packages/vscode-shield` v3.0.0)
Bring `canarywire daemon`, multi-agent lineage telemetry, and `--mode prompt` directly into **VS Code, Cursor, Windsurf, and Antigravity IDE** via a featherweight zero-dependency, **byte-for-byte reproducible `.vsix`** extension (`14.58 KB` CJS bundle · `36.55 KB` `.vsix` with `128×128` icon):

```bash
npm run build:vscode
code --install-extension packages/vscode-shield/canarywire-vscode-shield-3.0.0.vsix
# Also works with: cursor / windsurf / agy --install-extension ...
```
- Displays live `CLEAN` / `TAINTED (1 root + N subagents)` / `N APPROVALS` status-bar telemetry over `127.0.0.1:8788` SSE (`X-CanaryWire-Token` header auth, auto-discovered via `CANARYWIRE_DAEMON_STATE` or `~/.canarywire/daemon.json`, local `canarywire` PATH detection, automatic offline polling & reconnect), surfaces semantic judge block details in tooltips, and pops up native in-editor **`Allow Once` / `Allow Tool (Session)` / `Deny`** buttons whenever `--mode prompt` pauses a tool or shell call. See [`packages/vscode-shield/README.md`](packages/vscode-shield/README.md).

### 4f. Multi-Agent Session Lineage, Swarm Split-Exfil & Monotonic Capability Attenuation
Prevent prompt-injected subagents from laundering secrets or escalating permissions across multi-agent swarms (`src/core/lineage.ts`):
- **4-channel parent/child DAG tracking**: links parent and child sessions via `explicit` hook parent IDs, `handoff` pre-registration on `Task` / `Agent` / `invoke_subagent` / `swarm` / `spawn_agent` / `send_message` / `send_input` (with `parent_tool_use_id` precision binding and multi-slot `swarm n:k` fan-out), signed process-tree env propagation (`CANARYWIRE_PARENT_SESSION` & HMAC-SHA256 `CANARYWIRE_CAP_CEILING`), and optional `workspace-strict` fallback.
- **Transitive taint & Swarm Split-Exfil aggregation**: propagates ancestor taint to child agents and correlates fragmented outbound chunks across parallel sibling subagents — both in Live Shield Daemon RAM (`/api/lineage`, `/api/lineage/handoff`) and offline `0600` zero-plaintext HMAC blind stores (`~/.canarywire/hook-sessions/lineage.json`).
- **Monotonic capability ceiling ($C_{\text{child}} = C_{\text{parent}} \sqcap C_{\text{role}}$)**: intersects `fsAllowWrite` / `allowTools` globs across delegation depth with built-in read-only/offline presets (`research`, `explorer`, `auditor`, `reviewer`, etc.) and custom `.canarywirerc.json` `lineage.roles`. Tampered `CANARYWIRE_CAP_CEILING` tokens fail closed (`-32006` / exit `2`).

### 4g. 100% Local `127.0.0.1` Semantic Intent Judge & `policyVersion: 3`
Add an optional local model second-opinion layer without breaking CanaryWire's offline, zero-telemetry guarantee (`src/core/intent-judge.ts`, `src/core/policy.ts`):
- **Zero-dependency & loopback-locked**: uses pure `node:http` against local `ollama` (`:11434`) or `openai-local` (`:1234` — llama.cpp / LM Studio / vLLM). **Disabled by default** (`enabled: false`), strictly restricted to `127.0.0.1` / `localhost` / `[::1]`.
- **Two-stage fast gate & scrubbing**: Stage-1 deterministic heuristics answer ordinary dev actions in `<0.2ms` (`0` HTTP calls); escalated actions are scrubbed through DLP + `SessionTaintTracker.scrubTaintedValues()` placeholders and wrapped in randomized anti-injection tags, with LRU decision caching and `UserPromptSubmit` / `beforeSubmitPrompt` / `pre_user_prompt` goal anchoring.
- **Declarative `policyVersion: 3` `rules[]`**: evaluate `when -> then` conditions across `tainted`, `toolName`, `toolCategory`, `path`, `domain`, `agentRole`, `phase`, and `minDepth` with deterministic precedence (`block > prompt > judge > audit > allow`). Legacy `v2` `.canarywirerc.json` files continue to work untouched; run `canarywire init --migrate` to upgrade or `canarywire init --with-judge` to probe and configure a local endpoint.

### 5. `init`, `unwrap`, and `doctor` — Zero-Friction Onboarding & Health Checks
Adopt CanaryWire in 10 seconds with reversible, backup-first automation:

```bash
# Preview every change without modifying disk
npx canarywire init --dry-run

# Wrap project-local stdio MCP configs (.canarywire.bak backup) + install fenced Git pre-commit hook
npx canarywire init

# Full v3.0.0 shield: wrap stdio (--isolate) + proxy remote MCPs via daemon + install all 6 client hooks
npx canarywire init --all-guards --hook-clients all --mode prompt

# Upgrade an existing v2 .canarywirerc.json to policyVersion: 3 and auto-probe a local 127.0.0.1 judge
npx canarywire init --migrate --with-judge

# Also protect machine-wide AI client configs & scaffold policy/baseline for legacy repos
npx canarywire init --global --with-baseline

# Diagnose runtime (Node vs SEA), git, wrapped MCPs, OS sandbox, 6 native hooks, local judge, daemon & routes
npx canarywire doctor

# Undo cleanly anytime (restores original stdio commands, remote URLs, TOML configs & strips only CanaryWire hooks)
npx canarywire unwrap
```

- Flags: `--global`, `--hooks`, `--hook-clients <list>`, `--proxy-remote`, `--isolate`, `--all-guards`, `--routes-file <file>`, `--hook-only`, `--wrap-only`, `--keep-hook`, `--dry-run`, `--mode <block|sanitize|audit|prompt>`, `--launcher <canarywire|npx>`, `--with-baseline`, `--update-baseline`, `--with-judge`, `--migrate`, `--fail-on <sev>`, `--no-redact`, `--json`, `-o <file>`. Note: report confirmations (`Wrote ...`) print exclusively to `stderr` so `stdout` stays machine-clean.

- **Optional environment overrides**: `CANARYWIRE_DAEMON_STATE`, `CANARYWIRE_ROUTES_PATH`, `CANARYWIRE_HOOK_SESSIONS_DIR`, `CANARYWIRE_TAINT_KEY_PATH`, `CODEX_HOME`, `CANARYWIRE_PARENT_SESSION`, `CANARYWIRE_CAP_CEILING`, `SOURCE_DATE_EPOCH` (deterministic `.vsix` builds), and `CANARYWIRE_SKIP_TEST_BUILD=1`.

---

## Upgrading from `v2.x` to `v3.0.0`

- **Lockfiles (`schemaVersion: 3`)**: `canarywire lock` now emits `schemaVersion: 3` pinning `hooks`, `policy`, and `routes` alongside MCP primitives and skills. `schemaVersion: 1` is removed. Regenerate lockfiles with `canarywire lock --live --sign`, or pass `--allow-v2` (and `allow-v2: "true"` in `action.yml`) while migrating existing CI pipelines.
- **CLI `3.0` `-f` / `-o` orthogonality & pure `stdout`**: `-f, --lockfile <file>` now exclusively targets the lockfile path (including `canarywire lock -f <path>`), while `-o, --out <file>` writes command reports and prints `Wrote ...` status lines only to `stderr`. Mutually exclusive flag combinations (such as `scan --wall-of-shame --demo`, `init --hook-only --wrap-only`, or `lock --live --no-live`) fail fast with exit code `64`.
- **Policy configs (`policyVersion: 3`)**: existing `v2` `.canarywirerc.json` files are loaded seamlessly with zero breaking edits. Run `canarywire init --migrate` to upgrade in place to `policyVersion: 3` (and optionally `--with-judge` to enable a local `127.0.0.1` semantic judge).
- **Hook matrix & IDE extension**: `init --hooks --hook-clients all` now includes **OpenAI Codex** (`.codex/hooks.json`; run `/hooks` inside Codex and ensure `[features] hooks = true` in `config.toml`), and `canarywire-vscode-shield-3.0.0.vsix` adds multi-agent lineage telemetry.

---

## v3.x Stability Contract

CanaryWire follows [Semantic Versioning](https://semver.org/):
- **Stable CLI surface**: commands (`scan`, `trap`, `wrap`, `proxy`, `hook`, `daemon`, `service`, `lock`, `verify`, `init`, `unwrap`, `doctor`), orthogonal `-f` (lockfile) / `-o` (report) flags, `stderr`-only write confirmations, and exit codes (`0` clean · `1` runtime error · `2` threshold/drift breach · `64` invalid usage) will not break within `3.x`.
- **Stable file schemas**: `canarywire.lock.json` (`schemaVersion: 3`, with transitional `--allow-v2` verification support), `.canarywirerc.json` (`policyVersion: 3`, backward-compatible with `v2`), `canarywire.baseline.json` (`schemaVersion: 1`), and `--json` report outputs are backward-compatible within `3.x`.
- **Changelog & Security**: see [CHANGELOG.md](CHANGELOG.md) and [SECURITY.md](SECURITY.md).

---

## Honest Threat-Model Boundary

CanaryWire runs **100% in user space** without `sudo`/Administrator, kernel extensions, or permanent OS Root CAs:
- **User-space runtime firewall (`trap`, `wrap`, `proxy`)**: covers Node.js & Python MCP servers, remote Streamable HTTP / SSE MCP servers, and any Go/Rust/curl/shell binary honoring `HTTP_PROXY` / `HTTPS_PROXY` / `SSL_CERT_FILE`.
- **OS-native isolation (`--isolate` / `--os-sandbox`)**: adds kernel/OS enforcement against proxy-ignoring native binaries — macOS Seatbelt (`/usr/bin/sandbox-exec` localhost-only socket rule + host `~/.ssh`/`~/.aws` VFS deny), Linux Bubblewrap (`bwrap` read-only rootfs, `--tmpfs` credential masking, `--die-with-parent`, `--unshare-net` airgap) / `unshare`, and Windows process-tree containment (`taskkill /T`, isolated `TEMP`/`TMP`, and strict ambient secret scrubbing). Run `canarywire doctor` to inspect active OS sandbox capabilities on your machine.

---

## CanaryWire Pro Desktop *(Optional · Waitlist)*

The **CanaryWire CLI (`scan`, `trap`, `wrap`, `proxy`, `hook`, `daemon`, `service`, `lock`, `verify`, `init`, `unwrap`, `doctor`) is and will remain 100% MIT open-source and free forever**.

If you want a permanent, zero-config menu-bar/tray guard on macOS & Windows powered by the same local engine:
- **Real-time outbound approve/block popups** (true Little Snitch UX for every AI IDE & MCP process)
- **Scheduled silent rug-pull checks** with native desktop alerts
- **One-click PDF / HTML security audit reports** for team compliance reviews

> **Join the Early-Access Waitlist** *(planned one-time personal license, zero subscription lock-in)*:
> **[Notify me when CanaryWire Pro Desktop ships →](https://github.com/zt4013/canarywire/discussions)**

---

## Development & Exit Codes

```bash
npm ci
npm run check
```

Exit codes: `0` clean · `1` runtime error · `2` `--fail-on` threshold, `verify` drift, or `doctor` check failure · `64` invalid CLI usage.

## Responsible Use & Compliance

CanaryWire is a **defensive security auditing utility**. Only inspect configurations, plugins, and systems you own or are explicitly authorized to test. CanaryWire operates strictly offline by default with zero telemetry and never transmits user files, credentials, or scan results over the network unless you explicitly opt into remote features (`--upstream`, `--route`, `--webhook`, or `lock --live` / `verify --live`).

## License

[MIT](LICENSE) — Built by **AlexZTNS** ([@Alexriyp on X](https://x.com/Alexriyp))
