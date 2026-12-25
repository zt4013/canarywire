# CanaryWire Roadmap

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
  - Support `--dry-run`, `--yes`, `--hook-only`, `--wrap-only`, `--baseline`, `--mode <block|sanitize|audit>`, and `--json`.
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
- Add full `CHANGELOG.md` (`v0.1.0` → `v1.0.0`) and `SECURITY.md` (responsible disclosure policy).

### 4. Release-Grade Distribution — ✅ Ready for Tag `v1.0.0`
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
