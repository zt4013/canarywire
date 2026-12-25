# Changelog

All notable changes to **CanaryWire** are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and starting with `v1.0.0`, CanaryWire adheres to [Semantic Versioning](https://semver.org/).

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
