# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **CanaryWire** — including sandbox bypasses, credential leaks in reports/lockfiles, XSS in generated HTML reports, command-injection issues, or false-negative evasion bugs in core detectors — please report it responsibly:

1. **Preferred**: Open a private report via [GitHub Security Advisories](https://github.com/zt4013/canarywire/security/advisories/new).
2. **Alternative**: Open a minimal, non-weaponized issue only if the bug is not sensitive, or reach out via X (`@Alexriyp`).

Please avoid posting working exploit payloads against active users in public issues before a fix is available.

### What to Include
- CanaryWire version (`canarywire --version`) and install method (npm / `npx` / standalone SEA binary)
- Operating system, architecture, and Node.js version (if applicable)
- Minimal reproduction steps or sanitized sample fixture
- Expected vs. actual security outcome

We aim to acknowledge reports within **72 hours** and coordinate a fix + advisory promptly.

## Supported Versions

| Version | Supported |
| --- | --- |
| `3.x` | Yes (active feature & security fixes) |
| `2.x` | Security fixes only |
| `1.x` | Security fixes only |
| `< 1.0.0` | No — please upgrade to `3.0.0` or later |

## Security Architecture & Honest Boundaries

- **100% local, zero telemetry by default**: CanaryWire makes zero outbound telemetry requests and never uploads configs, code, secrets, or reports. Optional alert webhooks (`--webhook`) are strictly opt-in, enforce HTTPS on non-loopback targets, scrub secrets & `$HOME` to `[REDACTED]`, and sign payloads with `HMAC-SHA256` (`X-CanaryWire-Signature`).
- **Zero runtime npm dependencies**: Distributed as a single bundled ESM file, checksummed 5-platform Node.js SEA standalone binaries, and a zero-dependency local-only IDE `.vsix` extension (`packages/vscode-shield`, enforcing PID liveness & strict `http://127.0.0.1` SSE origin so daemon tokens never leak externally).
- **Secret & blind taint handling**: Reports, terminal outputs, `--wall-of-shame`, baselines, `canarywire.lock.json` (`schemaVersion: 3` + Ed25519 signing, transitional `--allow-v2`), and short-lived native hook stores (`~/.canarywire/hook-sessions/*.json`, `0600` keyed HMAC-SHA256 shingles) never persist raw secrets to disk.
- **Anti-self-tamper & path capability guard**: `path-guard.ts` (`-32005`) and `shell-guard.ts` (`shell-control-file-tamper`) block prompt-injected agents from modifying `.canarywirerc.json`, `canarywire.lock.json`, 6-client hook/MCP configs (incl. `.codex/*`), `.git/hooks/**`, `.github/workflows/**`, `~/.ssh/**`, and shell startup profiles.
- **HTML/Terminal output safety**: Untrusted strings pass through `visualize` / `sanitizeForTerminal` and strict `escapeHtml` with a restrictive CSP (`default-src 'none'; style-src 'unsafe-inline'`).
- **User-space & OS-native sandbox boundary**: `trap`, `wrap`, and `proxy` run in user space without `sudo`/Administrator. Passing `--isolate` (`--os-sandbox auto|strict`) layers OS-native containment — macOS Seatbelt (`/usr/bin/sandbox-exec`), Linux Bubblewrap (`bwrap`) / `unshare`, and Windows process-tree + isolated scratch/env scrubbing (`canarywire doctor` reports exact host capabilities). Stock Windows lacks unprivileged network namespaces without admin/WFP, and multi-call 1-character/semantic LLM paraphrasing remains an inherent side channel.
