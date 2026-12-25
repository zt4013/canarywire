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
| `1.x` | Yes (active security fixes) |
| `< 1.0.0` | No — please upgrade to `1.0.0` or later |

## Security Architecture & Honest Boundaries

- **100% local, zero telemetry**: CanaryWire makes zero outbound telemetry requests and never uploads configs, code, secrets, or reports.
- **Zero runtime npm dependencies**: Distributed as a single bundled ESM file (and checksummed Node.js SEA standalone binaries).
- **Secret handling**: Reports, terminal outputs, `--wall-of-shame`, baselines, and `canarywire.lock.json` never persist raw secrets. Matched values are masked or SHA-256 hashed locally.
- **HTML/Terminal output safety**: Untrusted strings pass through `visualize` / `sanitizeForTerminal` and strict `escapeHtml` with a restrictive CSP (`default-src 'none'; style-src 'unsafe-inline'`).
- **User-space sandbox boundary**: `canarywire trap` and `canarywire wrap` operate entirely in user space (no `sudo`/Administrator or kernel extensions). Statically compiled native binaries that issue raw syscalls while ignoring proxy environment variables and OS CA bundles are outside the user-space sandbox guarantee; run such binaries inside an OS container or VM network namespace.
