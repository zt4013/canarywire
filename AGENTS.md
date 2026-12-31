# AGENTS.md — CanaryWire Coding Agent Guide

## Build & Verification Loop

- **Runtime**: Node.js `>=20` (`.nvmrc` pins `22`).
- **Targeted test**: `npx vitest run tests/<name>.test.ts` — `tests/global-setup.ts` automatically rebuilds `dist/cli.js` whenever `src/**`, `package.json`, or `tsup.config.ts` is newer than `dist/cli.js`.
- **Full pre-push gate**: `npm run check` (runs `typecheck`, `build`, `build:vscode`, `test`, and the self-dogfood scan gate `node dist/cli.js scan . --fail-on low --ascii`). On Windows PowerShell 5.1 where `npm.ps1` is blocked, invoke `npm.cmd` / `npx.cmd` instead.
- **Zero-finding dogfood invariant**: `canarywire scan . --fail-on low` scans this repository (including `AGENTS.md`, `README.md`, and `fixtures/`) and must always score `A+ (100/100)` with `0` findings. In tests, construct synthetic vendor tokens or invisible Unicode payloads programmatically (e.g., joined segments or `toTagChars(...)`) rather than embedding raw literals.

## Hard Architectural Invariants

- **Zero runtime dependencies**: Do not add `"dependencies"` to root `package.json` or `packages/vscode-shield/package.json`. Use Node built-ins (`node:*`) bundled into `dist/cli.js` (`node20` ESM) and `packages/vscode-shield/out/extension.js` (`node18` CJS, `engines.vscode: "^1.82.0"`).
- **100% local & zero telemetry by default**: Never introduce implicit outbound network requests. Remote calls are permitted only when explicitly requested by the user (`--upstream`, `--route`, `--webhook`, or `lock --live` / `verify --live`). Strip `X-CanaryWire-Token` before forwarding any request upstream.
- **Protocol framing purity**:
  - `wrap` and `hook` reserve `stdout` strictly for MCP JSON-RPC frames or client hook JSON responses; write human diagnostics and alert banners only to `stderr` or `--audit-log`.
  - Antigravity hook responses must emit strict camelCase protojson with no unknown keys; Windsurf pre-hook blocks must exit with code `2` and `stderr` reason.
- **Cross-platform subprocess safety**: Always spawn external processes with `shell: false` (and `windowsHide: true` for background helpers). On Windows, use `reg.exe` / `taskkill.exe` directly rather than inline PowerShell or C# P/Invoke to avoid Defender AMSI latency.
- **SemVer `3.x` CLI contract**: Preserve exit codes (`0` clean, `1` runtime error, `2` security finding / drift / deny threshold, `64` invalid CLI usage). `-f, --lockfile` always targets the lockfile path, `-o, --out` always writes command reports (confirmations to `stderr`, never `stdout`). Every new flag in `src/cli.ts` must be registered in `COMMAND_ALLOWED_FLAGS` and documented in `HELP`.
