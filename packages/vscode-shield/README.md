# CanaryWire Live Shield — IDE Extension (`packages/vscode-shield`)

**Zero-dependency Little Snitch status bar & native `--mode prompt` approval popups for VS Code, Cursor, Windsurf, and Antigravity IDE.**

- **100% Local & Zero Telemetry**: Connects exclusively to `127.0.0.1` via Node's built-in `node:http` Server-Sent Events (`/api/stream`), authenticated with the ephemeral `0600` token in `~/.canarywire/daemon.json`. Remote or non-localhost daemon URLs are rejected automatically so tokens can never leak off-box.
- **Live Taint & Threat Status Bar**:
  - `$(shield) CanaryWire: Offline` — click to launch `canarywire daemon`, install zero-sudo login autostart (`canarywire service install`), or run `init --all-guards`.
  - `$(shield) CanaryWire: CLEAN` — active MCP/hook session count, mounted `/mcp/<slug>` routes, and blocked threat tally.
  - `$(flame) CanaryWire: TAINTED (1 root + N subagents)` — turns red immediately when any MCP tool or native agent hook reads sensitive credentials, surfacing multi-agent lineage taint propagation and semantic intent judge block details in the tooltip.
  - `$(bell-dot) CanaryWire: N APPROVALS` — pulses warning/error color whenever `--mode prompt` pauses an AI tool call.
- **In-Editor Approval Prompts**: Approve (`Allow Once`, `Allow Tool (Session)`) or `Deny` paused tool/shell calls directly inside your IDE notification toast or QuickPick menu (`CanaryWire: Open Live Shield Control Menu`) without switching to a browser tab.
- **Local CLI Discovery & Reproducible Packaging**: Detects local `canarywire` binaries on `PATH` for offline launch actions and ships as a **byte-for-byte reproducible `.vsix`** (`14.58 KB` CJS bundle, `36.55 KB` `.vsix` with `128×128` icon, 0 runtime npm dependencies, VS Code `^1.82.0`).

---

## Download or Build (`.vsix`)

Prebuilt `canarywire-vscode-shield-3.0.0.vsix` (`36.55 KB`) is attached to [GitHub Releases](https://github.com/zt4013/canarywire/releases/latest), or build locally from the repository root:

```bash
npm ci
npm run build:vscode
```

This produces `packages/vscode-shield/canarywire-vscode-shield-3.0.0.vsix` (deterministic archive timestamps via `SOURCE_DATE_EPOCH`). Install it in one command into any VS Code-compatible AI IDE:

```bash
# VS Code
code --install-extension packages/vscode-shield/canarywire-vscode-shield-3.0.0.vsix

# Cursor
cursor --install-extension packages/vscode-shield/canarywire-vscode-shield-3.0.0.vsix

# Windsurf
windsurf --install-extension packages/vscode-shield/canarywire-vscode-shield-3.0.0.vsix

# Antigravity IDE
agy --install-extension packages/vscode-shield/canarywire-vscode-shield-3.0.0.vsix
```

Or open the Extensions pane (`Ctrl+Shift+X` / `Cmd+Shift+X`) -> **`...` menu** -> **Install from VSIX...**.

---

## Quick Start

1. Start the local control plane (or register zero-sudo login autostart):
   ```bash
   npx canarywire daemon
   # or:
   npx canarywire service install
   ```
2. Enable interactive prompt mode across your workspace MCPs and native agent hooks:
   ```bash
   npx canarywire init --all-guards --mode prompt
   ```
3. Watch the bottom-right status bar switch to **`CanaryWire: CLEAN`** and approve or block suspicious agent actions right inside your editor.

## Settings

| Setting | Default | Description |
|---|---|---|
| `canarywire.daemonStatePath` | `""` | Custom path to `daemon.json` (defaults to `CANARYWIRE_DAEMON_STATE` or `~/.canarywire/daemon.json`). |
| `canarywire.daemonUrl` | `""` | Optional localhost URL override (`http://127.0.0.1:8788`). |
| `canarywire.promptNotifications` | `true` | Show native IDE `Allow Once` / `Allow Tool (Session)` / `Deny` popups on `--mode prompt`. |
| `canarywire.blockNotifications` | `true` | Show IDE warning toast when CanaryWire blocks a `critical` or `high` threat. |

## Publishing to Open VSX & VS Code Marketplace

Automated publishing runs via [`.github/workflows/publish-vscode.yml`](../../.github/workflows/publish-vscode.yml) on every `v*` tag or manual `workflow_dispatch`:

1. **Open VSX Registry** (powers Cursor, Windsurf, Antigravity & VSCodium):
   - Sign in at https://open-vsx.org with GitHub, claim namespace `zt4013`, create an Access Token, and add it as GitHub Secret **`OPEN_VSX_TOKEN`**.
2. **VS Code Marketplace**:
   - Create publisher `zt4013` at https://marketplace.visualstudio.com/manage, generate an Azure DevOps PAT with **`Marketplace (Manage)`** scope, and add it as GitHub Secret **`VSCE_PAT`**.

## License

MIT — [github.com/zt4013/canarywire](https://github.com/zt4013/canarywire)
