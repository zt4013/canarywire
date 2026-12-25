# CanaryWire Roadmap

## Next Release (`v0.7.0`)

### `--wall-of-shame` Flag (Git History / Commit Audit) — ✅ Implemented
- **Origin**: Inspired by an X thread with Jon Lange (`@jonlange_`) on 2026-12-23 — *"I'd want to see how many of my own commits his tool would block before turning it on."*
- **Goal**: Let users run CanaryWire retroactively against their own Git commit history (dry-run / audit mode before enabling strict blocking) and output a humorous yet actionable "Wall of Shame" report.
- **Implemented Scope**:
  - Added `canarywire scan --wall-of-shame` with `--limit <n>` (default `200`), `--since <expr>`, `--author <pattern>`, `--branch <ref>` (default `HEAD`), `--all`, `--json`, and dry-run exit code semantics (`0` by default; `2` when `--fail-on` is passed and commits would be blocked).
  - Streams `git log -p -U0 --no-color --no-ext-diff --no-merges` (`shell: false`) and attributes findings only to added lines so unrelated follow-up edits are never blamed.
  - Skips binary diffs, files larger than `1 MB`, and noisy lockfiles/build directories (`node_modules/`, `dist/`, `*.lock`, etc.).
  - Masks secrets and outputs a top-rules leaderboard plus per-commit breakdown; 100% local, zero telemetry.
- **Release Note Credit**: Shoutout to `@jonlange_` for sparking the idea.
