# CanaryWire 75-Second Launch Film (Remotion + 3D)

Render-ready Remotion + `@react-three/fiber` 3D launch film embedding live outputs captured directly from `../dist/cli.js` (`scan --demo`, `trap --demo`, and `lock --live` / `verify --live` exit-2 diff).

## Compositions
- `CanaryWireLaunch1080p`: `1920x1080` · 30fps · 75s (2250 frames) — GitHub README / YouTube / X / Hacker News
- `CanaryWireShorts`: `1080x1920` · 30fps · 75s (2250 frames) — Shorts / TikTok / Reels / Bilibili vertical

## Commands

```bash
npm install
npm run capture        # re-capture live CLI outputs into src/data/captured.ts
npm run audio          # regenerate ambient synth + English TTS clips into public/audio/
npm run studio         # open interactive Remotion preview UI
npm run render         # export out/canarywire_launch_75s_1080p.mp4
npm run render:shorts  # export out/canarywire_launch_75s_shorts.mp4
```
