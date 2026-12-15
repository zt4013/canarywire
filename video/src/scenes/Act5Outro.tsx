import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";

export const Act5Outro: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps, width, height } = useVideoConfig();
  const isVertical = height > width;

  // Main outro card: frames 0..300; CRT Glitch Easter Egg: frames 300..390 (72s..75s)
  const isEasterEgg = frame >= 300;
  const cardPop = spring({ frame, fps, config: { damping: 15, stiffness: 120 } });
  const glitchOffset = isEasterEgg ? Math.sin(frame * 2.3) * 6 : 0;

  if (isEasterEgg) {
    const eggAlpha = interpolate(frame, [300, 312, 375, 390], [0, 1, 1, 0], {
      extrapolateLeft: "clamp",
      extrapolateRight: "clamp",
    });
    return (
      <div
        style={{
          position: "absolute",
          inset: 0,
          background: "rgba(3, 5, 10, 0.94)",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          padding: 60,
          opacity: eggAlpha,
          transform: `translateX(${glitchOffset}px)`,
        }}
      >
        <div
          style={{
            border: "1px solid rgba(56, 189, 248, 0.55)",
            padding: "42px 54px",
            borderRadius: 14,
            background: "rgba(9, 13, 24, 0.96)",
            textAlign: "center",
            boxShadow: "0 0 60px rgba(56, 189, 248, 0.2)",
          }}
        >
          <div
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: isVertical ? 22 : 20,
              color: "#38bdf8",
              letterSpacing: 4,
              marginBottom: 14,
            }}
          >
            &gt; TRANSMISSION_INTERCEPT // NEXT_WORLD
          </div>
          <div
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: isVertical ? 54 : 64,
              fontWeight: 900,
              color: "#ffffff",
              letterSpacing: 3,
              textShadow: "3px 0 #ef4444, -3px 0 #38bdf8",
            }}
          >
            THE LAST PROMPT
          </div>
          <div
            style={{
              marginTop: 18,
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: isVertical ? 24 : 24,
              color: "#fbbf24",
            }}
          >
            Playable Cyber-Audit Thriller Demo · Coming Feb 2027
          </div>
        </div>
      </div>
    );
  }

  return (
    <div
      style={{
        position: "absolute",
        inset: 0,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: isVertical ? "80px 44px 230px" : "60px 80px 130px",
        transform: `scale(${interpolate(cardPop, [0, 1], [0.94, 1])})`,
        opacity: cardPop,
      }}
    >
      <div
        style={{
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize: isVertical ? 24 : 22,
          color: "#fbbf24",
          letterSpacing: 5,
          fontWeight: 700,
          marginBottom: 18,
        }}
      >
        100% LOCAL · ZERO TELEMETRY · MIT OPEN SOURCE
      </div>

      <div
        style={{
          fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif",
          fontSize: isVertical ? 96 : 114,
          fontWeight: 900,
          letterSpacing: -3,
          color: "#ffffff",
          textShadow: "0 0 60px rgba(251, 191, 36, 0.4)",
          marginBottom: 28,
        }}
      >
        CanaryWire
      </div>

      {/* Copy-Paste Install Pill */}
      <div
        style={{
          background: "rgba(9, 13, 24, 0.92)",
          border: "2px solid rgba(251, 191, 36, 0.65)",
          borderRadius: 14,
          padding: isVertical ? "22px 34px" : "20px 42px",
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize: isVertical ? 32 : 34,
          fontWeight: 700,
          color: "#38bdf8",
          boxShadow: "0 20px 60px rgba(0, 0, 0, 0.65)",
          marginBottom: 30,
        }}
      >
        npx canarywire trap --demo
      </div>

      <div
        style={{
          display: "flex",
          gap: 20,
          flexWrap: "wrap",
          justifyContent: "center",
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize: isVertical ? 22 : 21,
          color: "#cbd5e1",
        }}
      >
        <span>✓ scan (8 AI clients)</span>
        <span>·</span>
        <span>✓ trap (canary sandbox)</span>
        <span>·</span>
        <span>✓ lock &amp; verify (RFC 8785)</span>
      </div>
    </div>
  );
};
