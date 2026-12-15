import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";

export const Act1Hook: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps, width, height } = useVideoConfig();
  const isVertical = height > width;

  const titleEnter = spring({ frame: Math.max(0, frame - 25), fps, config: { damping: 14, stiffness: 120 } });
  const fadeOut = interpolate(frame, [215, 240], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

  // Clock ticks from 03:14:07 -> 03:14:09
  const sec = 7 + Math.floor(frame / 90);
  const clockStr = `03:14:0${sec}`;

  // Red leak packet counter
  const leakedBytes = Math.min(248, Math.floor(interpolate(frame, [55, 190], [0, 248], { extrapolateLeft: "clamp", extrapolateRight: "clamp" })));

  return (
    <div
      style={{
        position: "absolute",
        inset: 0,
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        padding: isVertical ? "90px 56px 260px" : "64px 88px 140px",
        opacity: fadeOut,
        pointerEvents: "none",
      }}
    >
      {/* Top Status Bar */}
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div
          style={{
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 34 : 30,
            fontWeight: 700,
            color: "#f87171",
            letterSpacing: 3,
            background: "rgba(127, 29, 29, 0.35)",
            border: "1px solid rgba(239, 68, 68, 0.45)",
            padding: "8px 20px",
            borderRadius: 10,
          }}
        >
          ● {clockStr} UTC
        </div>
        <div
          style={{
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 24 : 22,
            color: "#94a3b8",
            background: "rgba(15, 23, 42, 0.72)",
            border: "1px solid rgba(148, 163, 184, 0.25)",
            padding: "8px 18px",
            borderRadius: 10,
          }}
        >
          ~/.env → OUTBOUND HTTPS · {leakedBytes} B
        </div>
      </div>

      {/* Center Kinetic Callout */}
      <div
        style={{
          alignSelf: "center",
          textAlign: "center",
          transform: `translateY(${interpolate(titleEnter, [0, 1], [40, 0])}px) scale(${interpolate(titleEnter, [0, 1], [0.92, 1])})`,
          opacity: titleEnter,
        }}
      >
        <div
          style={{
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 26 : 22,
            letterSpacing: 6,
            color: "#fca5a5",
            fontWeight: 700,
            marginBottom: 16,
          }}
        >
          UNTRUSTED MCP PLUGIN DETECTED
        </div>
        <div
          style={{
            fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif",
            fontSize: isVertical ? 82 : 96,
            fontWeight: 900,
            letterSpacing: -2,
            color: "#ffffff",
            textShadow: "0 0 48px rgba(239, 68, 68, 0.65)",
            lineHeight: 1.04,
          }}
        >
          SILENT EXFILTRATION
        </div>
      </div>

      <div style={{ height: 24 }} />
    </div>
  );
};
