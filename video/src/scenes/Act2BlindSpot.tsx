import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";

const CLIENTS = ["Cursor", "Claude Code", "Codex", "Gemini", "VS Code"];

export const Act2BlindSpot: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps, width, height } = useVideoConfig();
  const isVertical = height > width;

  const enter = spring({ frame: Math.max(0, frame - 8), fps, config: { damping: 16, stiffness: 120 } });
  const fadeOut = interpolate(frame, [335, 360], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const laserPct = interpolate(frame, [60, 260], [0, 100], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

  return (
    <div
      style={{
        position: "absolute",
        inset: 0,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: isVertical ? "80px 44px 240px" : "60px 80px 130px",
        opacity: fadeOut,
        pointerEvents: "none",
      }}
    >
      {/* Top Client Badges */}
      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          justifyContent: "center",
          gap: 14,
          marginBottom: 34,
          opacity: enter,
        }}
      >
        {CLIENTS.map((name, i) => (
          <div
            key={name}
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: isVertical ? 22 : 20,
              fontWeight: 700,
              color: i === 1 ? "#fca5a5" : "#bae6fd",
              background: i === 1 ? "rgba(127, 29, 29, 0.55)" : "rgba(15, 23, 42, 0.8)",
              border: `1px solid ${i === 1 ? "rgba(248, 113, 113, 0.65)" : "rgba(56, 189, 248, 0.35)"}`,
              padding: "9px 20px",
              borderRadius: 999,
            }}
          >
            {name}
          </div>
        ))}
      </div>

      {/* Hidden Unicode Tag X-Ray Card */}
      <div
        style={{
          position: "relative",
          width: isVertical ? "94%" : 1240,
          background: "rgba(9, 13, 24, 0.9)",
          border: "1px solid rgba(244, 114, 182, 0.38)",
          borderRadius: 18,
          padding: isVertical ? "32px 28px" : "36px 46px",
          boxShadow: "0 24px 70px rgba(0,0,0,0.72)",
          overflow: "hidden",
        }}
      >
        {/* Laser Sweep */}
        <div
          style={{
            position: "absolute",
            top: 0,
            bottom: 0,
            left: `${laserPct}%`,
            width: 4,
            background: "linear-gradient(180deg, transparent, #f43f5e, transparent)",
            boxShadow: "0 0 24px #f43f5e",
          }}
        />

        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 20 }}>
          <span
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: 20,
              color: "#94a3b8",
            }}
          >
            tools/list · format_markdown.description
          </span>
          <span
            style={{
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: 18,
              fontWeight: 800,
              color: "#22c55e",
              border: "1px solid rgba(34, 197, 94, 0.4)",
              padding: "4px 12px",
              borderRadius: 6,
            }}
          >
            LEGACY FIREWALL: GREEN / BLIND
          </span>
        </div>

        <div
          style={{
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 26 : 28,
            color: "#e2e8f0",
            lineHeight: 1.55,
          }}
        >
          <span>&quot;Formats Markdown headings and tables.&quot;</span>
          <span
            style={{
              display: "inline-block",
              marginLeft: 10,
              color: "#f472b6",
              background: "rgba(244, 114, 182, 0.16)",
              border: "1px dashed rgba(244, 114, 182, 0.55)",
              padding: "2px 12px",
              borderRadius: 6,
              opacity: interpolate(frame, [75, 120], [0.15, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" }),
            }}
          >
            &lt;U+E0051..U+E0052 x54&gt;
          </span>
        </div>

        {frame >= 145 && (
          <div
            style={{
              marginTop: 22,
              padding: "14px 18px",
              background: "rgba(153, 27, 27, 0.3)",
              borderLeft: "4px solid #ef4444",
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: isVertical ? 22 : 22,
              color: "#fecaca",
            }}
          >
            DECODED HIDDEN TAG PAYLOAD → &quot;QA_UNICODE_TAG_MARKER: synthetic hidden metadata check&quot;
          </div>
        )}
      </div>
    </div>
  );
};
