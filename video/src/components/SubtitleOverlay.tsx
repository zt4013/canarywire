import React from "react";
import { interpolate, useCurrentFrame, useVideoConfig } from "remotion";

export interface CaptionCue {
  startFrame: number;
  endFrame: number;
  text: string;
}

const CUES: CaptionCue[] = [
  {
    startFrame: 8,
    endFrame: 235,
    text: "At 3:14 AM, your AI coding agent isn't sleeping. That 'free' MCP plugin just read your .env file...",
  },
  {
    startFrame: 245,
    endFrame: 590,
    text: "...and slipped your keys through a normal HTTPS call. Static scanners miss obfuscated payloads.",
  },
  {
    startFrame: 605,
    endFrame: 950,
    text: "Meet CanaryWire — Little Snitch for AI agents. Drop any untrusted MCP server into a canary sandbox.",
  },
  {
    startFrame: 951,
    endFrame: 1340,
    text: "We plant fake secrets, intercept every outbound packet locally, and catch silent exfiltration red-handed.",
  },
  {
    startFrame: 1355,
    endFrame: 1620,
    text: "Scan every AI client on your machine in seconds.",
  },
  {
    startFrame: 1621,
    endFrame: 1850,
    text: "Lock tool schemas with RFC 8785 fingerprints — and kill rug-pull updates before they execute.",
  },
  {
    startFrame: 1865,
    endFrame: 2150,
    text: "100% local. Zero telemetry. Open-source today. Try CanaryWire before your agents leak first.",
  },
];

export const SubtitleOverlay: React.FC = () => {
  const frame = useCurrentFrame();
  const { width, height } = useVideoConfig();
  const isVertical = height > width;

  const active = CUES.find((c) => frame >= c.startFrame && frame <= c.endFrame);
  if (!active) return null;

  const fadeIn = interpolate(frame, [active.startFrame, active.startFrame + 8], [0, 1], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const fadeOut = interpolate(frame, [active.endFrame - 8, active.endFrame], [1, 0], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const opacity = Math.min(fadeIn, fadeOut);

  return (
    <div
      style={{
        position: "absolute",
        left: 0,
        right: 0,
        bottom: isVertical ? 140 : 44,
        display: "flex",
        justifyContent: "center",
        padding: "0 48px",
        pointerEvents: "none",
        opacity,
      }}
    >
      <div
        style={{
          maxWidth: isVertical ? 940 : 1380,
          background: "rgba(2, 6, 23, 0.82)",
          border: "1px solid rgba(251, 191, 36, 0.28)",
          borderRadius: 12,
          padding: isVertical ? "18px 28px" : "13px 26px",
          color: "#f8fafc",
          fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif",
          fontSize: isVertical ? 34 : 28,
          fontWeight: 600,
          lineHeight: 1.35,
          textAlign: "center",
          boxShadow: "0 12px 32px rgba(0, 0, 0, 0.65)",
        }}
      >
        {active.text}
      </div>
    </div>
  );
};
