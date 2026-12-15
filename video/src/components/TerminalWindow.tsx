import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";

export interface TerminalLine {
  text: string;
  tone?: "plain" | "dim" | "cmd" | "critical" | "high" | "warn" | "good" | "diffRemove" | "diffAdd" | "tag";
  delayFrames?: number;
}

interface TerminalWindowProps {
  title: string;
  lines: TerminalLine[];
  startFrame?: number;
  width?: number | string;
  badgeText?: string;
  badgeColor?: string;
  fontSize?: number;
}

const TONE_STYLE: Record<NonNullable<TerminalLine["tone"]>, React.CSSProperties> = {
  plain: { color: "#e2e8f0" },
  dim: { color: "#94a3b8" },
  cmd: { color: "#38bdf8", fontWeight: 700 },
  critical: { color: "#fef2f2", backgroundColor: "#b91c1c", padding: "2px 8px", borderRadius: 4, fontWeight: 800 },
  high: { color: "#f87171", fontWeight: 700 },
  warn: { color: "#fbbf24", fontWeight: 700 },
  good: { color: "#34d399", fontWeight: 700 },
  diffRemove: { color: "#fca5a5", backgroundColor: "rgba(185, 28, 28, 0.25)", padding: "2px 8px", borderRadius: 4 },
  diffAdd: { color: "#86efac", backgroundColor: "rgba(21, 128, 61, 0.25)", padding: "2px 8px", borderRadius: 4 },
  tag: { color: "#f472b6", fontWeight: 700 },
};

export const TerminalWindow: React.FC<TerminalWindowProps> = ({
  title,
  lines,
  startFrame = 0,
  width = 1280,
  badgeText,
  badgeColor = "#ef4444",
  fontSize = 23,
}) => {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const localFrame = Math.max(0, frame - startFrame);

  const enter = spring({
    frame: localFrame,
    fps,
    config: { damping: 16, stiffness: 130, mass: 0.9 },
  });

  const translateY = interpolate(enter, [0, 1], [48, 0]);
  const scale = interpolate(enter, [0, 1], [0.95, 1]);
  const opacity = interpolate(localFrame, [0, 10], [0, 1], { extrapolateRight: "clamp" });

  return (
    <div
      style={{
        width,
        background: "rgba(9, 13, 24, 0.92)",
        border: "1px solid rgba(148, 163, 184, 0.24)",
        borderRadius: 18,
        boxShadow: "0 30px 90px rgba(0, 0, 0, 0.72), 0 0 40px rgba(245, 158, 11, 0.12)",
        overflow: "hidden",
        transform: `translateY(${translateY}px) scale(${scale})`,
        opacity,
        backdropFilter: "blur(12px)",
      }}
    >
      {/* Window Title Bar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          padding: "14px 22px",
          background: "rgba(15, 23, 42, 0.96)",
          borderBottom: "1px solid rgba(148, 163, 184, 0.16)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ width: 13, height: 13, borderRadius: "50%", background: "#ef4444", display: "inline-block" }} />
          <span style={{ width: 13, height: 13, borderRadius: "50%", background: "#f59e0b", display: "inline-block" }} />
          <span style={{ width: 13, height: 13, borderRadius: "50%", background: "#22c55e", display: "inline-block" }} />
          <span
            style={{
              marginLeft: 14,
              color: "#cbd5e1",
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: 18,
              fontWeight: 600,
              letterSpacing: 0.4,
            }}
          >
            {title}
          </span>
        </div>
        {badgeText && (
          <div
            style={{
              background: badgeColor,
              color: "#ffffff",
              fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
              fontSize: 16,
              fontWeight: 800,
              padding: "5px 14px",
              borderRadius: 6,
              letterSpacing: 1,
            }}
          >
            {badgeText}
          </div>
        )}
      </div>

      {/* Terminal Body */}
      <div
        style={{
          padding: "24px 28px",
          fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
          fontSize,
          lineHeight: 1.58,
          whiteSpace: "pre-wrap",
          wordBreak: "break-word",
        }}
      >
        {lines.map((line, i) => {
          const appearAt = line.delayFrames ?? i * 8;
          const lineAlpha = interpolate(localFrame, [appearAt, appearAt + 6], [0, 1], {
            extrapolateLeft: "clamp",
            extrapolateRight: "clamp",
          });
          const lineShift = interpolate(localFrame, [appearAt, appearAt + 6], [8, 0], {
            extrapolateLeft: "clamp",
            extrapolateRight: "clamp",
          });
          if (localFrame < appearAt) return null;
          const style = TONE_STYLE[line.tone ?? "plain"];
          return (
            <div
              key={i}
              style={{
                opacity: lineAlpha,
                transform: `translateX(${lineShift}px)`,
                marginBottom: 7,
              }}
            >
              <span style={style}>{line.text}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
};
