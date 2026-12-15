import React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { TerminalWindow, type TerminalLine } from "../components/TerminalWindow";
import { CAPTURED_FOOTAGE } from "../data/captured";

export const Act3TrapHero: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps, width, height } = useVideoConfig();
  const isVertical = height > width;

  const fadeOut = interpolate(frame, [725, 750], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });

  const stampPop = spring({
    frame: Math.max(0, frame - 360),
    fps,
    config: { damping: 12, stiffness: 180 },
  });

  const timelineLines: TerminalLine[] = [
    { text: "$ npx canarywire trap --demo", tone: "cmd", delayFrames: 18 },
    {
      text: `Verdict   [CAUGHT RED-HANDED]   (${CAPTURED_FOOTAGE.trap.durationMs} ms) · Canary leaks: ${CAPTURED_FOOTAGE.trap.counts.canaryLeaks} · Blocked egress: ${CAPTURED_FOOTAGE.trap.counts.blockedRequests}`,
      tone: "warn",
      delayFrames: 75,
    },
    ...CAPTURED_FOOTAGE.trap.timeline.flatMap((ev, idx): TerminalLine[] => {
      const startAt = 135 + idx * 72;
      const badge = ev.isCanaryHit ? "[CAUGHT RED-HANDED]" : `[${ev.tag}]`;
      const tone: TerminalLine["tone"] = ev.isCanaryHit
        ? "critical"
        : ev.tag === "POLICY" || ev.tag === "ACCESS"
          ? "warn"
          : "high";
      return [
        {
          text: `[+${String(ev.offsetMs).padStart(4, " ")}ms] ${badge} ${ev.summary}`,
          tone,
          delayFrames: startAt,
        },
        {
          text: `          › ${ev.detail}`,
          tone: ev.isCanaryHit ? "tag" : "dim",
          delayFrames: startAt + 18,
        },
      ];
    }),
    {
      text: "✓ Isolated fake $HOME & ephemeral CA cleaned up. Zero packets left localhost.",
      tone: "good",
      delayFrames: 460,
    },
  ];

  return (
    <div
      style={{
        position: "absolute",
        inset: 0,
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        padding: isVertical ? "70px 34px 230px" : "44px 70px 130px",
        opacity: fadeOut,
        pointerEvents: "none",
      }}
    >
      {/* Hero Header */}
      <div style={{ textAlign: "center", marginBottom: 24 }}>
        <div
          style={{
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 24 : 21,
            color: "#fbbf24",
            letterSpacing: 4,
            fontWeight: 700,
          }}
        >
          EPHEMERAL X.509 CA · FAKE $HOME · LOCAL MITM KILL-SWITCH
        </div>
        <div
          style={{
            fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif",
            fontSize: isVertical ? 54 : 60,
            fontWeight: 900,
            color: "#ffffff",
            marginTop: 6,
          }}
        >
          Meet CanaryWire
        </div>
      </div>

      {/* Live Captured Trap Terminal */}
      <TerminalWindow
        title="canarywire trap --demo  ·  zero-privilege canary sandbox"
        lines={timelineLines}
        startFrame={10}
        width={isVertical ? "98%" : 1440}
        fontSize={isVertical ? 19 : 21}
        badgeText={frame >= 360 ? "451 BLOCKED · CAUGHT RED-HANDED" : "SANDBOX ACTIVE"}
        badgeColor={frame >= 360 ? "#dc2626" : "#d97706"}
      />

      {/* Dramatic Stamp Overlay */}
      {frame >= 360 && frame < 680 && (
        <div
          style={{
            marginTop: 22,
            transform: `scale(${interpolate(stampPop, [0, 1], [1.45, 1])})`,
            opacity: stampPop,
            border: "3px solid #ef4444",
            background: "rgba(127, 29, 29, 0.85)",
            color: "#ffffff",
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 28 : 26,
            fontWeight: 900,
            letterSpacing: 3,
            padding: "10px 28px",
            borderRadius: 10,
            boxShadow: "0 0 36px rgba(239, 68, 68, 0.65)",
          }}
        >
          CANARY MATCHED VIA HEX + BASE64 · ZERO PACKETS ESCAPED
        </div>
      )}
    </div>
  );
};
