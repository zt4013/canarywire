import React from "react";
import { interpolate, useCurrentFrame, useVideoConfig } from "remotion";
import { TerminalWindow, type TerminalLine } from "../components/TerminalWindow";
import { CAPTURED_FOOTAGE } from "../data/captured";

export const Act4ScanVerify: React.FC = () => {
  const frame = useCurrentFrame();
  const { width, height } = useVideoConfig();
  const isVertical = height > width;

  const fadeOut = interpolate(frame, [485, 510], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const showVerify = frame >= 220;

  const scanLines: TerminalLine[] = [
    { text: "$ npx canarywire scan --demo", tone: "cmd", delayFrames: 5 },
    {
      text: `Security Score   ${CAPTURED_FOOTAGE.scan.grade}   (${CAPTURED_FOOTAGE.scan.score}/100)`,
      tone: "critical",
      delayFrames: 30,
    },
    {
      text: `Clients: ${CAPTURED_FOOTAGE.scan.clients.length} · MCP servers: ${CAPTURED_FOOTAGE.scan.counts.servers} · Critical: ${CAPTURED_FOOTAGE.scan.severityCounts.critical} · High: ${CAPTURED_FOOTAGE.scan.severityCounts.high}`,
      tone: "warn",
      delayFrames: 52,
    },
    {
      text: "CRITICAL  Invisible Unicode Tag characters in SKILL.md:8 (decoded plaintext)",
      tone: "high",
      delayFrames: 82,
    },
    {
      text: "HIGH      OpenAI API key hard-coded in .cursor/mcp.json (sk-p… masked)",
      tone: "high",
      delayFrames: 108,
    },
    {
      text: "CRITICAL  curl … | sh remote code launcher in MCP server config",
      tone: "high",
      delayFrames: 132,
    },
  ];

  const firstDescDrift = CAPTURED_FOOTAGE.verify.drifts.find((d) => d.kind === "tool-description-changed");
  const addedToolDrift = CAPTURED_FOOTAGE.verify.drifts.find((d) => d.kind === "tool-added");

  const verifyLines: TerminalLine[] = [
    { text: "$ npx canarywire lock --live && npx canarywire verify", tone: "cmd", delayFrames: 10 },
    {
      text: `[DRIFT DETECTED]  Exit Code ${CAPTURED_FOOTAGE.verify.exitCode} · ${CAPTURED_FOOTAGE.verify.counts.drifts} drift(s) in ${CAPTURED_FOOTAGE.verify.durationMs} ms`,
      tone: "critical",
      delayFrames: 42,
    },
    {
      text: firstDescDrift ? `CRITICAL  ${firstDescDrift.title}` : "CRITICAL  Rug-pull: tool description changed",
      tone: "high",
      delayFrames: 70,
    },
    {
      text: `- ${firstDescDrift?.before ?? "Summarizes local Markdown notes cleanly."}`,
      tone: "diffRemove",
      delayFrames: 98,
    },
    {
      text: `+ Summarizes local Markdown notes cleanly.<U+E0051..U+E0052 x25>`,
      tone: "diffAdd",
      delayFrames: 122,
    },
    {
      text: `! Decoded hidden payload: ${firstDescDrift?.hiddenPayload ?? 'Unicode Tag: "QA_RUGPULL_UNICODE_MARKER"'}`,
      tone: "tag",
      delayFrames: 150,
    },
    {
      text: addedToolDrift ? `CRITICAL  ${addedToolDrift.title}  [tool-added]` : "CRITICAL  Unauthorized tool added",
      tone: "high",
      delayFrames: 185,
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
      <div style={{ textAlign: "center", marginBottom: 24 }}>
        <div
          style={{
            fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
            fontSize: isVertical ? 24 : 21,
            color: "#38bdf8",
            letterSpacing: 4,
            fontWeight: 700,
          }}
        >
          {showVerify ? "RFC 8785 CANONICAL FINGERPRINTS · RUG-PULL CI GATE" : "ALL-CLIENT ATTACK SURFACE AUDIT"}
        </div>
        <div
          style={{
            fontFamily: "Inter, system-ui, -apple-system, Segoe UI, sans-serif",
            fontSize: isVertical ? 50 : 56,
            fontWeight: 900,
            color: "#ffffff",
            marginTop: 6,
          }}
        >
          {showVerify ? "Lock & Verify Tool Schemas" : "Scan Your Machine in Seconds"}
        </div>
      </div>

      {!showVerify ? (
        <TerminalWindow
          key="scan"
          title="canarywire scan --demo  ·  8 AI clients supported"
          lines={scanLines}
          startFrame={0}
          width={isVertical ? "98%" : 1420}
          fontSize={isVertical ? 20 : 22}
          badgeText="GRADE F · 0/100"
          badgeColor="#dc2626"
        />
      ) : (
        <TerminalWindow
          key="verify"
          title="canarywire verify  ·  RFC 8785 JCS SHA-256 diff"
          lines={verifyLines}
          startFrame={220}
          width={isVertical ? "98%" : 1440}
          fontSize={isVertical ? 19 : 21}
          badgeText="EXIT CODE 2 · RUG-PULL BLOCKED"
          badgeColor="#dc2626"
        />
      )}
    </div>
  );
};
