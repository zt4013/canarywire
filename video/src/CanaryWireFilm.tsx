import React from "react";
import { AbsoluteFill, Audio, Sequence, staticFile } from "remotion";
import { CyberScene3D } from "./components/CyberScene3D";
import { SubtitleOverlay } from "./components/SubtitleOverlay";
import audioManifest from "./data/audio-manifest.json";
import { Act1Hook } from "./scenes/Act1Hook";
import { Act2BlindSpot } from "./scenes/Act2BlindSpot";
import { Act3TrapHero } from "./scenes/Act3TrapHero";
import { Act4ScanVerify } from "./scenes/Act4ScanVerify";
import { Act5Outro } from "./scenes/Act5Outro";

interface AudioClip {
  id: string;
  src: string;
  startFrame: number;
  text: string;
}

interface ManifestData {
  ambient: string | null;
  clips: AudioClip[];
}

export const CanaryWireFilm: React.FC = () => {
  const manifest = audioManifest as ManifestData;

  return (
    <AbsoluteFill style={{ backgroundColor: "#020306", overflow: "hidden" }}>
      {/* Continuous 3D WebGL backdrop synced to frame */}
      <CyberScene3D />

      {/* Subtle scanline texture overlay */}
      <div
        style={{
          position: "absolute",
          inset: 0,
          backgroundImage:
            "repeating-linear-gradient(0deg, rgba(255,255,255,0.015) 0px, rgba(255,255,255,0.015) 1px, transparent 1px, transparent 3px)",
          pointerEvents: "none",
        }}
      />

      {/* Audio Track: Dark-synth bed + synthesized English narration */}
      {manifest.ambient && <Audio src={staticFile(manifest.ambient)} volume={0.34} />}
      {manifest.clips.map((clip) => (
        <Sequence key={clip.id} from={clip.startFrame}>
          <Audio src={staticFile(clip.src)} volume={0.95} />
        </Sequence>
      ))}

      {/* 5-Act 75-second (2250 frames @ 30fps) Storyline */}
      <Sequence from={0} durationInFrames={240}>
        <Act1Hook />
      </Sequence>
      <Sequence from={240} durationInFrames={360}>
        <Act2BlindSpot />
      </Sequence>
      <Sequence from={600} durationInFrames={750}>
        <Act3TrapHero />
      </Sequence>
      <Sequence from={1350} durationInFrames={510}>
        <Act4ScanVerify />
      </Sequence>
      <Sequence from={1860} durationInFrames={390}>
        <Act5Outro />
      </Sequence>

      {/* Synchronized English Subtitles */}
      <SubtitleOverlay />
    </AbsoluteFill>
  );
};
