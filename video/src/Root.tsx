import React from "react";
import { Composition } from "remotion";
import { CanaryWireFilm } from "./CanaryWireFilm";

export const RemotionRoot: React.FC = () => {
  return (
    <>
      <Composition
        id="CanaryWireLaunch1080p"
        component={CanaryWireFilm}
        durationInFrames={2250}
        fps={30}
        width={1920}
        height={1080}
      />
      <Composition
        id="CanaryWireShorts"
        component={CanaryWireFilm}
        durationInFrames={2250}
        fps={30}
        width={1080}
        height={1920}
      />
    </>
  );
};
