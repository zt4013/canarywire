import React from "react";
import { Composition } from "remotion";
import { CanaryWireFilm } from "./CanaryWireFilm";
import { CanaryWireV040Promo } from "./CanaryWireV040Promo";
import { McpRugpullMutation10s } from "./McpRugpullMutation10s";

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
      <Composition
        id="CanaryWireV040Promo1080p"
        component={CanaryWireV040Promo}
        durationInFrames={420}
        fps={30}
        width={1920}
        height={1080}
      />
      <Composition
        id="McpRugpullMutation10s"
        component={McpRugpullMutation10s}
        durationInFrames={300}
        fps={30}
        width={1920}
        height={1080}
      />
    </>
  );
};
