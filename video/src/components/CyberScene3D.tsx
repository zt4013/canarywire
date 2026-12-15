import React, { useMemo } from "react";
import { ThreeCanvas } from "@remotion/three";
import { interpolate, useCurrentFrame, useVideoConfig } from "remotion";
import * as THREE from "three";

interface SceneContentProps {
  frame: number;
  fps: number;
}

const SceneContent: React.FC<SceneContentProps> = ({ frame }) => {
  // Act timing (30 fps * 75s = 2250 frames):
  // Act 1: 0..240   (Hook: 03:14:07 silent exfiltration beam)
  // Act 2: 240..600 (Blind Spot: orbiting MCP nodes + laser sweep)
  // Act 3: 600..1350 (Trap Hero: Golden Canary Cage + red lockdown)
  // Act 4: 1350..1860 (Scan & Verify: cryptographic ring lock)
  // Act 5: 1860..2250 (Outro + CRT glitch)

  const rotSlow = frame * 0.008;
  const pulse = 0.5 + 0.5 * Math.sin(frame * 0.14);

  // Camera choreography
  const camZ = interpolate(
    frame,
    [0, 240, 600, 900, 1350, 1860, 2250],
    [7.2, 8.8, 7.4, 6.4, 7.6, 8.2, 9.2],
    { extrapolateRight: "clamp" },
  );
  const camY = interpolate(
    frame,
    [0, 240, 600, 1350, 1860, 2250],
    [0.9, 2.2, 1.4, 1.0, 0.7, 0.3],
    { extrapolateRight: "clamp" },
  );

  // Canary protective cage activation in Act 3+
  const cageScale = interpolate(frame, [600, 660, 1860, 2160], [0.01, 1.0, 1.0, 1.15], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });
  const cageOpacity = interpolate(frame, [595, 645, 2150, 2240], [0, 0.42, 0.35, 0.15], {
    extrapolateLeft: "clamp",
    extrapolateRight: "clamp",
  });

  // Exfiltration beam intensity (crimson in Act 1-2, intercepted in Act 3)
  const beamVisible = frame < 1050;
  const beamX = interpolate(frame, [0, 240, 600, 900], [0, 2.4, 3.0, 1.5], {
    extrapolateRight: "clamp",
  });

  // Deterministic cyber particle ring
  const particlePositions = useMemo(() => {
    const count = 240;
    const arr = new Float32Array(count * 3);
    for (let i = 0; i < count; i++) {
      const angle = (i / count) * Math.PI * 2 * 3;
      const radius = 3.6 + ((i * 37) % 100) / 35;
      const y = (((i * 73) % 100) / 100 - 0.5) * 4.5;
      arr[i * 3] = Math.cos(angle) * radius;
      arr[i * 3 + 1] = y;
      arr[i * 3 + 2] = Math.sin(angle) * radius;
    }
    return arr;
  }, []);

  const orbitNodes = useMemo(() => {
    return [0, 1, 2, 3, 4].map((idx) => {
      const a = (idx / 5) * Math.PI * 2 + frame * 0.012;
      const r = 3.1;
      return {
        idx,
        x: Math.cos(a) * r,
        y: Math.sin(a * 1.5) * 0.55,
        z: Math.sin(a) * r,
      };
    });
  }, [frame]);

  // Accent light color shifts from ominous crimson -> amber canary gold -> emerald/gold lock
  const keyColor = frame < 600 ? "#ef4444" : frame < 1350 ? "#f59e0b" : "#fbbf24";

  return (
    <group position={[0, -0.15, 0]} rotation={[0, rotSlow * 0.35, 0]}>
      <ambientLight intensity={0.4} color="#cbd5e1" />
      <pointLight position={[4, 4, 5]} intensity={2.4} color={keyColor} />
      <pointLight position={[-5, -2, 3]} intensity={1.4} color="#38bdf8" />
      <pointLight position={[0, camY, camZ]} intensity={0.8} color="#ffffff" />

      {/* Floor cyber grid */}
      <gridHelper args={[24, 36, "#1e293b", "#0f172a"]} position={[0, -2.2, 0]} />

      {/* Central Agent Vault Core (.env & Credentials Core) */}
      <mesh rotation={[rotSlow, rotSlow * 1.3, 0]}>
        <octahedronGeometry args={[0.92, 1]} />
        <meshStandardMaterial
          color={frame < 600 ? "#1f2937" : "#1c1917"}
          emissive={frame < 600 ? "#dc2626" : "#f59e0b"}
          emissiveIntensity={0.45 + pulse * 0.45}
          wireframe
        />
      </mesh>
      <mesh rotation={[-rotSlow * 1.1, rotSlow * 0.7, 0]}>
        <icosahedronGeometry args={[0.58, 0]} />
        <meshStandardMaterial
          color="#090d16"
          emissive={frame < 600 ? "#991b1b" : "#d97706"}
          emissiveIntensity={0.7}
          roughness={0.25}
          metalness={0.85}
        />
      </mesh>

      {/* CanaryWire Ephemeral Sandbox Dome (Act 3+) */}
      {frame >= 590 && (
        <group scale={[cageScale, cageScale, cageScale]}>
          <mesh rotation={[0, -rotSlow * 0.9, rotSlow * 0.3]}>
            <icosahedronGeometry args={[2.15, 1]} />
            <meshBasicMaterial
              color="#fbbf24"
              wireframe
              transparent
              opacity={cageOpacity}
            />
          </mesh>
          <mesh rotation={[Math.PI / 2, 0, rotSlow * 1.5]}>
            <torusGeometry args={[2.45, 0.025, 12, 72]} />
            <meshBasicMaterial color="#f59e0b" transparent opacity={cageOpacity * 1.4} />
          </mesh>
        </group>
      )}

      {/* Orbiting MCP Server / AI Client Nodes */}
      {orbitNodes.map((n) => (
        <group key={n.idx} position={[n.x, n.y, n.z]}>
          <mesh rotation={[rotSlow * 2, rotSlow, 0]}>
            <boxGeometry args={[0.34, 0.34, 0.34]} />
            <meshStandardMaterial
              color="#0f172a"
              emissive={n.idx === 2 && frame < 1350 ? "#ef4444" : "#38bdf8"}
              emissiveIntensity={0.85}
              metalness={0.7}
              roughness={0.2}
            />
          </mesh>
        </group>
      ))}

      {/* Crimson Exfiltration Beam */}
      {beamVisible && (
        <mesh position={[beamX * 0.65, 0.12, 0.5]} rotation={[0, 0, Math.PI / 2 - 0.15]}>
          <cylinderGeometry args={[0.028, 0.028, 3.8, 12]} />
          <meshBasicMaterial
            color={frame >= 720 ? "#f59e0b" : "#ef4444"}
            transparent
            opacity={0.55 + pulse * 0.35}
          />
        </mesh>
      )}

      {/* Ambient Floating Data Particles */}
      <points rotation={[0, -rotSlow * 0.4, 0]}>
        <bufferGeometry>
          <bufferAttribute
            attach="attributes-position"
            count={particlePositions.length / 3}
            array={particlePositions}
            itemSize={3}
          />
        </bufferGeometry>
        <pointsMaterial
          size={0.055}
          color={frame < 600 ? "#f87171" : "#fbbf24"}
          transparent
          opacity={0.65}
          sizeAttenuation
        />
      </points>

      {/* Camera look-at stabilization handled by ThreeCanvas camera position */}
      <primitive object={new THREE.Object3D()} />
    </group>
  );
};

export const CyberScene3D: React.FC = () => {
  const frame = useCurrentFrame();
  const { fps, width, height } = useVideoConfig();

  const camZ = interpolate(
    frame,
    [0, 240, 600, 900, 1350, 1860, 2250],
    [7.2, 8.8, 7.4, 6.4, 7.6, 8.2, 9.2],
    { extrapolateRight: "clamp" },
  );

  return (
    <div style={{ position: "absolute", inset: 0, background: "radial-gradient(circle at 50% 42%, #0f172a 0%, #05070d 72%, #020306 100%)" }}>
      <ThreeCanvas
        width={width}
        height={height}
        camera={{ position: [0, 0.65, camZ], fov: 46 }}
        dpr={1}
      >
        <SceneContent frame={frame} fps={fps} />
      </ThreeCanvas>
    </div>
  );
};
