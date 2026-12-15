import { defineConfig } from "tsup";

export default defineConfig({
  entry: { cli: "src/cli.ts" },
  format: ["esm"],
  platform: "node",
  target: "node20",
  outDir: "dist",
  clean: true,
  sourcemap: false,
  minify: false,
  splitting: false,
  dts: false,
  // Zero runtime dependencies: everything is bundled into a single file so
  // `npx canarywire` cold-starts fast and has nothing to supply-chain.
  noExternal: [/.*/],
});
