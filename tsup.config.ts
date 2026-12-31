import { readFileSync } from "node:fs";
import { defineConfig } from "tsup";

const pkg = JSON.parse(readFileSync(new URL("./package.json", import.meta.url), "utf8")) as { version: string };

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
  define: {
    __CANARYWIRE_VERSION__: JSON.stringify(pkg.version),
  },
  // Zero runtime dependencies: everything is bundled into a single file so
  // `npx canarywire` cold-starts fast and has nothing to supply-chain.
  noExternal: [/.*/],
});
