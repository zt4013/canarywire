#!/usr/bin/env node
/**
 * Build a standalone Node.js Single Executable Application (SEA) binary for the
 * current host platform (Linux, macOS, or Windows).
 *
 * Output:
 *   - Windows: build-sea/canarywire.exe
 *   - Linux/macOS: build-sea/canarywire
 *
 * Requires Node.js >= 20 (recommended: Node 22 LTS).
 */
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "tsup";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(root, "build-sea");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const isWin = process.platform === "win32";
const isMac = process.platform === "darwin";

function run(cmd, args) {
  execFileSync(cmd, args, { cwd: root, stdio: "inherit" });
}

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });

// 1. Bundle single-file CJS entrypoint for Node.js SEA via official tsup build() API
await build({
  entry: { cli: join(root, "src", "cli.ts") },
  config: false,
  format: ["cjs"],
  platform: "node",
  target: "node20",
  outDir,
  splitting: false,
  dts: false,
  noExternal: [/.*/],
  tsconfig: join(root, "tsconfig.json"),
  define: {
    __CANARYWIRE_VERSION__: JSON.stringify(pkg.version),
  },
});

// 2. Generate SEA preparation blob
const seaConfigPath = join(outDir, "sea-config.json");
const blobPath = join(outDir, "sea-prep.blob");
writeFileSync(
  seaConfigPath,
  JSON.stringify(
    {
      main: join(outDir, "cli.cjs"),
      output: blobPath,
      disableExperimentalSEAWarning: true,
      useCodeCache: false,
    },
    null,
    2,
  ) + "\n",
  "utf8",
);

run(process.execPath, ["--experimental-sea-config", seaConfigPath]);

// 3. Copy Node binary and inject SEA blob via postject
const binaryName = isWin ? "canarywire.exe" : "canarywire";
const binaryPath = join(outDir, binaryName);
copyFileSync(process.execPath, binaryPath);

if (isMac) {
  run("codesign", ["--remove-signature", binaryPath]);
}

const POSTJECT_VERSION = "1.0.0-alpha.6";
const postjectArgs = [
  "--yes",
  `postject@${POSTJECT_VERSION}`,
  binaryPath,
  "NODE_SEA_BLOB",
  blobPath,
  "--sentinel-fuse",
  "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2",
];
if (isMac) {
  postjectArgs.push("--macho-segment-name", "NODE_SEA");
}
if (isWin) {
  run(process.env["ComSpec"] || "cmd.exe", ["/c", "npx", ...postjectArgs]);
} else {
  run("npx", postjectArgs);
}

if (isMac) {
  run("codesign", ["--sign", "-", binaryPath]);
} else if (!isWin) {
  chmodSync(binaryPath, 0o755);
}

// 4. Smoke-test the produced standalone binary
console.log(`\nBuilt standalone SEA binary: ${binaryPath}`);
run(binaryPath, ["--version"]);
run(binaryPath, ["scan", "--demo", "--ascii"]);
run(binaryPath, ["trap", "--demo", "--probe-tools", "--ascii"]);
