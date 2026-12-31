import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "tsup";

function newestMtimeMs(dirOrFile: string): number {
  let st;
  try {
    st = statSync(dirOrFile);
  } catch {
    return 0;
  }
  if (!st.isDirectory()) return st.mtimeMs;
  let newest = st.mtimeMs;
  for (const entry of readdirSync(dirOrFile, { withFileTypes: true })) {
    const full = join(dirOrFile, entry.name);
    let childNewest = 0;
    try {
      childNewest = entry.isDirectory() ? newestMtimeMs(full) : statSync(full).mtimeMs;
    } catch {
      childNewest = 0;
    }
    if (childNewest > newest) newest = childNewest;
  }
  return newest;
}

export default async function setup(): Promise<void> {
  if (process.env["CANARYWIRE_SKIP_TEST_BUILD"] === "1") return;

  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const cliDist = join(root, "dist", "cli.js");
  const distMtime = existsSync(cliDist) ? statSync(cliDist).mtimeMs : 0;
  const srcNewest = Math.max(
    newestMtimeMs(join(root, "src")),
    newestMtimeMs(join(root, "package.json")),
    newestMtimeMs(join(root, "tsup.config.ts")),
    newestMtimeMs(join(root, "tsconfig.json")),
  );

  if (distMtime === 0 || srcNewest > distMtime) {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as { version: string };
    await build({
      entry: { cli: join(root, "src", "cli.ts") },
      config: false,
      format: ["esm"],
      platform: "node",
      target: "node20",
      outDir: join(root, "dist"),
      clean: false,
      sourcemap: false,
      minify: false,
      splitting: false,
      dts: false,
      silent: true,
      noExternal: [/.*/],
      tsconfig: join(root, "tsconfig.json"),
      define: {
        __CANARYWIRE_VERSION__: JSON.stringify(pkg.version),
      },
    });
  }
}
