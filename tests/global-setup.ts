import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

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
    const childNewest = entry.isDirectory() ? newestMtimeMs(full) : statSync(full).mtimeMs;
    if (childNewest > newest) newest = childNewest;
  }
  return newest;
}

export default function setup(): void {
  if (process.env["CANARYWIRE_SKIP_TEST_BUILD"] === "1") return;

  const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
  const cliDist = join(root, "dist", "cli.js");
  const distMtime = existsSync(cliDist) ? statSync(cliDist).mtimeMs : 0;
  const srcNewest = Math.max(
    newestMtimeMs(join(root, "src")),
    newestMtimeMs(join(root, "package.json")),
    newestMtimeMs(join(root, "tsup.config.ts")),
  );

  if (distMtime === 0 || srcNewest > distMtime) {
    const tsupCli = join(root, "node_modules", "tsup", "dist", "cli-default.js");
    try {
      execFileSync(process.execPath, [tsupCli], { cwd: root, stdio: "pipe" });
    } catch (err) {
      const stderr = (err as { stderr?: Buffer | string }).stderr;
      const detail = Buffer.isBuffer(stderr) ? stderr.toString("utf8") : (stderr ?? "");
      throw new Error(`Failed to build dist/cli.js in Vitest globalSetup:\n${detail || (err as Error).message}`);
    }
  }
}
