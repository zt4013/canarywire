import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, extname, join, resolve } from "node:path";
import type { ConfigFileEntry, DiscoveryResult, ServerEntry, TextFileEntry, TextFileKind } from "../core/types";
import { parseJsonc, parseToml } from "./parsers";

export interface DiscoverContext {
  home: string;
  cwd: string;
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
}

const MAX_FILE_BYTES = 1024 * 1024;
const MAX_CONFIG_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 600;
const MAX_DEPTH = 5;
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".venv", "venv", "__pycache__", ".next", "target"]);
const TEXT_EXT = new Set([".md", ".mdc", ".markdown", ".txt", ".yaml", ".yml"]);

interface ClientDef {
  name: string;
  /** JSON/JSONC/TOML configs that may declare MCP servers. */
  configs: (c: DiscoverContext) => string[];
  /** Single instruction files. */
  rules: (c: DiscoverContext) => string[];
  /** Directories of skills / rules / commands / agents. */
  dirs: (c: DiscoverContext) => { path: string; kind: TextFileKind }[];
}

function appSupport(c: DiscoverContext): string {
  if (c.platform === "win32") return c.env["APPDATA"] ?? join(c.home, "AppData", "Roaming");
  if (c.platform === "darwin") return join(c.home, "Library", "Application Support");
  return c.env["XDG_CONFIG_HOME"] ?? join(c.home, ".config");
}

const CLIENTS: ClientDef[] = [
  {
    name: "Claude Desktop",
    configs: (c) => [join(appSupport(c), "Claude", "claude_desktop_config.json")],
    rules: () => [],
    dirs: () => [],
  },
  {
    name: "Claude Code",
    configs: (c) => [join(c.home, ".claude.json"), join(c.cwd, ".mcp.json"), join(c.home, ".claude", "settings.json")],
    rules: (c) => [
      join(c.home, ".claude", "CLAUDE.md"),
      join(c.cwd, "CLAUDE.md"),
      join(c.cwd, "CLAUDE.local.md"),
    ],
    dirs: (c) => [
      { path: join(c.home, ".claude", "skills"), kind: "skill" },
      { path: join(c.home, ".claude", "commands"), kind: "rules" },
      { path: join(c.home, ".claude", "agents"), kind: "rules" },
      { path: join(c.cwd, ".claude", "skills"), kind: "skill" },
      { path: join(c.cwd, ".claude", "commands"), kind: "rules" },
      { path: join(c.cwd, ".claude", "agents"), kind: "rules" },
    ],
  },
  {
    name: "Cursor",
    configs: (c) => [join(c.home, ".cursor", "mcp.json"), join(c.cwd, ".cursor", "mcp.json")],
    rules: (c) => [join(c.cwd, ".cursorrules")],
    dirs: (c) => [
      { path: join(c.cwd, ".cursor", "rules"), kind: "rules" },
      { path: join(c.home, ".cursor", "rules"), kind: "rules" },
    ],
  },
  {
    name: "VS Code",
    configs: (c) => [join(appSupport(c), "Code", "User", "mcp.json"), join(c.cwd, ".vscode", "mcp.json")],
    rules: (c) => [join(c.cwd, ".github", "copilot-instructions.md")],
    dirs: (c) => [
      { path: join(c.cwd, ".github", "instructions"), kind: "rules" },
      { path: join(c.cwd, ".github", "prompts"), kind: "rules" },
    ],
  },
  {
    name: "Windsurf",
    configs: (c) => [join(c.home, ".codeium", "windsurf", "mcp_config.json")],
    rules: (c) => [join(c.cwd, ".windsurfrules")],
    dirs: (c) => [{ path: join(c.cwd, ".windsurf", "rules"), kind: "rules" }],
  },
  {
    name: "Gemini / Antigravity",
    configs: (c) => [
      join(c.home, ".gemini", "config", "mcp_config.json"),
      join(c.home, ".gemini", "settings.json"),
      join(c.home, ".gemini", "antigravity", "mcp_config.json"),
      join(c.cwd, ".gemini", "settings.json"),
    ],
    rules: (c) => [
      join(c.home, ".gemini", "GEMINI.md"),
      join(c.home, ".gemini", "config", "GEMINI.md"),
      join(c.cwd, "GEMINI.md"),
    ],
    dirs: (c) => [
      { path: join(c.home, ".gemini", "config", "rules"), kind: "rules" },
      { path: join(c.home, ".gemini", "config", "plugins"), kind: "skill" },
    ],
  },
  {
    name: "Codex",
    configs: (c) => [join(c.home, ".codex", "config.toml")],
    rules: (c) => [join(c.home, ".codex", "AGENTS.md"), join(c.cwd, "AGENTS.md")],
    dirs: (c) => [
      { path: join(c.home, ".codex", "skills"), kind: "skill" },
      { path: join(c.home, ".codex", "prompts"), kind: "rules" },
    ],
  },
  {
    name: "Shared agent skills",
    configs: () => [],
    rules: () => [],
    dirs: (c) => [
      { path: join(c.home, ".agents", "skills"), kind: "skill" },
      { path: join(c.cwd, ".agents", "skills"), kind: "skill" },
    ],
  },
];

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const asStringMap = (v: unknown): Record<string, string> => {
  const out: Record<string, string> = {};
  if (isObject(v)) for (const [k, val] of Object.entries(v)) if (typeof val === "string" || typeof val === "number" || typeof val === "boolean") out[k] = String(val);
  return out;
};

/** Pull every MCP server declaration out of a parsed client config. */
export function extractServers(parsed: unknown, client: string, sourceFile: string): ServerEntry[] {
  const containers: Record<string, unknown>[] = [];
  if (isObject(parsed)) {
    if (isObject(parsed["mcpServers"])) containers.push(parsed["mcpServers"]);
    if (isObject(parsed["mcp_servers"])) containers.push(parsed["mcp_servers"]);
    if (isObject(parsed["servers"])) containers.push(parsed["servers"]);
    const mcp = parsed["mcp"];
    if (isObject(mcp)) {
      if (isObject(mcp["servers"])) containers.push(mcp["servers"]);
      if (isObject(mcp["mcpServers"])) containers.push(mcp["mcpServers"]);
    }
    // Claude Code keeps per-project servers under projects[path].mcpServers
    const projects = parsed["projects"];
    if (isObject(projects)) {
      for (const p of Object.values(projects)) if (isObject(p) && isObject(p["mcpServers"])) containers.push(p["mcpServers"]);
    }
  }

  const servers: ServerEntry[] = [];
  const seen = new Set<string>();
  for (const container of containers) {
    for (const [name, raw] of Object.entries(container)) {
      if (!isObject(raw)) continue;
      if (raw["disabled"] === true || raw["enabled"] === false) continue;
      const command = typeof raw["command"] === "string" ? raw["command"] : undefined;
      const args = Array.isArray(raw["args"]) ? raw["args"].filter((a): a is string => typeof a === "string") : [];
      const urlRaw = raw["url"] ?? raw["serverUrl"] ?? raw["httpUrl"];
      const url = typeof urlRaw === "string" ? urlRaw : undefined;
      if (!command && !url) continue;
      const key = `${name}|${command ?? ""}|${args.join(" ")}|${url ?? ""}`;
      if (seen.has(key)) continue;
      seen.add(key);
      servers.push({
        client,
        name,
        sourceFile,
        command,
        args,
        env: asStringMap(raw["env"]),
        url,
        headers: asStringMap(raw["headers"] ?? raw["http_headers"]),
      });
    }
  }
  return servers;
}

function safeStat(path: string): { isFile: boolean; isDir: boolean; size: number } | undefined {
  try {
    const s = statSync(path);
    return { isFile: s.isFile(), isDir: s.isDirectory(), size: s.size };
  } catch {
    return undefined;
  }
}

function canonical(path: string): string {
  try {
    return realpathSync(path).toLowerCase();
  } catch {
    return resolve(path).toLowerCase();
  }
}

export function readTextFile(path: string, maxBytes = MAX_FILE_BYTES): string | undefined {
  const st = safeStat(path);
  if (!st || !st.isFile || st.size > maxBytes) return undefined;
  try {
    const buf = readFileSync(path);
    if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
      return buf.subarray(2).toString("utf16le");
    }
    if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
      const body = buf.subarray(2);
      const evenLen = body.length - (body.length % 2);
      const swapped = Buffer.from(body.subarray(0, evenLen));
      swapped.swap16();
      return swapped.toString("utf16le");
    }
    return buf.toString("utf8");
  } catch {
    return undefined;
  }
}

const looksLikeMcpConfig = (file: string): boolean => /mcp/i.test(basename(file)) && /\.(?:json|jsonc)$/i.test(file);

class Collector {
  readonly result: DiscoveryResult = { servers: [], files: [], configs: [], errors: [] };
  private seenFiles = new Set<string>();
  private seenConfigs = new Set<string>();
  fileBudget = MAX_FILES;

  addConfig(client: string, path: string): void {
    const key = canonical(path);
    if (this.seenConfigs.has(key)) return;
    const st = safeStat(path);
    if (!st?.isFile) return;
    this.seenConfigs.add(key);
    const text = readTextFile(path, MAX_CONFIG_BYTES);
    if (text === undefined) {
      this.result.errors.push({ path, message: "unreadable or larger than 8 MB" });
      return;
    }
    const entry: ConfigFileEntry = { client, path };
    if (text.trim() === "") {
      this.result.configs.push(entry); // empty file: valid, nothing declared
      return;
    }
    try {
      const parsed = /\.toml$/i.test(path) ? parseToml(text) : parseJsonc(text);
      this.result.configs.push(entry);
      this.result.servers.push(...extractServers(parsed, client, path));
    } catch (e) {
      this.result.configs.push(entry);
      this.result.errors.push({ path, message: `could not parse config: ${(e as Error).message}` });
    }
  }

  addTextFile(client: string, kind: TextFileKind, path: string): void {
    const key = canonical(path);
    if (this.seenFiles.has(key) || this.fileBudget <= 0) return;
    const st = safeStat(path);
    if (!st?.isFile) return;
    this.seenFiles.add(key);
    this.fileBudget--;
    this.result.files.push({ client, kind, path } satisfies TextFileEntry);
  }

  walk(client: string, kind: TextFileKind, dir: string, depth = 0): void {
    if (depth > MAX_DEPTH || this.fileBudget <= 0) return;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) this.walk(client, kind, full, depth + 1);
      } else if (e.isFile()) {
        if (TEXT_EXT.has(extname(e.name).toLowerCase())) this.addTextFile(client, kind, full);
        else if (looksLikeMcpConfig(full)) this.addConfig(client, full);
      }
    }
  }
}

/** Discover every AI-client config, rule and skill file on this machine. */
export function discoverMachine(ctx: DiscoverContext): DiscoveryResult {
  const col = new Collector();
  for (const def of CLIENTS) {
    for (const p of def.configs(ctx)) if (existsSync(p)) col.addConfig(def.name, p);
    for (const p of def.rules(ctx)) col.addTextFile(def.name, "rules", p);
    for (const d of def.dirs(ctx)) if (safeStat(d.path)?.isDir) col.walk(def.name, d.kind, d.path);
  }
  return col.result;
}

/** Scan one arbitrary file or directory (e.g. a skill you are about to install). */
export function discoverTarget(target: string): DiscoveryResult {
  const col = new Collector();
  const abs = resolve(target);
  const st = safeStat(abs);
  if (!st) {
    col.result.errors.push({ path: abs, message: "path does not exist" });
    return col.result;
  }
  if (st.isDir) {
    col.walk("target", "other", abs);
  } else if (/\.(?:json|jsonc|toml)$/i.test(abs)) {
    col.addConfig("target", abs);
  } else {
    col.addTextFile("target", "other", abs);
  }
  return col.result;
}
