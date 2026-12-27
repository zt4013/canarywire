import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { DlpAction } from "./dlp";
import type { WrapMode } from "../sandbox/stdio-firewall";

/**
 * Multi-upstream remote MCP route registry (`~/.canarywire/routes.json`).
 *
 * Allows a single `canarywire daemon` instance on `127.0.0.1:8788` to mount
 * multiple remote Streamable HTTP / Legacy SSE MCP servers at
 * `http://127.0.0.1:8788/mcp/<slug>` with per-route firewall policies,
 * while retaining each route's original upstream URL so `canarywire unwrap`
 * can cleanly restore client configs.
 */

export interface ProxyRouteRecord {
  slug: string;
  upstreamUrl: string;
  headers?: Record<string, string>;
  mode?: WrapMode;
  dlp?: DlpAction;
  taint?: boolean;
  allowTools?: string[];
  denyTools?: string[];
  lockfilePath?: string;
  serverKey?: string;
  client?: string;
  sourceConfig?: string;
  createdAt: string;
}

interface RoutesFile {
  schemaVersion: 1;
  updatedAt: string;
  routes: ProxyRouteRecord[];
}

export function defaultRoutesPath(): string {
  if (process.env["CANARYWIRE_ROUTES_PATH"]) {
    return process.env["CANARYWIRE_ROUTES_PATH"];
  }
  return join(homedir(), ".canarywire", "routes.json");
}

export function sanitizeRouteSlug(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return cleaned || "mcp-server";
}

export function validateUpstreamHttpUrl(raw: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid upstream MCP URL: "${raw}"`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Upstream MCP URL must use http:// or https:// (got "${parsed.protocol}")`);
  }
  return parsed;
}

export function parseRouteFlag(raw: string): { slug: string; upstreamUrl: string } {
  const eq = raw.indexOf("=");
  if (eq <= 0 || eq === raw.length - 1) {
    throw new Error(`Invalid --route "${raw}" (expected format: <slug>=<https://url>)`);
  }
  const slug = sanitizeRouteSlug(raw.slice(0, eq));
  const upstreamUrl = raw.slice(eq + 1).trim();
  validateUpstreamHttpUrl(upstreamUrl);
  return { slug, upstreamUrl };
}

export function loadRoutesFile(routesPath = defaultRoutesPath()): ProxyRouteRecord[] {
  if (!routesPath || !existsSync(routesPath)) return [];
  try {
    const parsed = JSON.parse(readFileSync(routesPath, "utf8")) as Partial<RoutesFile>;
    if (!Array.isArray(parsed.routes)) return [];
    const valid: ProxyRouteRecord[] = [];
    for (const r of parsed.routes) {
      if (!r || typeof r.slug !== "string" || typeof r.upstreamUrl !== "string") continue;
      try {
        validateUpstreamHttpUrl(r.upstreamUrl);
      } catch {
        continue;
      }
      valid.push({
        ...r,
        slug: sanitizeRouteSlug(r.slug),
        createdAt: typeof r.createdAt === "string" ? r.createdAt : new Date().toISOString(),
      });
    }
    return valid;
  } catch {
    return [];
  }
}

export function saveRoutesFile(routes: ProxyRouteRecord[], routesPath = defaultRoutesPath()): void {
  const payload: RoutesFile = {
    schemaVersion: 1,
    updatedAt: new Date().toISOString(),
    routes,
  };
  mkdirSync(dirname(routesPath), { recursive: true, mode: 0o700 });
  writeFileSync(routesPath, JSON.stringify(payload, null, 2) + "\n", {
    encoding: "utf8",
    mode: 0o600,
  });
}

export function upsertRoute(
  input: Omit<ProxyRouteRecord, "createdAt"> & { createdAt?: string },
  routesPath = defaultRoutesPath(),
): ProxyRouteRecord {
  validateUpstreamHttpUrl(input.upstreamUrl);
  const slug = sanitizeRouteSlug(input.slug);
  const existing = loadRoutesFile(routesPath);
  const record: ProxyRouteRecord = {
    ...input,
    slug,
    createdAt: input.createdAt ?? new Date().toISOString(),
  };
  const idx = existing.findIndex((r) => r.slug === slug);
  if (idx >= 0) existing[idx] = record;
  else existing.push(record);
  saveRoutesFile(existing, routesPath);
  return record;
}

export function removeRoute(slug: string, routesPath = defaultRoutesPath()): boolean {
  const clean = sanitizeRouteSlug(slug);
  const existing = loadRoutesFile(routesPath);
  const next = existing.filter((r) => r.slug !== clean);
  if (next.length === existing.length) return false;
  saveRoutesFile(next, routesPath);
  return true;
}
