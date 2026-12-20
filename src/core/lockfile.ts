import type { DiscoveredMcpTool } from "../sandbox/mcp-probe";
import { canonicalHash } from "./canonical";
import { scanSecretValue } from "./secrets";
import type { ServerEntry, TextFileKind } from "./types";

export interface LockedToolSnapshot {
  name: string;
  digest: string;
  description: string;
  schemaHash: string;
}

export interface LockedServerEntry {
  key: string;
  client: string;
  name: string;
  sourceFile: string;
  commandHash: string;
  commandSummary: string;
  allowedEgressDomains: string[];
  liveProbed: boolean;
  probeTransport?: "stdio" | "streamable-http" | "sse";
  liveToolsHash?: string;
  tools?: Record<string, LockedToolSnapshot>;
}

export interface LockedFileEntry {
  key: string;
  client: string;
  kind: TextFileKind;
  sha256: string;
  bytes: number;
  lines: number;
}

export interface CanaryWireLockfile {
  schemaVersion: 1;
  tool: "canarywire";
  version: string;
  generatedAt: string;
  targetMode: "machine" | "target";
  live: boolean;
  servers: Record<string, LockedServerEntry>;
  files: Record<string, LockedFileEntry>;
}

/**
 * Deterministic key `client:name`, appending `#2`, `#3`, ... on collision.
 */
export function makeServerKey(server: ServerEntry, existingKeys: Set<string>): string {
  const base = `${server.client}:${server.name}`;
  if (!existingKeys.has(base)) {
    existingKeys.add(base);
    return base;
  }
  let idx = 2;
  while (existingKeys.has(`${base}#${idx}`)) idx++;
  const unique = `${base}#${idx}`;
  existingKeys.add(unique);
  return unique;
}

/**
 * Human-readable command or URL summary with secret-looking argument values masked.
 */
export function commandSummary(server: ServerEntry): string {
  if (server.url) {
    return server.url.replace(/\/\/([^:/@]+):[^@]+@/, "//$1:****@");
  }
  const maskedArgs = server.args.map((arg, i) => {
    const eq = arg.match(/^(--?[\w-]+)([=:])(.+)$/s);
    if (eq) {
      const hit = scanSecretValue(`arg.${eq[1]}`, eq[3] ?? "");
      if (hit) return `${eq[1]}${eq[2]}${hit.preview}`;
    }
    const prev = server.args[i - 1] ?? "";
    if (/^(?:authorization|bearer)$/i.test(prev) || /^--?(?:api[-_]?key|token|password|secret)$/i.test(prev)) {
      const hit = scanSecretValue(`arg.${prev}`, arg);
      if (hit) return hit.preview;
    }
    if (/^(Authorization|X-Api-Key):\s*(.+)$/i.test(arg)) {
      const m = arg.match(/^([^:]+:\s*)(.+)$/i);
      if (m) {
        const hit = scanSecretValue("arg.header", m[2] ?? "");
        if (hit) return `${m[1]}${hit.preview}`;
      }
    }
    return arg;
  });
  return [server.command ?? "", ...maskedArgs].filter((s) => s.length > 0).join(" ");
}

/**
 * Compute deterministic `commandHash` without ever storing raw `env` or `headers`
 * values in the lockfile. Detects tampering with env values or header secrets.
 */
export function computeServerCommandHash(server: ServerEntry): string {
  return canonicalHash({
    command: server.command ?? null,
    args: server.args,
    url: server.url ?? null,
    envKeys: Object.keys(server.env).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    envDigest: canonicalHash(server.env),
    headerKeys: Object.keys(server.headers).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
    headersDigest: canonicalHash(server.headers),
  });
}

export function buildToolSnapshot(tool: DiscoveredMcpTool): LockedToolSnapshot {
  const schema = tool.inputSchema ?? null;
  return {
    name: tool.name,
    digest: canonicalHash({
      name: tool.name,
      description: tool.description,
      inputSchema: schema,
    }),
    description: tool.description,
    schemaHash: canonicalHash(schema),
  };
}
