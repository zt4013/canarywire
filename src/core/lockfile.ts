import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
} from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { resolveCodexHome } from "../adapters/discover";
import { parseJsonc } from "../adapters/parsers";
import type {
  DiscoveredMcpPrompt,
  DiscoveredMcpResource,
  DiscoveredMcpTool,
} from "../sandbox/mcp-probe";
import { canonicalHash, canonicalizeJson, sha256Hex } from "./canonical";
import { defaultRoutesPath, loadRoutesFile } from "./routes";
import { scanSecretValue } from "./secrets";
import type { ServerEntry, TextFileKind } from "./types";

export interface LockedToolSnapshot {
  name: string;
  digest: string;
  description: string;
  schemaHash: string;
}

export interface LockedPromptSnapshot {
  name: string;
  digest: string;
  description: string;
  argumentsHash: string;
}

export interface LockedResourceSnapshot {
  uri: string;
  name: string;
  digest: string;
  description: string;
  mimeType?: string;
}

export interface LockfileSignature {
  algorithm: "ed25519";
  canonicalization: "rfc8785";
  /** First 16 hex chars of SHA-256(SPKI DER public key). */
  keyId: string;
  publicKeyPem: string;
  /** Base64 Ed25519 signature over RFC 8785 canonical JSON of lockfile without `signature`. */
  sig: string;
  signedAt: string;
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
  livePromptsHash?: string;
  prompts?: Record<string, LockedPromptSnapshot>;
  liveResourcesHash?: string;
  resources?: Record<string, LockedResourceSnapshot>;
}

export interface LockedFileEntry {
  key: string;
  client: string;
  kind: TextFileKind;
  sha256: string;
  bytes: number;
  lines: number;
}

export type LockedHookClient =
  | "Claude Code"
  | "Cursor"
  | "Gemini CLI"
  | "Windsurf"
  | "Antigravity"
  | "Codex";

export interface LockedHookConfigEntry {
  key: string;
  client: LockedHookClient;
  events: string[];
  hasCanaryWireGuard: boolean;
  /** RFC 8785 canonical SHA-256 of the hook definitions (or raw SHA-256 if unparseable). */
  digest: string;
}

export interface LockedPolicySnapshot {
  path: string;
  policyVersion?: 2 | 3;
  /** RFC 8785 canonical SHA-256 of `.canarywirerc.json` (comment/formatting invariant). */
  digest: string;
}

export interface LockedRouteEntry {
  slug: string;
  upstreamUrl: string;
  mode: string;
  dlp?: string;
  client?: string;
  /** Canonical SHA-256 of route security config + header keys/digest (zero raw header values). */
  digest: string;
}

export interface CanaryWireLockfile {
  schemaVersion: 2 | 3;
  tool: "canarywire";
  version: string;
  generatedAt: string;
  targetMode: "machine" | "target";
  live: boolean;
  servers: Record<string, LockedServerEntry>;
  files: Record<string, LockedFileEntry>;
  /** v3: Locked 6-client native agent hook configs (Claude/Cursor/Gemini/Windsurf/Antigravity/Codex). */
  hooks?: Record<string, LockedHookConfigEntry>;
  /** v3: Locked `.canarywirerc.json` policy snapshot. */
  policy?: LockedPolicySnapshot;
  /** v3: Locked remote MCP `/mcp/<slug>` proxy routes. */
  routes?: Record<string, LockedRouteEntry>;
  signature?: LockfileSignature;
}

export interface Ed25519KeyPairInfo {
  privateKeyPem: string;
  publicKeyPem: string;
  keyId: string;
  privateKeyPath?: string;
  publicKeyPath?: string;
  created?: boolean;
}

export interface SignatureVerifyResult {
  valid: boolean;
  status: "valid" | "invalid" | "unsigned";
  keyId?: string;
  expectedKeyId?: string;
  reason?: string;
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

export function buildPromptSnapshot(prompt: DiscoveredMcpPrompt): LockedPromptSnapshot {
  const args = prompt.arguments ?? [];
  return {
    name: prompt.name,
    digest: canonicalHash({
      name: prompt.name,
      description: prompt.description,
      arguments: args,
    }),
    description: prompt.description,
    argumentsHash: canonicalHash(args),
  };
}

export function buildResourceSnapshot(resource: DiscoveredMcpResource): LockedResourceSnapshot {
  return {
    uri: resource.uri,
    name: resource.name,
    digest: canonicalHash({
      uri: resource.uri,
      name: resource.name,
      description: resource.description,
      mimeType: resource.mimeType ?? null,
    }),
    description: resource.description,
    ...(resource.mimeType ? { mimeType: resource.mimeType } : {}),
  };
}

export function defaultSigningKeyPaths(home = homedir()): { privateKeyPath: string; publicKeyPath: string } {
  const base = join(home, ".canarywire");
  return {
    privateKeyPath: join(base, "signing-key.pem"),
    publicKeyPath: join(base, "signing-key.pub.pem"),
  };
}

function deriveKeyIdFromSpki(publicKeyPem: string): string {
  const pub = createPublicKey(publicKeyPem);
  const der = pub.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex").slice(0, 16);
}

/**
 * Generate a fresh native Node.js Ed25519 key pair (zero external deps).
 */
export function generateEd25519KeyPair(): Ed25519KeyPairInfo {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return {
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
    keyId: deriveKeyIdFromSpki(publicKey),
    created: true,
  };
}

/**
 * Load an existing Ed25519 signing key from disk, or generate and persist
 * a fresh key pair with owner-only private key permissions (`0600`).
 */
export function ensureSigningKeyPair(
  privateKeyPath?: string,
  publicKeyPath?: string,
  home = homedir(),
): Ed25519KeyPairInfo {
  const defaults = defaultSigningKeyPaths(home);
  const privPath = privateKeyPath ?? defaults.privateKeyPath;
  const pubPath =
    publicKeyPath ??
    (privateKeyPath ? `${privateKeyPath.replace(/\.pem$/i, "")}.pub.pem` : defaults.publicKeyPath);

  if (existsSync(privPath)) {
    const privateKeyPem = readFileSync(privPath, "utf8");
    const privObj = createPrivateKey(privateKeyPem);
    if (privObj.asymmetricKeyType !== "ed25519") {
      throw new Error(`Signing key ${privPath} must be an Ed25519 private key (found ${privObj.asymmetricKeyType ?? "unknown"})`);
    }
    const pubObj = createPublicKey(privObj);
    const publicKeyPem = pubObj.export({ type: "spki", format: "pem" }).toString();
    if (!existsSync(pubPath)) {
      mkdirSync(dirname(pubPath), { recursive: true, mode: 0o700 });
      writeFileSync(pubPath, publicKeyPem, { encoding: "utf8", mode: 0o644 });
    }
    return {
      privateKeyPem,
      publicKeyPem,
      keyId: deriveKeyIdFromSpki(publicKeyPem),
      privateKeyPath: privPath,
      publicKeyPath: pubPath,
      created: false,
    };
  }

  const pair = generateEd25519KeyPair();
  mkdirSync(dirname(privPath), { recursive: true, mode: 0o700 });
  writeFileSync(privPath, pair.privateKeyPem, { encoding: "utf8", mode: 0o600 });
  mkdirSync(dirname(pubPath), { recursive: true, mode: 0o700 });
  writeFileSync(pubPath, pair.publicKeyPem, { encoding: "utf8", mode: 0o644 });
  return {
    ...pair,
    privateKeyPath: privPath,
    publicKeyPath: pubPath,
    created: true,
  };
}

/**
 * Produce the deterministic RFC 8785 canonical UTF-8 payload signed by Ed25519
 * (strictly excludes the top-level `signature` envelope without mutating input).
 */
export function computeLockfileSigningPayload(lockfile: CanaryWireLockfile): Buffer {
  const { signature: _sig, ...unsigned } = lockfile;
  return Buffer.from(canonicalizeJson(unsigned), "utf8");
}

/**
 * Cryptographically sign a lockfile with an Ed25519 private key (PKCS#8 PEM)
 * over its RFC 8785 canonical JSON representation.
 */
export function signLockfile(lockfile: CanaryWireLockfile, privateKeyPem: string): CanaryWireLockfile {
  const privKey = createPrivateKey(privateKeyPem);
  if (privKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Expected Ed25519 private key (got ${privKey.asymmetricKeyType ?? "unknown"})`);
  }
  const pubKey = createPublicKey(privKey);
  const publicKeyPem = pubKey.export({ type: "spki", format: "pem" }).toString();
  const keyId = deriveKeyIdFromSpki(publicKeyPem);
  const payload = computeLockfileSigningPayload(lockfile);
  const sig = cryptoSign(null, payload, privKey).toString("base64");

  return {
    ...lockfile,
    signature: {
      algorithm: "ed25519",
      canonicalization: "rfc8785",
      keyId,
      publicKeyPem,
      sig,
      signedAt: new Date().toISOString(),
    },
  };
}

/**
 * Verify a lockfile's Ed25519 signature over its RFC 8785 canonical JSON payload.
 * When `opts.publicKeyPem` is supplied (via `--public-key`), verifies strictly against
 * that trusted key and rejects lockfiles re-signed with any other key.
 */
export function verifyLockfileSignature(
  lockfile: CanaryWireLockfile,
  opts: { publicKeyPem?: string } = {},
): SignatureVerifyResult {
  const sigEnv = lockfile.signature;
  if (!sigEnv) {
    return {
      valid: false,
      status: "unsigned",
      reason: "Lockfile does not contain an Ed25519 signature",
    };
  }

  if (sigEnv.algorithm !== "ed25519" || sigEnv.canonicalization !== "rfc8785") {
    return {
      valid: false,
      status: "invalid",
      keyId: sigEnv.keyId,
      reason: `Unsupported signature parameters (algorithm=${String(sigEnv.algorithm)}, canonicalization=${String(sigEnv.canonicalization)})`,
    };
  }

  if (typeof sigEnv.sig !== "string" || !sigEnv.sig) {
    return {
      valid: false,
      status: "invalid",
      keyId: sigEnv.keyId,
      reason: "Missing signature bytes",
    };
  }

  let verifyKeyPem: string;
  let expectedKeyId: string | undefined;

  if (opts.publicKeyPem) {
    try {
      const extPub = createPublicKey(opts.publicKeyPem);
      if (extPub.asymmetricKeyType !== "ed25519") {
        return {
          valid: false,
          status: "invalid",
          reason: `Provided public key is not Ed25519 (${extPub.asymmetricKeyType ?? "unknown"})`,
        };
      }
      verifyKeyPem = opts.publicKeyPem;
      expectedKeyId = deriveKeyIdFromSpki(opts.publicKeyPem);
    } catch (e) {
      return {
        valid: false,
        status: "invalid",
        reason: `Could not parse trusted public key: ${(e as Error).message}`,
      };
    }
  } else {
    if (typeof sigEnv.publicKeyPem !== "string" || !sigEnv.publicKeyPem) {
      return {
        valid: false,
        status: "invalid",
        keyId: sigEnv.keyId,
        reason: "Signature envelope missing embedded publicKeyPem",
      };
    }
    verifyKeyPem = sigEnv.publicKeyPem;
  }

  let verifyKeyId: string;
  let pubKeyObj: ReturnType<typeof createPublicKey>;
  try {
    pubKeyObj = createPublicKey(verifyKeyPem);
    if (pubKeyObj.asymmetricKeyType !== "ed25519") {
      return {
        valid: false,
        status: "invalid",
        keyId: sigEnv.keyId,
        reason: `Embedded key is not Ed25519 (${pubKeyObj.asymmetricKeyType ?? "unknown"})`,
      };
    }
    verifyKeyId = deriveKeyIdFromSpki(verifyKeyPem);
  } catch (e) {
    return {
      valid: false,
      status: "invalid",
      keyId: sigEnv.keyId,
      reason: `Invalid public key in lockfile: ${(e as Error).message}`,
    };
  }

  if (expectedKeyId && sigEnv.keyId && sigEnv.keyId !== expectedKeyId) {
    return {
      valid: false,
      status: "invalid",
      keyId: sigEnv.keyId,
      expectedKeyId,
      reason: `Lockfile was signed by untrusted key ${sigEnv.keyId} (expected trusted key ${expectedKeyId})`,
    };
  }

  if (!expectedKeyId && sigEnv.keyId && sigEnv.keyId !== verifyKeyId) {
    return {
      valid: false,
      status: "invalid",
      keyId: sigEnv.keyId,
      expectedKeyId: verifyKeyId,
      reason: `Signature keyId (${sigEnv.keyId}) does not match embedded public key (${verifyKeyId})`,
    };
  }

  try {
    const payload = computeLockfileSigningPayload(lockfile);
    const sigBytes = Buffer.from(sigEnv.sig, "base64");
    const ok = cryptoVerify(null, payload, pubKeyObj, sigBytes);
    if (!ok) {
      return {
        valid: false,
        status: "invalid",
        keyId: sigEnv.keyId || verifyKeyId,
        expectedKeyId,
        reason: "Ed25519 cryptographic signature verification failed (lockfile was tampered with or signed by a different key)",
      };
    }
    return {
      valid: true,
      status: "valid",
      keyId: verifyKeyId,
      expectedKeyId,
    };
  } catch (e) {
    return {
      valid: false,
      status: "invalid",
      keyId: sigEnv.keyId,
      expectedKeyId,
      reason: `Signature verification error: ${(e as Error).message}`,
    };
  }
}

// --- schemaVersion: 3 Full-Control-Plane Collectors (6-Client Hooks, Policy, Routes) ---

const CANARYWIRE_HOOK_CMD_RE = /(?:^|\s|["'\\/])canarywire(?:\.exe)?(?:@[^\s"']+)?["']?\s+hook\b/i;

function isRecordObj(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function normalizePosixPath(p: string): string {
  return p.replace(/\\/g, "/");
}

function extractHookEventsFromParsed(parsed: unknown, client: LockedHookClient): string[] {
  if (!isRecordObj(parsed)) return [];
  const events = new Set<string>();

  if (client === "Antigravity") {
    // Antigravity `.agents/hooks.json` maps `<named-hook>: { PreToolUse: [...], PostToolUse: [...] }`
    for (const [k, v] of Object.entries(parsed)) {
      if (k === "hooks" && isRecordObj(v)) {
        for (const ev of Object.keys(v)) events.add(ev);
      } else if (isRecordObj(v)) {
        for (const ev of Object.keys(v)) {
          if (ev !== "enabled" && ev !== "description") events.add(ev);
        }
      }
    }
  } else if (isRecordObj(parsed["hooks"])) {
    for (const ev of Object.keys(parsed["hooks"])) events.add(ev);
  }

  return [...events].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function containsCanaryWireHookDeep(v: unknown, depth = 0): boolean {
  if (depth > 8 || v === null || v === undefined) return false;
  if (typeof v === "string") return CANARYWIRE_HOOK_CMD_RE.test(v);
  if (Array.isArray(v)) return v.some((x) => containsCanaryWireHookDeep(x, depth + 1));
  if (typeof v === "object") {
    return Object.values(v as Record<string, unknown>).some((x) => containsCanaryWireHookDeep(x, depth + 1));
  }
  return false;
}

/**
 * Collect canonical RFC 8785 digests of all present 6-client native agent hook
 * configurations (Claude Code, Cursor, Gemini CLI, Windsurf, Antigravity, Codex).
 */
export function collectControlPlaneHooks(opts: {
  baseDir: string;
  home: string;
  env: NodeJS.ProcessEnv;
  targetMode: "machine" | "target";
  display: (p: string) => string;
}): Record<string, LockedHookConfigEntry> {
  const candidates: Array<{ client: LockedHookClient; path: string; settingsContainerOnly?: boolean }> = [
    { client: "Claude Code", path: join(opts.baseDir, ".claude", "settings.json"), settingsContainerOnly: true },
    { client: "Claude Code", path: join(opts.baseDir, ".claude", "settings.local.json"), settingsContainerOnly: true },
    { client: "Cursor", path: join(opts.baseDir, ".cursor", "hooks.json") },
    { client: "Gemini CLI", path: join(opts.baseDir, ".gemini", "settings.json"), settingsContainerOnly: true },
    { client: "Windsurf", path: join(opts.baseDir, ".windsurf", "hooks.json") },
    { client: "Antigravity", path: join(opts.baseDir, ".agents", "hooks.json") },
    { client: "Antigravity", path: join(opts.baseDir, ".agent", "hooks.json") },
    { client: "Codex", path: join(opts.baseDir, ".codex", "hooks.json") },
  ];

  if (opts.targetMode === "machine") {
    const codexHome = resolveCodexHome({ home: opts.home, env: opts.env });
    candidates.push(
      { client: "Claude Code", path: join(opts.home, ".claude", "settings.json"), settingsContainerOnly: true },
      { client: "Cursor", path: join(opts.home, ".cursor", "hooks.json") },
      { client: "Gemini CLI", path: join(opts.home, ".gemini", "settings.json"), settingsContainerOnly: true },
      { client: "Windsurf", path: join(opts.home, ".codeium", "windsurf", "hooks.json") },
      { client: "Antigravity", path: join(opts.home, ".gemini", "config", "hooks.json") },
      { client: "Codex", path: join(codexHome, "hooks.json") },
    );
  }

  const seenPaths = new Set<string>();
  const entries: LockedHookConfigEntry[] = [];

  for (const cand of candidates) {
    const abs = resolve(cand.path);
    const dedupe = abs.toLowerCase();
    if (seenPaths.has(dedupe) || !existsSync(abs)) continue;
    seenPaths.add(dedupe);

    let rawText: string;
    try {
      rawText = readFileSync(abs, "utf8");
    } catch {
      continue;
    }

    let parsed: unknown;
    let parseOk = false;
    try {
      parsed = parseJsonc(rawText);
      parseOk = true;
    } catch {
      parseOk = false;
    }

    // For multi-purpose `settings.json` files (Claude/Gemini), only lock as a hook config when a `hooks` block exists,
    // and hash strictly `{ hooks: parsed.hooks }` so unrelated UI theme edits never trigger false tamper alarms.
    if (cand.settingsContainerOnly && parseOk) {
      if (!isRecordObj(parsed) || !isRecordObj(parsed["hooks"])) continue;
      const hookSection = parsed["hooks"];
      const key = normalizePosixPath(opts.display(abs));
      entries.push({
        key,
        client: cand.client,
        events: extractHookEventsFromParsed(parsed, cand.client),
        hasCanaryWireGuard: containsCanaryWireHookDeep(hookSection),
        digest: canonicalHash({ hooks: hookSection }),
      });
      continue;
    }

    const key = normalizePosixPath(opts.display(abs));
    entries.push({
      key,
      client: cand.client,
      events: parseOk ? extractHookEventsFromParsed(parsed, cand.client) : [],
      hasCanaryWireGuard: parseOk ? containsCanaryWireHookDeep(parsed) : CANARYWIRE_HOOK_CMD_RE.test(rawText),
      digest: parseOk ? canonicalHash(parsed) : sha256Hex(rawText),
    });
  }

  entries.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const out: Record<string, LockedHookConfigEntry> = {};
  for (const e of entries) out[e.key] = e;
  return out;
}

/**
 * Collect canonical RFC 8785 snapshot of `.canarywirerc.json` policy file if present.
 */
export function collectControlPlanePolicy(opts: {
  baseDir: string;
  display: (p: string) => string;
}): LockedPolicySnapshot | undefined {
  const rcPath = resolve(opts.baseDir, ".canarywirerc.json");
  if (!existsSync(rcPath)) return undefined;
  let rawText: string;
  try {
    rawText = readFileSync(rcPath, "utf8");
  } catch {
    return undefined;
  }

  let digest: string;
  let policyVersion: 2 | 3 | undefined;
  try {
    const parsed = parseJsonc(rawText);
    digest = canonicalHash(parsed);
    if (isRecordObj(parsed) && (parsed["policyVersion"] === 2 || parsed["policyVersion"] === 3)) {
      policyVersion = parsed["policyVersion"];
    }
  } catch {
    digest = sha256Hex(rawText);
  }

  return {
    path: normalizePosixPath(opts.display(rcPath)),
    ...(policyVersion !== undefined ? { policyVersion } : {}),
    digest,
  };
}

/**
 * Collect canonical snapshots of declared remote MCP `/mcp/<slug>` proxy routes
 * (project-local `.canarywire/routes.json`, explicit `--routes-file`, or machine routes).
 * Raw upstream header secrets are hashed locally and NEVER written to the lockfile.
 */
export function collectControlPlaneRoutes(opts: {
  baseDir: string;
  routesPath?: string;
  targetMode: "machine" | "target";
}): Record<string, LockedRouteEntry> {
  const candidatePath = opts.routesPath
    ? resolve(opts.routesPath)
    : existsSync(join(opts.baseDir, ".canarywire", "routes.json"))
      ? join(opts.baseDir, ".canarywire", "routes.json")
      : opts.targetMode === "machine"
        ? defaultRoutesPath()
        : undefined;

  if (!candidatePath || !existsSync(candidatePath)) return {};

  const loaded = loadRoutesFile(candidatePath);
  if (loaded.length === 0) return {};

  const entries: LockedRouteEntry[] = loaded.map((r) => {
    const maskedUrl = r.upstreamUrl.replace(/\/\/([^:/@]+):[^@]+@/, "//$1:****@");
    const hdrKeys = Object.keys(r.headers ?? {}).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const digest = canonicalHash({
      slug: r.slug,
      upstreamUrl: r.upstreamUrl,
      mode: r.mode ?? "block",
      dlp: r.dlp ?? null,
      taint: r.taint !== false,
      allowTools: r.allowTools ?? [],
      denyTools: r.denyTools ?? [],
      headerKeys: hdrKeys,
      headersDigest: canonicalHash(r.headers ?? {}),
      client: r.client ?? null,
    });
    return {
      slug: r.slug,
      upstreamUrl: maskedUrl,
      mode: r.mode ?? "block",
      ...(r.dlp ? { dlp: r.dlp } : {}),
      ...(r.client ? { client: r.client } : {}),
      digest,
    };
  });

  entries.sort((a, b) => (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0));
  const out: Record<string, LockedRouteEntry> = {};
  for (const e of entries) out[e.slug] = e;
  return out;
}

export function describeHookConfigFile(filePath: string): string {
  return basename(dirname(filePath)) + "/" + basename(filePath);
}
