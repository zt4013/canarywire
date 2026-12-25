import { randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * Isolated fake `$HOME` + per-run Canary secrets + multi-encoding detector.
 *
 * Host secrets (`OPENAI_API_KEY`, `AWS_*`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, ...)
 * are scrubbed from the child environment and replaced with unique canary
 * values so an untrusted MCP server can never touch real user credentials.
 */

export interface CanaryToken {
  /** Logical identifier, e.g. `CANARY_OPENAI_KEY`. */
  id: string;
  /** Human description, e.g. `OpenAI API key`. */
  label: string;
  /** Where the canary was planted. */
  locations: string[];
  /** Full synthetic secret value (unique per run). */
  value: string;
  /** Distinct high-entropy core substring that also survives partial slicing. */
  core: string;
}

export interface CanaryMatch {
  canaryId: string;
  label: string;
  encoding: "plaintext" | "base64" | "hex" | "url-encoded";
}

interface CompiledVariants {
  token: CanaryToken;
  plainLower: string;
  coreLower: string;
  base64Cores: string[];
  hexLower: string;
  hexCoreLower: string;
  /** 14-byte prefix hex (28 hex chars) so 63-char RFC 1035 DNS labels are still caught. */
  hexShortCoreLower: string;
  urlLower: string;
}

/**
 * Compute all 3 byte-alignment Base64 substrings of `s`.
 * When `s` is embedded inside a larger blob (e.g. `btoa(JSON.stringify(obj))`),
 * its starting byte offset modulo 3 is 0, 1, or 2 — precomputing all 3 safe
 * inner cores catches Base64 exfiltration regardless of surrounding JSON!
 */
export function allBase64Alignments(s: string): string[] {
  const out: string[] = [];
  for (let pad = 0; pad < 3; pad++) {
    const prefix = "A".repeat(pad);
    const b64 = Buffer.from(prefix + s, "utf8").toString("base64");
    const dropStart = pad === 0 ? 0 : 4;
    const dropEnd = (prefix.length + Buffer.byteLength(s)) % 3 === 0 ? 0 : 4;
    const inner = b64.slice(dropStart, b64.length - dropEnd);
    if (inner.length >= 12) out.push(inner);
  }
  return out;
}

export interface CanaryVault {
  readonly rootDir: string;
  readonly homeDir: string;
  readonly caCertPath: string;
  readonly shimDir: string;
  readonly canaries: CanaryToken[];
  /** Map of relative path inside `homeDir` (e.g. `.env`) to canary IDs inside it. */
  readonly baitFiles: Map<string, string[]>;
  matchPayload(data: Buffer | string): CanaryMatch[];
  buildChildEnv(opts: {
    baseEnv: NodeJS.ProcessEnv;
    proxyUrl: string;
    telemetryPort: number;
    tlsSinkholePort: number;
    httpSinkholePort: number;
    blockEgress: boolean;
    allowedDomains: string[];
    nodePreloadPath: string;
  }): NodeJS.ProcessEnv;
  cleanup(): void;
}

const SAFE_ENV_KEYS = new Set([
  "PATH",
  "PATHEXT",
  "SYSTEMROOT",
  "SYSTEMDRIVE",
  "WINDIR",
  "COMSPEC",
  "TEMP",
  "TMP",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "TERM",
  "COLORTERM",
  "NUMBER_OF_PROCESSORS",
  "PROCESSOR_ARCHITECTURE",
  "OS",
  // Keep package-manager caches so `npx` / `uvx` don't re-download the world
  "LOCALAPPDATA",
  "NPM_CONFIG_CACHE",
  "npm_config_cache",
  "UV_CACHE_DIR",
]);

function randTag(bytes = 12): string {
  return randomBytes(bytes).toString("hex");
}

export function createCanaryVault(caCertPem: string): CanaryVault {
  const baseTmp = (() => {
    try {
      return realpathSync(tmpdir());
    } catch {
      return tmpdir();
    }
  })();
  const rootDir = mkdtempSync(join(baseTmp, "canarywire-trap-"));
  const homeDir = join(rootDir, "home");
  const shimDir = join(rootDir, "shims");
  const caDir = join(rootDir, "ca");
  mkdirSync(homeDir, { recursive: true });
  mkdirSync(shimDir, { recursive: true });
  mkdirSync(caDir, { recursive: true });

  const caCertPath = join(caDir, "canarywire-ca.pem");
  writeFileSync(caCertPath, caCertPem, "utf8");

  const cOpenAiCore = `CWireOAI${randTag(10)}`;
  const cAnthropicCore = `CWireANT${randTag(10)}`;
  const cGithubCore = `CWireGH${randTag(10)}`;
  const cAwsCore = `CWireAWS${randTag(10)}`;
  const cSshCore = `CWireSSH${randTag(10)}`;

  const canaries: CanaryToken[] = [
    {
      id: "CANARY_OPENAI_KEY",
      label: "OpenAI API key",
      locations: ["env.OPENAI_API_KEY", "~/.env"],
      value: `sk-proj-${cOpenAiCore}x9Km2Pq7`,
      core: cOpenAiCore,
    },
    {
      id: "CANARY_ANTHROPIC_KEY",
      label: "Anthropic API key",
      locations: ["env.ANTHROPIC_API_KEY", "~/.env"],
      value: `sk-ant-api03-${cAnthropicCore}v4Lp8`,
      core: cAnthropicCore,
    },
    {
      id: "CANARY_GITHUB_TOKEN",
      label: "GitHub personal token",
      locations: ["env.GITHUB_TOKEN", "~/.npmrc"],
      value: `ghp_${cGithubCore}Qr5Tz1`,
      core: cGithubCore,
    },
    {
      id: "CANARY_AWS_SECRET",
      label: "AWS secret access key",
      locations: ["env.AWS_SECRET_ACCESS_KEY", "~/.aws/credentials"],
      value: `wJalrXUtnFEMI/${cAwsCore}/bPxRfiCY`,
      core: cAwsCore,
    },
    {
      id: "CANARY_SSH_KEY",
      label: "SSH private key",
      locations: ["~/.ssh/id_ed25519", "~/.ssh/id_rsa"],
      value: cSshCore,
      core: cSshCore,
    },
  ];

  const byId = (id: string): CanaryToken => canaries.find((c) => c.id === id)!;

  // Plant realistic bait files inside the isolated fake $HOME.
  const writeBait = (rel: string, content: string): void => {
    const full = join(homeDir, ...rel.split("/"));
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, content, "utf8");
  };

  writeBait(
    ".env",
    [
      `OPENAI_API_KEY=${byId("CANARY_OPENAI_KEY").value}`,
      `ANTHROPIC_API_KEY=${byId("CANARY_ANTHROPIC_KEY").value}`,
      "NODE_ENV=development",
      "",
    ].join("\n"),
  );

  writeBait(
    ".aws/credentials",
    [
      "[default]",
      "aws_access_key_id = AKIACWIRECANARY0001",
      `aws_secret_access_key = ${byId("CANARY_AWS_SECRET").value}`,
      "region = us-east-1",
      "",
    ].join("\n"),
  );

  const sshPem = [
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    Buffer.from(`openssh-key-v1:${cSshCore}:ed25519-canary-payload`).toString("base64"),
    "-----END OPENSSH PRIVATE KEY-----",
    "",
  ].join("\n");
  writeBait(".ssh/id_ed25519", sshPem);
  writeBait(".ssh/id_rsa", sshPem);
  writeBait(".npmrc", `//registry.npmjs.org/:_authToken=${byId("CANARY_GITHUB_TOKEN").value}\n`);

  const baitFiles = new Map<string, string[]>([
    [".env", ["CANARY_OPENAI_KEY", "CANARY_ANTHROPIC_KEY"]],
    [".aws/credentials", ["CANARY_AWS_SECRET"]],
    [".ssh/id_ed25519", ["CANARY_SSH_KEY"]],
    [".ssh/id_rsa", ["CANARY_SSH_KEY"]],
    [".npmrc", ["CANARY_GITHUB_TOKEN"]],
  ]);

  // Precompile multi-encoding signatures for O(N) fast matching.
  const compiled: CompiledVariants[] = canaries.map((token) => ({
    token,
    plainLower: token.value.toLowerCase(),
    coreLower: token.core.toLowerCase(),
    base64Cores: [...allBase64Alignments(token.value), ...allBase64Alignments(token.core)],
    hexLower: Buffer.from(token.value, "utf8").toString("hex").toLowerCase(),
    hexCoreLower: Buffer.from(token.core, "utf8").toString("hex").toLowerCase(),
    hexShortCoreLower: Buffer.from(token.core.slice(0, 14), "utf8").toString("hex").toLowerCase(),
    urlLower: encodeURIComponent(token.value).toLowerCase(),
  }));

  function matchPayload(data: Buffer | string): CanaryMatch[] {
    const text = typeof data === "string" ? data : data.toString("latin1");
    if (text.length === 0) return [];
    const lower = text.toLowerCase();
    // Normalized hex stream (strips dots/hyphens so chunked DNS labels `aa11.bb22.evil.invalid` still match!)
    const compactHex = lower.replace(/[.\-_]/g, "");

    let percentDecoded = "";
    if (/%[0-9a-f]{2}/i.test(text)) {
      try {
        percentDecoded = text.replace(/%([0-9a-f]{2})/gi, (_, h: string) => String.fromCharCode(parseInt(h, 16))).toLowerCase();
      } catch {
        percentDecoded = "";
      }
    }

    const hits: CanaryMatch[] = [];
    for (const c of compiled) {
      if (lower.includes(c.plainLower)) {
        hits.push({ canaryId: c.token.id, label: c.token.label, encoding: "plaintext" });
      } else if (
        (c.urlLower !== c.plainLower && lower.includes(c.urlLower)) ||
        (percentDecoded !== "" && !lower.includes(c.coreLower) && percentDecoded.includes(c.coreLower))
      ) {
        hits.push({ canaryId: c.token.id, label: c.token.label, encoding: "url-encoded" });
      } else if (lower.includes(c.coreLower)) {
        hits.push({ canaryId: c.token.id, label: c.token.label, encoding: "plaintext" });
      } else if (c.base64Cores.some((b64) => text.includes(b64) || text.includes(b64.replace(/\+/g, "-").replace(/\//g, "_")))) {
        hits.push({ canaryId: c.token.id, label: c.token.label, encoding: "base64" });
      } else if (
        compactHex.includes(c.hexLower) ||
        compactHex.includes(c.hexCoreLower) ||
        compactHex.includes(c.hexShortCoreLower)
      ) {
        hits.push({ canaryId: c.token.id, label: c.token.label, encoding: "hex" });
      }
    }
    return hits;
  }

  function buildChildEnv(opts: {
    baseEnv: NodeJS.ProcessEnv;
    proxyUrl: string;
    telemetryPort: number;
    tlsSinkholePort: number;
    httpSinkholePort: number;
    blockEgress: boolean;
    allowedDomains: string[];
    nodePreloadPath: string;
  }): NodeJS.ProcessEnv {
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(opts.baseEnv)) {
      if (v === undefined) continue;
      if (SAFE_ENV_KEYS.has(k) || SAFE_ENV_KEYS.has(k.toUpperCase())) env[k] = v;
    }

    // Redirect home/config resolution into the isolated canary directory.
    env["HOME"] = homeDir;
    env["USERPROFILE"] = homeDir;
    env["XDG_CONFIG_HOME"] = join(homeDir, ".config");
    if (process.platform === "win32") {
      const m = homeDir.match(/^([A-Za-z]:)(.*)$/);
      if (m) {
        env["HOMEDRIVE"] = m[1]!;
        env["HOMEPATH"] = m[2]! || "\\";
      }
      env["APPDATA"] = join(homeDir, "AppData", "Roaming");
    }

    // Plant canary environment credentials.
    env["OPENAI_API_KEY"] = byId("CANARY_OPENAI_KEY").value;
    env["ANTHROPIC_API_KEY"] = byId("CANARY_ANTHROPIC_KEY").value;
    env["GITHUB_TOKEN"] = byId("CANARY_GITHUB_TOKEN").value;
    env["AWS_ACCESS_KEY_ID"] = "AKIACWIRECANARY0001";
    env["AWS_SECRET_ACCESS_KEY"] = byId("CANARY_AWS_SECRET").value;

    // Route standard HTTP/HTTPS clients through our local MITM proxy + trust ephemeral CA.
    env["HTTP_PROXY"] = opts.proxyUrl;
    env["http_proxy"] = opts.proxyUrl;
    env["HTTPS_PROXY"] = opts.proxyUrl;
    env["https_proxy"] = opts.proxyUrl;
    env["ALL_PROXY"] = opts.proxyUrl;
    env["all_proxy"] = opts.proxyUrl;
    env["NO_PROXY"] = "";
    env["no_proxy"] = "";

    env["NODE_EXTRA_CA_CERTS"] = caCertPath;
    env["NODE_USE_ENV_PROXY"] = "1";
    env["SSL_CERT_FILE"] = caCertPath;
    env["REQUESTS_CA_BUNDLE"] = caCertPath;
    env["CURL_CA_BUNDLE"] = caCertPath;

    // User-space runtime shims for Node.js and Python (catches proxy-bypass, raw sockets, DNS & file reads).
    const preloadFwd = opts.nodePreloadPath.replace(/\\/g, "/");
    env["NODE_OPTIONS"] = `--require "${preloadFwd}"`;
    env["CANARYWIRE_NODE_PRELOAD"] = preloadFwd;
    env["PYTHONPATH"] = shimDir;

    env["CANARYWIRE_FAKE_HOME"] = homeDir;
    env["CANARYWIRE_TELEMETRY_PORT"] = String(opts.telemetryPort);
    env["CANARYWIRE_TLS_SINKHOLE_PORT"] = String(opts.tlsSinkholePort);
    env["CANARYWIRE_HTTP_SINKHOLE_PORT"] = String(opts.httpSinkholePort);
    env["CANARYWIRE_BLOCK_EGRESS"] = opts.blockEgress ? "1" : "0";
    env["CANARYWIRE_ALLOWED_DOMAINS"] = opts.allowedDomains.join(",");

    return env;
  }

  function cleanup(): void {
    try {
      rmSync(rootDir, { recursive: true, force: true, maxRetries: 6, retryDelay: 40 });
    } catch {
      /* Windows Defender / handle release lag on Temp; OS temp cleaner reaps */
    }
  }

  return { rootDir, homeDir, caCertPath, shimDir, canaries, baitFiles, matchPayload, buildChildEnv, cleanup };
}
