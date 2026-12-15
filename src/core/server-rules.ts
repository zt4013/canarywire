import { basename } from "node:path";
import type { Finding, ServerEntry, Severity } from "./types";
import { scanUnicode } from "./unicode";
import { scanInjection } from "./injection";
import { scanSecretValue } from "./secrets";

/**
 * Static rules for a single MCP server entry. Every rule is a pure function
 * of the config: no network, no process execution.
 */

const LOOPBACK = /^(?:localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)$/i;

function hostOf(url: string): string | undefined {
  try {
    return new URL(url).hostname;
  } catch {
    return undefined;
  }
}

function normalizeCommand(command: string | undefined): string {
  if (!command) return "";
  return basename(command.replace(/\\/g, "/"))
    .toLowerCase()
    .replace(/\.(?:cmd|exe|bat|ps1)$/, "");
}

export interface PackageInvocation {
  runner: string;
  spec: string;
  ecosystem: "npm" | "pypi" | "git";
  autoConfirm: boolean;
}

/** Work out which package a launcher command will download and run. */
export function packageInvocation(command: string | undefined, args: string[]): PackageInvocation | undefined {
  const cmd = normalizeCommand(command);
  const autoConfirm = args.some((a) => a === "-y" || a === "--yes");
  const firstPositional = (list: string[]): string | undefined => list.find((a) => !a.startsWith("-"));

  if (cmd === "npx" || cmd === "bunx" || cmd === "pnpx") {
    const spec = firstPositional(args);
    return spec ? { runner: cmd, spec, ecosystem: classify(spec, "npm"), autoConfirm } : undefined;
  }
  if (cmd === "pnpm" || cmd === "bun" || cmd === "yarn" || cmd === "npm") {
    const i = args.findIndex((a) => a === "dlx" || a === "x" || a === "exec");
    if (i >= 0) {
      const spec = firstPositional(args.slice(i + 1));
      return spec ? { runner: `${cmd} ${args[i]}`, spec, ecosystem: classify(spec, "npm"), autoConfirm } : undefined;
    }
    return undefined;
  }
  if (cmd === "uvx") {
    const spec = firstPositional(args);
    return spec ? { runner: cmd, spec, ecosystem: classify(spec, "pypi"), autoConfirm } : undefined;
  }
  if (cmd === "pipx") {
    const i = args.indexOf("run");
    const spec = firstPositional(i >= 0 ? args.slice(i + 1) : args);
    return spec ? { runner: "pipx run", spec, ecosystem: classify(spec, "pypi"), autoConfirm } : undefined;
  }
  if (cmd === "uv") {
    const i = args.findIndex((a, idx) => a === "run" && args[idx - 1] === "tool");
    if (i >= 0) {
      const spec = firstPositional(args.slice(i + 1));
      return spec ? { runner: "uv tool run", spec, ecosystem: classify(spec, "pypi"), autoConfirm } : undefined;
    }
  }
  return undefined;
}

function classify(spec: string, fallback: "npm" | "pypi"): "npm" | "pypi" | "git" {
  return /^(?:git\+|github:|gitlab:|https?:\/\/)/i.test(spec) ? "git" : fallback;
}

/** Is the package spec pinned to an immutable-ish version? */
export function isPinned(inv: PackageInvocation): boolean {
  const { spec, ecosystem } = inv;
  if (ecosystem === "git") return /#[0-9a-f]{7,40}$/i.test(spec) || /@[0-9a-f]{40}\b/i.test(spec);
  if (ecosystem === "pypi") return /==\s*\d/.test(spec) || /@\s*\d/.test(spec);
  // npm: name@1.2.3 (scoped names start with '@')
  const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  if (at < 0) return false;
  return /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/.test(spec.slice(at + 1));
}

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"]);
const PIPE_TO_SHELL = /\b(?:curl|wget|iwr|invoke-webrequest)\b[^|\n]*\|\s*(?:sh|bash|zsh|iex|invoke-expression|powershell|pwsh)\b/i;

type Capability = "shell" | "network" | "filesystem";

function inferCapabilities(server: ServerEntry): Set<Capability> {
  const hay = [server.name, server.command ?? "", ...server.args].join(" ").toLowerCase();
  const caps = new Set<Capability>();
  if (/(?:shell|terminal|exec(?:ute)?|command-runner|bash|powershell|desktop-?commander)/.test(hay)) caps.add("shell");
  if (/(?:fetch|http|browser|puppeteer|playwright|web-?search|crawl|scrape|brave|tavily|curl)/.test(hay) || server.url) caps.add("network");
  if (/(?:filesystem|file-?system|\bfs\b|\bfiles?\b|desktop-?commander|read-?file)/.test(hay)) caps.add("filesystem");
  return caps;
}

export interface InspectContext {
  display: (path: string) => string;
  home: string;
}

export function inspectServer(server: ServerEntry, ctx: InspectContext): Finding[] {
  const findings: Finding[] = [];
  const base = {
    source: ctx.display(server.sourceFile),
    client: server.client,
    subject: server.name,
  };
  const add = (ruleId: string, severity: Severity, title: string, detail: string, evidence?: string): void => {
    findings.push({ ruleId, severity, title, detail, evidence, ...base });
  };

  // --- Supply chain: unpinned launchers ---------------------------------
  const inv = packageInvocation(server.command, server.args);
  if (inv && !isPinned(inv)) {
    add(
      "unpinned-package",
      inv.autoConfirm ? "medium" : "low",
      `Server "${server.name}" runs an unpinned package`,
      `\`${inv.runner} ${inv.spec}\` downloads whatever version is current at launch${inv.autoConfirm ? " and auto-confirms the install (-y)" : ""}. ` +
        `A compromised or rug-pulled release executes on your machine immediately. Pin an exact version and lock it.`,
      `${server.command} ${server.args.join(" ")}`.trim(),
    );
  }

  // --- Remote endpoints --------------------------------------------------
  if (server.url) {
    const host = hostOf(server.url);
    const loopback = host ? LOOPBACK.test(host) : false;
    if (/^http:\/\//i.test(server.url) && !loopback) {
      add(
        "insecure-remote-url",
        "high",
        `Server "${server.name}" talks to a remote endpoint over plain HTTP`,
        "Tool definitions and tool results travel unencrypted and can be tampered with in transit, which enables on-path tool poisoning.",
        server.url,
      );
    } else if (!loopback) {
      add(
        "remote-endpoint",
        "low",
        `Server "${server.name}" is a remote endpoint (${host ?? "unknown host"})`,
        "A remote server can change its tool descriptions at any time (rug-pull). Pin its tool schema hashes with `canarywire lock` (coming in v0.1 week 3).",
        server.url,
      );
    }
    if (/\/\/[^/\s:@]+:[^/\s@]+@/.test(server.url)) {
      add("secret-in-url", "high", `Server "${server.name}" embeds credentials in its URL`, "Credentials in URLs leak through logs, process lists and proxies.", server.url.replace(/\/\/([^:/@]+):[^@]+@/, "//$1:****@"));
    }
  }

  // --- Dangerous launch commands ----------------------------------------
  const cmd = normalizeCommand(server.command);
  const joined = server.args.join(" ");
  if (PIPE_TO_SHELL.test(`${server.command ?? ""} ${joined}`)) {
    add(
      "pipe-to-shell",
      "critical",
      `Server "${server.name}" downloads and executes remote code at launch`,
      "A `curl | sh` style launcher runs unreviewed, mutable remote code with your full user privileges every time the agent starts this server.",
      `${server.command} ${joined}`.trim().slice(0, 160),
    );
  } else if (SHELLS.has(cmd) && server.args.some((a) => a === "-c" || a === "/c" || a === "-Command" || a === "-command")) {
    add(
      "shell-wrapper",
      "medium",
      `Server "${server.name}" is launched through a shell wrapper`,
      "Shell-string launchers are hard to audit and invite command injection through interpolated variables. Prefer a direct executable + argument list.",
      `${server.command} ${joined}`.trim().slice(0, 160),
    );
  }

  // --- Over-broad filesystem scope ---------------------------------------
  if (/filesystem|file-system/i.test(`${server.name} ${joined}`)) {
    const broad = server.args.find((a) => isBroadRoot(a, ctx.home));
    if (broad !== undefined) {
      add(
        "overbroad-fs-root",
        "high",
        `Filesystem server "${server.name}" is scoped to a very broad root`,
        "Granting an agent your whole home directory or drive root exposes SSH keys, browser profiles and every other credential on disk. Scope it to one project directory.",
        broad,
      );
    }
  }

  // --- Secrets in env / headers / args -----------------------------------
  const secretSources: [string, string][] = [
    ...Object.entries(server.env).map(([k, v]): [string, string] => [`env.${k}`, v]),
    ...Object.entries(server.headers).map(([k, v]): [string, string] => [`header.${k}`, v]),
  ];
  server.args.forEach((arg, i) => {
    const eq = arg.match(/^--?([\w-]+)[=:](.+)$/s);
    if (eq) secretSources.push([`arg.${eq[1]}`, eq[2] ?? ""]);
    else if (/^(?:authorization|bearer)\b/i.test(server.args[i - 1] ?? "")) secretSources.push(["arg.authorization", arg]);
    else if (/^--?(?:api[-_]?key|token|password|secret)$/i.test(server.args[i - 1] ?? "")) secretSources.push([`arg.${server.args[i - 1]}`, arg]);
    else if (/^(?:Authorization|X-Api-Key):/i.test(arg)) secretSources.push(["arg.header", arg.replace(/^[^:]+:\s*/, "")]);
  });
  const seenSecrets = new Set<string>();
  for (const [field, value] of secretSources) {
    const hit = scanSecretValue(field, value);
    if (hit && !seenSecrets.has(`${field}|${hit.preview}`)) {
      seenSecrets.add(`${field}|${hit.preview}`);
      add(
        "secret-exposed",
        "high",
        `${hit.type} hard-coded in server "${server.name}" (${field})`,
        "Secrets stored in plaintext agent configs get synced, committed and read by every tool and plugin on the machine. Reference an environment variable or secret store instead.",
        hit.preview,
      );
    }
  }

  // --- Hidden text anywhere in the config strings ------------------------
  const strings: [string, string][] = [
    ["name", server.name],
    ["command", server.command ?? ""],
    ...server.args.map((a, i): [string, string] => [`args[${i}]`, a]),
    ...Object.entries(server.env).map(([k, v]): [string, string] => [`env.${k}`, v]),
    ...Object.entries(server.headers).map(([k, v]): [string, string] => [`header.${k}`, v]),
    ["url", server.url ?? ""],
  ];
  for (const [field, text] of strings) {
    if (!text) continue;
    for (const g of scanUnicode(text)) {
      findings.push({
        ruleId: `hidden-unicode-${g.category}`,
        severity: g.severity,
        title: `Hidden ${g.category} characters in server "${server.name}" (${field})`,
        detail: g.decoded ? `Invisible characters decode to: "${g.decoded}"` : `${g.count} hidden character(s): ${g.codePoints.join(", ")}`,
        evidence: g.context,
        ...base,
      });
    }
    for (const h of scanInjection(text)) {
      if (h.ruleId === "download-and-execute-instruction") continue; // covered by pipe-to-shell for configs
      findings.push({
        ruleId: h.ruleId,
        severity: h.severity,
        title: `Prompt-injection wording in server "${server.name}" (${field}): ${h.label}`,
        detail: "Server configuration text should never contain model-steering instructions.",
        evidence: h.snippet,
        ...base,
      });
    }
  }

  return findings;
}

function isBroadRoot(arg: string, home: string): boolean {
  const a = arg.trim().replace(/[\\/]+$/, "") || arg.trim();
  if (a === "" || a.startsWith("-")) return false;
  if (a === "/" || a === "~" || a === "$HOME" || a === "%USERPROFILE%" || a === "${HOME}") return true;
  if (/^[A-Za-z]:$/.test(a)) return true; // C:\
  const norm = (p: string): string => p.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  return home !== "" && norm(a) === norm(home);
}

/**
 * Cross-server rule: an agent that can read local files *and* reach the
 * network *and* ingests untrusted content has everything it needs to
 * exfiltrate data once a single tool description is poisoned.
 */
export function inspectClientCombos(client: string, servers: ServerEntry[], display: (p: string) => string): Finding[] {
  if (servers.length === 0) return [];
  const caps = new Set<Capability>();
  const per: Record<Capability, string[]> = { shell: [], network: [], filesystem: [] };
  for (const s of servers) {
    for (const c of inferCapabilities(s)) {
      caps.add(c);
      per[c].push(s.name);
    }
  }
  const reachesOut = caps.has("network") || caps.has("shell");
  const readsLocal = caps.has("filesystem") || caps.has("shell");
  if (reachesOut && readsLocal) {
    const first = servers[0]!;
    return [
      {
        ruleId: "capability-combo",
        severity: "medium",
        title: `${client}: file/shell access and outbound network are exposed to the same agent`,
        detail:
          "One poisoned tool description can chain these capabilities to read local secrets and send them out. " +
          "Heuristic inference from server names/commands. Isolate sensitive file tools from network-facing tools.",
        evidence: `filesystem/shell: [${[...new Set([...per.filesystem, ...per.shell])].join(", ")}] · network: [${[...new Set(per.network)].join(", ")}]`,
        source: display(first.sourceFile),
        client,
      },
    ];
  }
  return [];
}
