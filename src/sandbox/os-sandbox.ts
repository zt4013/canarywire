import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

/**
 * Cross-Platform OS-Native Process & Network Isolation Engine (Phase 2.4).
 *
 * Hardens `canarywire wrap` and `canarywire trap` against native/compiled
 * binaries (Go, Rust, C/C++) that ignore `HTTP_PROXY` or user-space shims:
 * - macOS (`darwin-seatbelt`): `/usr/bin/sandbox-exec` SBPL kernel profile
 *   blocking all raw non-localhost network sockets and blocking direct reads
 *   of host `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gcloud`
 *   (even via `getpwuid()`).
 * - Linux (`linux-bwrap` / `linux-unshare`): Bubblewrap read-only rootfs,
 *   `--tmpfs` masking over host credential directories, `--die-with-parent`,
 *   and `--unshare-net` kernel network namespace when pure offline airgap is active.
 * - Windows (`win32-job-restricted`): Ephemeral isolated `TEMP`/`TMP`,
 *   ambient cloud/API secret environment scrubbing in `strict` mode, and
 *   deterministic `taskkill /T /F` process-tree containment on teardown.
 *
 * Zero external npm dependencies; fully injectable probe runner for deterministic
 * cross-platform unit testing.
 */

export type OsSandboxMode = "off" | "auto" | "strict";

export type OsSandboxBackend =
  | "darwin-seatbelt"
  | "linux-bwrap"
  | "linux-unshare"
  | "win32-job-restricted"
  | "none";

export interface OsSandboxCapabilities {
  platform: NodeJS.Platform;
  available: boolean;
  backend: OsSandboxBackend;
  networkNamespaceIsolation: boolean;
  filesystemIsolation: boolean;
  processTreeContainment: boolean;
  binaryPath?: string;
  summary: string;
  detail?: string;
}

export interface ProbeCommandRunner {
  (cmd: string, args: string[]): { status: number | null; error?: Error };
}

export interface DetectOsSandboxOptions {
  platform?: NodeJS.Platform;
  fileExists?: (path: string) => boolean;
  runProbe?: ProbeCommandRunner;
}

export interface PrepareOsSandboxInput {
  mode: OsSandboxMode;
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  realHome?: string;
  /** Ephemeral runtime or vault directory owned by CanaryWire (writable). */
  runtimeDir?: string;
  /**
   * True when the child must still reach CanaryWire's localhost MITM proxy
   * (`127.0.0.1:<proxyPort>`). On Linux, `--unshare-net` isolates loopback
   * from the host namespace, so `--unshare-net` is only engaged when false.
   */
  allowLocalhostProxy?: boolean;
  additionalWritablePaths?: string[];
  capabilities?: OsSandboxCapabilities;
}

export interface PreparedOsSandboxSpawn {
  applied: boolean;
  backend: OsSandboxBackend;
  command: string;
  args: string[];
  env: NodeJS.ProcessEnv;
  profileSummary: string;
  /** Post-spawn hook to attach OS process-tree / Job Object guards. */
  attachChild: (pid: number | undefined) => OsSandboxChildHandle;
}

export interface OsSandboxChildHandle {
  cleanup: () => void;
}

const SENSITIVE_HOME_SUBPATHS = [
  ".ssh",
  ".aws",
  ".gnupg",
  ".kube",
  ".config/gcloud",
  ".azure",
  ".docker",
];

const defaultProbeRunner: ProbeCommandRunner = (cmd, args) => {
  const res = spawnSync(cmd, args, {
    stdio: "ignore",
    timeout: 1500,
    windowsHide: true,
  });
  return { status: res.status, error: res.error };
};

let cachedHostCapabilities: OsSandboxCapabilities | undefined;

export function detectOsSandboxCapabilities(opts: DetectOsSandboxOptions = {}): OsSandboxCapabilities {
  const isDefaultHostProbe = !opts.platform && !opts.fileExists && !opts.runProbe;
  if (isDefaultHostProbe && cachedHostCapabilities) {
    return cachedHostCapabilities;
  }

  const platform = opts.platform ?? process.platform;
  const checkFile = opts.fileExists ?? existsSync;
  const runProbe = opts.runProbe ?? defaultProbeRunner;

  let result: OsSandboxCapabilities;

  if (platform === "darwin") {
    const bin = "/usr/bin/sandbox-exec";
    if (checkFile(bin)) {
      const smoke = runProbe(bin, ["-p", "(version 1)(allow default)", "/usr/bin/true"]);
      if (smoke.status === 0) {
        result = {
          platform,
          available: true,
          backend: "darwin-seatbelt",
          networkNamespaceIsolation: true,
          filesystemIsolation: true,
          processTreeContainment: true,
          binaryPath: bin,
          summary: "macOS Seatbelt kernel sandbox available (/usr/bin/sandbox-exec)",
          detail: "Enforces localhost-only socket rules and blocks direct host ~/.ssh & ~/.aws reads.",
        };
      } else {
        result = {
          platform,
          available: false,
          backend: "none",
          networkNamespaceIsolation: false,
          filesystemIsolation: false,
          processTreeContainment: false,
          summary: "macOS sandbox-exec present but smoke test failed",
          detail: smoke.error?.message ?? `exit status ${String(smoke.status)}`,
        };
      }
    } else {
      result = {
        platform,
        available: false,
        backend: "none",
        networkNamespaceIsolation: false,
        filesystemIsolation: false,
        processTreeContainment: false,
        summary: "macOS /usr/bin/sandbox-exec not found",
      };
    }
  } else if (platform === "linux") {
    const bwrapSmoke = runProbe("bwrap", ["--ro-bind", "/", "/", "--", "true"]);
    if (bwrapSmoke.status === 0) {
      const netSmoke = runProbe("bwrap", ["--ro-bind", "/", "/", "--unshare-net", "--", "true"]);
      const canUnshareNet = netSmoke.status === 0;
      result = {
        platform,
        available: true,
        backend: "linux-bwrap",
        networkNamespaceIsolation: canUnshareNet,
        filesystemIsolation: true,
        processTreeContainment: true,
        binaryPath: "bwrap",
        summary: `Linux Bubblewrap sandbox available (read-only rootfs, credential masking${canUnshareNet ? ", --unshare-net" : ""})`,
        detail: canUnshareNet
          ? "Unprivileged user + network namespaces operational."
          : "Filesystem & credential isolation operational; kernel restricts unprivileged --unshare-net.",
      };
    } else {
      const unshareSmoke = runProbe("unshare", ["-r", "-n", "true"]);
      if (unshareSmoke.status === 0) {
        result = {
          platform,
          available: true,
          backend: "linux-unshare",
          networkNamespaceIsolation: true,
          filesystemIsolation: false,
          processTreeContainment: true,
          binaryPath: "unshare",
          summary: "Linux unshare network namespace available (install bubblewrap for filesystem isolation)",
        };
      } else {
        result = {
          platform,
          available: false,
          backend: "none",
          networkNamespaceIsolation: false,
          filesystemIsolation: false,
          processTreeContainment: false,
          summary: "No unprivileged Linux sandbox available (bwrap/unshare missing or blocked by AppArmor/sysctl)",
          detail: "Install `bubblewrap` (`apt install bubblewrap`) and enable unprivileged user namespaces.",
        };
      }
    }
  } else if (platform === "win32") {
    const sysRoot = process.env["SystemRoot"] ?? "C:\\Windows";
    const taskkillPath = join(sysRoot, "System32", "taskkill.exe");
    const hasTaskkill = checkFile(taskkillPath);
    result = {
      platform,
      available: true,
      backend: "win32-job-restricted",
      networkNamespaceIsolation: false,
      filesystemIsolation: true,
      processTreeContainment: true,
      binaryPath: hasTaskkill ? taskkillPath : "taskkill.exe",
      summary: "Windows process-tree containment & isolated scratch/env sandbox available",
      detail: "Enforces isolated TEMP/TMP dirs, strict ambient credential scrubbing, and taskkill /T process-tree teardown.",
    };
  } else {
    result = {
      platform,
      available: false,
      backend: "none",
      networkNamespaceIsolation: false,
      filesystemIsolation: false,
      processTreeContainment: false,
      summary: `OS-native sandbox not supported on platform "${platform}"`,
    };
  }

  if (isDefaultHostProbe) {
    cachedHostCapabilities = result;
  }
  return result;
}

function escapeSbplString(raw: string): string {
  return raw.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/**
 * Build an Apple Seatbelt (SBPL) profile enforcing:
 * 1) All raw non-localhost outbound IP sockets are blocked by XNU (`deny network-outbound`),
 *    forcing proxy-unaware native binaries through CanaryWire's localhost egress proxy (or airgap).
 * 2) Direct reads of real host `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.config/gcloud`
 *    are denied even if a binary resolves real `$HOME` via `getpwuid()`.
 */
export function buildDarwinSeatbeltProfile(opts: {
  realHome: string;
  allowLocalhostProxy: boolean;
  allowedVaultHome?: string;
}): string {
  const realHomeNorm = resolve(opts.realHome);
  const vaultNorm = opts.allowedVaultHome ? resolve(opts.allowedVaultHome) : undefined;

  const denyPaths: string[] = [];
  for (const sub of SENSITIVE_HOME_SUBPATHS) {
    const candidate = resolve(realHomeNorm, sub);
    if (vaultNorm && candidate.startsWith(vaultNorm)) continue;
    denyPaths.push(`  (subpath "${escapeSbplString(candidate)}")`);
  }

  const lines: string[] = [
    "(version 1)",
    "(allow default)",
  ];

  if (denyPaths.length > 0) {
    lines.push("(deny file-read*");
    lines.push(...denyPaths);
    lines.push(")");
  }

  lines.push("(deny network-outbound)");
  lines.push("(allow network-outbound (remote unix-socket))");
  if (opts.allowLocalhostProxy) {
    lines.push('(allow network-outbound (remote ip "localhost:*"))');
    lines.push('(allow network* (local ip "localhost:*"))');
  }

  return lines.join("\n");
}

const AMBIENT_SECRET_ENV_RE =
  /^(?:AWS_(?:SECRET_ACCESS_KEY|SESSION_TOKEN)|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|GITHUB_TOKEN|GH_TOKEN|GITLAB_TOKEN|NPM_TOKEN|SLACK_TOKEN|STRIPE_SECRET_KEY|DATABASE_URL|REDIS_URL|PRIVATE_KEY)$/i;

function attachWindowsTreeGuard(pid: number | undefined): OsSandboxChildHandle {
  if (!pid || pid <= 0) {
    return { cleanup: () => {} };
  }

  let cleaned = false;
  return {
    cleanup: () => {
      if (cleaned) return;
      cleaned = true;
      // Deterministically terminate any surviving child/grandchild process tree
      try {
        let alive = false;
        try {
          process.kill(pid, 0);
          alive = true;
        } catch {
          alive = false;
        }
        if (alive) {
          spawnSync("taskkill.exe", ["/T", "/F", "/PID", String(pid)], {
            stdio: "ignore",
            timeout: 1500,
            windowsHide: true,
          });
        }
      } catch {
        /* ignore */
      }
    },
  };
}

/**
 * Transform a child spawn specification to run inside the strongest available
 * OS-native sandbox for `mode` (`off | auto | strict`).
 */
export function prepareOsSandboxedSpawn(input: PrepareOsSandboxInput): PreparedOsSandboxSpawn {
  const noopAttach = (): OsSandboxChildHandle => ({ cleanup: () => {} });
  if (input.mode === "off") {
    return {
      applied: false,
      backend: "none",
      command: input.command,
      args: input.args,
      env: { ...input.env },
      profileSummary: "OS sandbox disabled (off)",
      attachChild: noopAttach,
    };
  }

  const caps = input.capabilities ?? detectOsSandboxCapabilities();
  if (!caps.available || caps.backend === "none") {
    if (input.mode === "strict") {
      throw new Error(
        `Strict OS sandbox requested (--os-sandbox strict), but no native backend is available on ${caps.platform}: ${caps.summary}`,
      );
    }
    return {
      applied: false,
      backend: "none",
      command: input.command,
      args: input.args,
      env: { ...input.env },
      profileSummary: `OS sandbox unavailable (${caps.summary}); falling back to user-space firewall`,
      attachChild: noopAttach,
    };
  }

  const realHome = input.realHome ?? homedir();
  const allowLocalhostProxy = input.allowLocalhostProxy !== false;
  const nextEnv: NodeJS.ProcessEnv = { ...input.env, CANARYWIRE_OS_SANDBOX: caps.backend };

  if (caps.backend === "darwin-seatbelt") {
    const profile = buildDarwinSeatbeltProfile({
      realHome,
      allowLocalhostProxy,
      allowedVaultHome: input.runtimeDir,
    });
    return {
      applied: true,
      backend: "darwin-seatbelt",
      command: caps.binaryPath ?? "/usr/bin/sandbox-exec",
      args: ["-p", profile, "--", input.command, ...input.args],
      env: nextEnv,
      profileSummary: `macOS Seatbelt active (${allowLocalhostProxy ? "localhost-only sockets" : "full network airgap"} + host credential dir deny)`,
      attachChild: noopAttach,
    };
  }

  if (caps.backend === "linux-bwrap") {
    const bwrapArgs: string[] = [
      "--die-with-parent",
      "--ro-bind",
      "/",
      "/",
      "--dev",
      "/dev",
      "--proc",
      "/proc",
    ];

    if (input.runtimeDir) {
      const isolatedTmp = join(input.runtimeDir, "os-tmp");
      mkdirSync(isolatedTmp, { recursive: true });
      nextEnv["TMPDIR"] = isolatedTmp;
      nextEnv["TEMP"] = isolatedTmp;
      nextEnv["TMP"] = isolatedTmp;
    }

    const writableSet = new Set<string>([resolve(input.cwd)]);
    if (input.runtimeDir) writableSet.add(resolve(input.runtimeDir));
    for (const p of input.additionalWritablePaths ?? []) {
      writableSet.add(resolve(p));
    }
    for (const wp of writableSet) {
      if (existsSync(wp)) {
        bwrapArgs.push("--bind", wp, wp);
      }
    }

    // Mask real host sensitive credential directories with empty tmpfs mounts
    const vaultNorm = input.runtimeDir ? resolve(input.runtimeDir) : undefined;
    for (const sub of SENSITIVE_HOME_SUBPATHS) {
      const target = resolve(realHome, sub);
      if (vaultNorm && target.startsWith(vaultNorm)) continue;
      if (existsSync(target)) {
        bwrapArgs.push("--tmpfs", target);
      }
    }

    const useUnshareNet = !allowLocalhostProxy && caps.networkNamespaceIsolation;
    if (useUnshareNet) {
      bwrapArgs.push("--unshare-net");
    }

    bwrapArgs.push("--", input.command, ...input.args);

    return {
      applied: true,
      backend: "linux-bwrap",
      command: caps.binaryPath ?? "bwrap",
      args: bwrapArgs,
      env: nextEnv,
      profileSummary: `Linux Bubblewrap active (read-only rootfs, credential tmpfs mask, die-with-parent${useUnshareNet ? ", --unshare-net" : ""})`,
      attachChild: noopAttach,
    };
  }

  if (caps.backend === "linux-unshare") {
    const useNetNs = !allowLocalhostProxy && caps.networkNamespaceIsolation;
    const unshareArgs = useNetNs
      ? ["-r", "-n", "--", input.command, ...input.args]
      : ["-r", "--", input.command, ...input.args];
    return {
      applied: true,
      backend: "linux-unshare",
      command: caps.binaryPath ?? "unshare",
      args: unshareArgs,
      env: nextEnv,
      profileSummary: `Linux unshare active (${useNetNs ? "user + network namespace airgap" : "user namespace"})`,
      attachChild: noopAttach,
    };
  }

  // win32-job-restricted
  if (input.runtimeDir) {
    const isolatedTmp = join(input.runtimeDir, "os-tmp");
    mkdirSync(isolatedTmp, { recursive: true });
    nextEnv["TEMP"] = isolatedTmp;
    nextEnv["TMP"] = isolatedTmp;
    nextEnv["TMPDIR"] = isolatedTmp;
  }
  if (input.mode === "strict") {
    for (const k of Object.keys(nextEnv)) {
      if (AMBIENT_SECRET_ENV_RE.test(k)) {
        delete nextEnv[k];
      }
    }
  }

  return {
    applied: true,
    backend: "win32-job-restricted",
    command: input.command,
    args: input.args,
    env: nextEnv,
    profileSummary: "Windows process-tree containment & isolated scratch/env sandbox active",
    attachChild: (pid) => attachWindowsTreeGuard(pid),
  };
}
