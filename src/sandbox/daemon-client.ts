import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { TaintSummary } from "../core/taint";
import type { Severity } from "../core/types";
import type { WrapAuditEvent, WrapMode } from "./stdio-firewall";

/**
 * Shared local IPC contract and HTTP client between `canarywire wrap` /
 * `canarywire proxy` instances and the local `canarywire daemon` control plane.
 *
 * Strictly localhost-only, authenticated with an ephemeral per-daemon token
 * stored with owner-only permissions in `~/.canarywire/daemon.json`.
 */

export type ApprovalDecision = "allow_once" | "allow_session" | "deny";

export interface DaemonDescriptor {
  pid: number;
  url: string;
  token: string;
  startedAt: string;
  version: string;
}

export interface ApprovalRequestInput {
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy";
  kind: WrapAuditEvent["kind"];
  severity: Severity;
  toolName?: string;
  summary: string;
  detail: string;
  timeoutMs: number;
}

export interface ApprovalRequestRecord extends ApprovalRequestInput {
  id: string;
  createdAt: string;
  expiresAt: string;
  status: "pending" | "resolved" | "expired";
  decision?: ApprovalDecision;
  resolvedAt?: string;
}

export interface DaemonTelemetryPayload {
  sessionId: string;
  sessionName: string;
  transport: "stdio" | "http-proxy";
  mode: WrapMode;
  event?: WrapAuditEvent;
  taint?: TaintSummary;
}

export function defaultDaemonStatePath(): string {
  if (process.env["CANARYWIRE_DAEMON_STATE"]) {
    return process.env["CANARYWIRE_DAEMON_STATE"];
  }
  return join(homedir(), ".canarywire", "daemon.json");
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    // EPERM means process exists but owned by another user
    return (e as NodeJS.ErrnoException)?.code === "EPERM";
  }
}

export function writeDaemonDescriptor(desc: DaemonDescriptor, statePath = defaultDaemonStatePath()): void {
  const dir = dirname(statePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeFileSync(statePath, JSON.stringify(desc, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
}

export function readDaemonDescriptor(statePath = defaultDaemonStatePath()): DaemonDescriptor | undefined {
  if (!existsSync(statePath)) return undefined;
  try {
    const raw = JSON.parse(readFileSync(statePath, "utf8")) as Partial<DaemonDescriptor>;
    if (
      typeof raw.pid !== "number" ||
      typeof raw.url !== "string" ||
      typeof raw.token !== "string" ||
      !raw.url.startsWith("http://")
    ) {
      return undefined;
    }
    if (!isPidAlive(raw.pid)) return undefined;
    return {
      pid: raw.pid,
      url: raw.url.replace(/\/+$/, ""),
      token: raw.token,
      startedAt: typeof raw.startedAt === "string" ? raw.startedAt : new Date().toISOString(),
      version: typeof raw.version === "string" ? raw.version : "2.0.0",
    };
  } catch {
    return undefined;
  }
}

export function removeDaemonDescriptor(expectedPid: number, statePath = defaultDaemonStatePath()): void {
  if (!existsSync(statePath)) return;
  try {
    const raw = JSON.parse(readFileSync(statePath, "utf8")) as Partial<DaemonDescriptor>;
    if (raw.pid === expectedPid) {
      rmSync(statePath, { force: true });
    }
  } catch {
    /* ignore */
  }
}

export interface DaemonClientOptions {
  url?: string;
  token?: string;
  statePath?: string;
}

export class DaemonClient {
  private readonly explicitUrl?: string;
  private readonly explicitToken?: string;
  private readonly statePath: string;

  constructor(opts: DaemonClientOptions = {}) {
    this.explicitUrl = opts.url ? opts.url.replace(/\/+$/, "") : undefined;
    this.explicitToken = opts.token;
    this.statePath = opts.statePath ?? defaultDaemonStatePath();
  }

  private resolveTarget(): { url: string; token: string } | undefined {
    const desc = readDaemonDescriptor(this.statePath);
    if (this.explicitUrl) {
      return {
        url: this.explicitUrl,
        token: this.explicitToken ?? desc?.token ?? "",
      };
    }
    if (!desc) return undefined;
    return { url: desc.url, token: this.explicitToken ?? desc.token };
  }

  /**
   * Non-blocking telemetry push into the running local daemon (best-effort).
   */
  reportEvent(payload: DaemonTelemetryPayload): void {
    const target = this.resolveTarget();
    if (!target) return;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1500);
    fetch(`${target.url}/api/events`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CanaryWire-Token": target.token,
      },
      body: JSON.stringify(payload),
      signal: controller.signal,
    })
      .then((res) => res.body?.cancel())
      .catch(() => {})
      .finally(() => clearTimeout(timer));
  }

  /**
   * Synchronous-to-caller interactive approval request (`--mode prompt`).
   * Waits for user decision in the live dashboard or API; strictly fails
   * closed (`"deny"`) if the daemon is unreachable or the timeout elapses.
   */
  async requestApproval(req: ApprovalRequestInput): Promise<ApprovalDecision> {
    const target = this.resolveTarget();
    if (!target) return "deny";

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1000, req.timeoutMs + 2500));
    try {
      const res = await fetch(`${target.url}/api/approvals`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CanaryWire-Token": target.token,
        },
        body: JSON.stringify(req),
        signal: controller.signal,
      });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        return "deny";
      }
      const data = (await res.json()) as { decision?: unknown };
      if (data.decision === "allow_once" || data.decision === "allow_session" || data.decision === "deny") {
        return data.decision;
      }
      return "deny";
    } catch {
      return "deny";
    } finally {
      clearTimeout(timer);
    }
  }
}
