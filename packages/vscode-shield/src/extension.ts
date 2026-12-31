import { spawnSync } from "node:child_process";
import type * as vscode from "vscode";
import {
  computeShieldBadgeState,
  LiveShieldClient,
} from "./shield-client";
import type {
  ShieldApprovalDecision,
  ShieldApprovalRecord,
  ShieldEventEnvelope,
  ShieldSnapshot,
} from "./shield-client";

/**
 * CanaryWire Live Shield Extension for VS Code, Cursor, Windsurf & Antigravity.
 *
 * Renders a live status-bar security indicator (`CLEAN` / `TAINTED` / `APPROVALS`)
 * backed by `127.0.0.1:8788` SSE, and surfaces native IDE approval buttons for
 * `--mode prompt` pauses without switching out of the editor.
 */

interface MenuQuickPickItem extends vscode.QuickPickItem {
  action:
    | "approve-prompt"
    | "open-dashboard"
    | "start-daemon"
    | "install-service"
    | "init-all-guards"
    | "show-logs"
    | "noop";
  approvalId?: string;
}

const ACTION_ALLOW_ONCE = "Allow Once";
const ACTION_ALLOW_SESSION = "Allow Tool (Session)";
const ACTION_DENY = "Deny";

let activeClient: LiveShieldClient | undefined;

let cachedCliLauncherPrefix: string | undefined;

function resolveCliLauncherPrefix(): string {
  if (cachedCliLauncherPrefix !== undefined) return cachedCliLauncherPrefix;
  const probe = spawnSync(process.platform === "win32" ? "where" : "which", ["canarywire"], {
    stdio: "ignore",
    shell: false,
    windowsHide: true,
    timeout: 1500,
  });
  cachedCliLauncherPrefix = probe.status === 0 ? "canarywire" : "npx -y canarywire@latest";
  return cachedCliLauncherPrefix;
}

function mapChoiceToDecision(choice: string | undefined): ShieldApprovalDecision | undefined {
  if (choice === ACTION_ALLOW_ONCE) return "allow_once";
  if (choice === ACTION_ALLOW_SESSION) return "allow_session";
  if (choice === ACTION_DENY) return "deny";
  return undefined;
}

export function activate(
  context: vscode.ExtensionContext,
  injectedVscode?: typeof vscode,
): { client: LiveShieldClient; statusBar: vscode.StatusBarItem } {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const hostVscode: typeof vscode = injectedVscode ?? (require("vscode") as typeof vscode);
  const output = hostVscode.window.createOutputChannel("CanaryWire Live Shield");
  const statusBar = hostVscode.window.createStatusBarItem(
    hostVscode.StatusBarAlignment.Right,
    120,
  );
  statusBar.name = "CanaryWire Live Shield";
  statusBar.command = "canarywire.menu";

  const notifiedApprovalIds = new Set<string>();

  const getSettings = () => {
    const cfg = hostVscode.workspace.getConfiguration("canarywire");
    return {
      statePath: cfg.get<string>("daemonStatePath", ""),
      daemonUrl: cfg.get<string>("daemonUrl", ""),
      promptNotifications: cfg.get<boolean>("promptNotifications", true),
      blockNotifications: cfg.get<boolean>("blockNotifications", true),
    };
  };

  const renderStatusBar = (snap: ShieldSnapshot): void => {
    const badge = computeShieldBadgeState(snap);
    statusBar.text = badge.text;
    const md = new hostVscode.MarkdownString(badge.tooltipMarkdown, true);
    md.isTrusted = false;
    statusBar.tooltip = md;

    if (badge.backgroundKind === "error") {
      statusBar.backgroundColor = new hostVscode.ThemeColor("statusBarItem.errorBackground");
    } else if (badge.backgroundKind === "warning") {
      statusBar.backgroundColor = new hostVscode.ThemeColor("statusBarItem.warningBackground");
    } else {
      statusBar.backgroundColor = undefined;
    }
    statusBar.show();
  };

  const promptForApprovalInIde = async (
    client: LiveShieldClient,
    approval: ShieldApprovalRecord,
  ): Promise<void> => {
    const secLeft = Math.max(1, Math.ceil((Date.parse(approval.expiresAt) - Date.now()) / 1000));
    const msg = `[CanaryWire ${approval.severity.toUpperCase()}] ${approval.summary} — ${approval.detail} (${approval.sessionName}, ${secLeft}s timeout)`;
    const showFn =
      approval.severity === "critical"
        ? hostVscode.window.showErrorMessage
        : hostVscode.window.showWarningMessage;

    const choice = await showFn(msg, ACTION_DENY, ACTION_ALLOW_ONCE, ACTION_ALLOW_SESSION);
    const decision = mapChoiceToDecision(choice);
    if (!decision) {
      // Dismissed without clicking: leave pending so user can click status bar or let fail-closed timer deny
      return;
    }

    const ok = await client.resolveApproval(approval.id, decision);
    if (ok) {
      output.appendLine(
        `[${new Date().toISOString()}] [PROMPT RESOLVED] ${approval.id} -> ${decision.toUpperCase()} (${approval.summary})`,
      );
    }
  };

  const settings = getSettings();
  const client = new LiveShieldClient({
    statePath: settings.statePath || undefined,
    daemonUrl: settings.daemonUrl || undefined,
    onStateChange: (snap) => {
      renderStatusBar(snap);
    },
    onApprovalRequest: (approval) => {
      output.appendLine(
        `[${approval.createdAt}] [PROMPT PENDING ${approval.id}] [${approval.severity.toUpperCase()}] ${approval.sessionName}: ${approval.summary} — ${approval.detail}`,
      );
      if (notifiedApprovalIds.has(approval.id)) return;
      notifiedApprovalIds.add(approval.id);
      if (notifiedApprovalIds.size > 256) {
        const oldest = notifiedApprovalIds.values().next().value;
        if (oldest) notifiedApprovalIds.delete(oldest);
      }
      if (getSettings().promptNotifications) {
        void promptForApprovalInIde(client, approval);
      }
    },
    onApprovalResolved: (res) => {
      notifiedApprovalIds.delete(res.id);
    },
    onSecurityEvent: (env: ShieldEventEnvelope) => {
      const ev = env.event;
      output.appendLine(
        `[${ev.ts}] [${ev.action.toUpperCase()}] [${ev.severity.toUpperCase()}] [${ev.kind}] ${env.sessionName}: ${ev.summary} — ${ev.detail}`,
      );
      if (
        ev.action === "blocked" &&
        (ev.severity === "critical" || ev.severity === "high") &&
        getSettings().blockNotifications
      ) {
        void hostVscode.window
          .showWarningMessage(
            `CanaryWire blocked ${ev.kind}: ${ev.summary} (${env.sessionName})`,
            "Show Event Log",
            "Open Dashboard",
          )
          .then((picked: string | undefined) => {
            if (picked === "Show Event Log") output.show(true);
            else if (picked === "Open Dashboard") {
              void hostVscode.commands.executeCommand("canarywire.openDashboard");
            }
          });
      }
    },
  });
  activeClient = client;

  const runInTerminal = (title: string, cmd: string): void => {
    const term = hostVscode.window.createTerminal(title);
    term.show();
    term.sendText(cmd, true);
  };

  const openDashboardCmd = hostVscode.commands.registerCommand("canarywire.openDashboard", async () => {
    const snap = client.getSnapshot();
    const url = snap.daemonUrl ?? "http://127.0.0.1:8788";
    await hostVscode.env.openExternal(hostVscode.Uri.parse(url));
  });

  const startDaemonCmd = hostVscode.commands.registerCommand("canarywire.startDaemon", () => {
    runInTerminal("CanaryWire Daemon", `${resolveCliLauncherPrefix()} daemon`);
  });

  const showLogsCmd = hostVscode.commands.registerCommand("canarywire.showLogs", () => {
    output.show();
  });

  const reviewApprovalsCmd = hostVscode.commands.registerCommand(
    "canarywire.reviewApprovals",
    async (specificId?: unknown) => {
      const snap = client.getSnapshot();
      if (snap.pendingApprovals.length === 0) {
        void hostVscode.window.showInformationMessage("CanaryWire: 0 pending approval prompts.");
        return;
      }
      const target =
        typeof specificId === "string"
          ? snap.pendingApprovals.find((a) => a.id === specificId) ?? snap.pendingApprovals[0]!
          : snap.pendingApprovals[0]!;
      await promptForApprovalInIde(client, target);
    },
  );

  const menuCmd = hostVscode.commands.registerCommand("canarywire.menu", async () => {
    const snap = client.getSnapshot();
    const items: MenuQuickPickItem[] = [];

    if (!snap.connected) {
      items.push(
        {
          label: "$(play) Start Local Live Shield Daemon",
          description: "npx canarywire daemon (127.0.0.1:8788)",
          action: "start-daemon",
        },
        {
          label: "$(rocket) Install Zero-Sudo Login Autostart",
          description: "npx canarywire service install",
          action: "install-service",
        },
        {
          label: "$(shield) Initialize All Workspace Guards",
          description: "npx canarywire init --all-guards --mode prompt",
          action: "init-all-guards",
        },
        {
          label: "$(output) Show CanaryWire Event Log",
          action: "show-logs",
        },
      );
    } else {
      for (const pending of snap.pendingApprovals) {
        items.push({
          label: `$(bell-dot) [${pending.severity.toUpperCase()}] Approve / Deny: ${pending.summary}`,
          description: pending.sessionName,
          detail: pending.detail,
          alwaysShow: true,
          action: "approve-prompt",
          approvalId: pending.id,
        });
      }

      for (const sess of snap.sessions.slice(0, 6)) {
        const taintLabel = sess.taint?.tainted
          ? `TAINTED (${sess.taint.tokenCount})`
          : "CLEAN";
        const lineageMeta = sess.lineage?.parentSessionId
          ? ` · parent=${sess.lineage.parentSessionId.slice(0, 10)}${sess.lineage.agentRole ? ` · role=${sess.lineage.agentRole}` : ""}`
          : sess.lineage?.agentRole
            ? ` · role=${sess.lineage.agentRole}`
            : "";
        items.push({
          label: `${sess.taint?.tainted ? "$(flame)" : "$(pass)"} ${sess.sessionName}`,
          description: `${taintLabel} · ${sess.transport}${lineageMeta} · ${sess.eventCount} events · ${sess.blockedCount} blocked`,
          action: "noop",
        });
      }

      items.push(
        {
          label: "$(globe) Open Live Shield Web Dashboard",
          description: snap.daemonUrl ?? "http://127.0.0.1:8788",
          action: "open-dashboard",
        },
        {
          label: "$(output) Show Live Security Event Log",
          description: `${snap.events.length} buffered events`,
          action: "show-logs",
        },
        {
          label: "$(shield) Initialize Workspace Guards (`init --all-guards`)",
          action: "init-all-guards",
        },
      );
    }

    const picked = await hostVscode.window.showQuickPick(items, {
      title: snap.connected
        ? `CanaryWire Live Shield (${snap.sessions.length} sessions · ${snap.routes.length} routes)`
        : "CanaryWire Live Shield (Daemon Offline)",
      placeHolder: "Select a security action or pending approval",
      matchOnDescription: true,
      matchOnDetail: true,
    });

    if (!picked) return;
    if (picked.action === "approve-prompt") {
      await hostVscode.commands.executeCommand("canarywire.reviewApprovals", picked.approvalId);
    } else if (picked.action === "open-dashboard") {
      await hostVscode.commands.executeCommand("canarywire.openDashboard");
    } else if (picked.action === "start-daemon") {
      await hostVscode.commands.executeCommand("canarywire.startDaemon");
    } else if (picked.action === "install-service") {
      runInTerminal("CanaryWire Service", `${resolveCliLauncherPrefix()} service install`);
    } else if (picked.action === "init-all-guards") {
      runInTerminal("CanaryWire Init", `${resolveCliLauncherPrefix()} init --all-guards --mode prompt`);
    } else if (picked.action === "show-logs") {
      output.show();
    }
  });

  const cfgSub = hostVscode.workspace.onDidChangeConfiguration((e) => {
    if (e.affectsConfiguration("canarywire")) {
      const next = getSettings();
      client.updateConfig({
        statePath: next.statePath || undefined,
        daemonUrl: next.daemonUrl || undefined,
      });
    }
  });

  renderStatusBar(client.getSnapshot());
  client.start();

  context.subscriptions.push(
    statusBar,
    output,
    openDashboardCmd,
    startDaemonCmd,
    showLogsCmd,
    reviewApprovalsCmd,
    menuCmd,
    cfgSub,
    { dispose: () => client.dispose() },
  );

  return { client, statusBar };
}

export function deactivate(): void {
  activeClient?.dispose();
  activeClient = undefined;
}
