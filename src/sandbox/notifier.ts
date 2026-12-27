import { execFile } from "node:child_process";

/**
 * Zero-dependency best-effort desktop notification helper (`src/sandbox/notifier.ts`).
 *
 * Fires when `--mode prompt` queues an interactive approval on `canarywire daemon`
 * so users are alerted even if the Live Shield browser tab is in the background.
 *
 * Platform notes:
 * - macOS: `osascript` with argv parameter passing (immune to AppleScript injection).
 * - Linux: `notify-send` if present on PATH.
 * - Windows: deliberately avoids inline PowerShell/C# P/Invoke (which triggers
 *   Windows Defender AMSI deep-scans); relies on Live Shield Browser Notification API,
 *   audible Web Audio chime, tab-title alert, and terminal BEL.
 */

export interface PromptNotificationOptions {
  title: string;
  body: string;
  enabled?: boolean;
  platform?: NodeJS.Platform;
}

function sanitizeText(raw: string, maxLen: number): string {
  return raw.replace(/[\r\n\t\x00-\x1f]+/g, " ").trim().slice(0, maxLen);
}

export function sendPromptNotification(opts: PromptNotificationOptions): void {
  if (opts.enabled === false) return;
  const platform = opts.platform ?? process.platform;
  const title = sanitizeText(opts.title, 80);
  const body = sanitizeText(opts.body, 220);

  if (platform === "darwin") {
    try {
      const child = execFile(
        "osascript",
        [
          "-e",
          "on run argv\ndisplay notification (item 1 of argv) with title (item 2 of argv)\nend run",
          body,
          title,
        ],
        { timeout: 3000 },
        () => {},
      );
      child.unref?.();
    } catch {
      /* best-effort only */
    }
    return;
  }

  if (platform === "linux") {
    try {
      const child = execFile("notify-send", ["-u", "critical", title, body], { timeout: 3000 }, () => {});
      child.unref?.();
    } catch {
      /* notify-send may not be installed */
    }
  }
}
