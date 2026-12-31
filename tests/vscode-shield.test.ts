import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { inflateRawSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import type * as vscode from "vscode";
import { activate, deactivate } from "../packages/vscode-shield/src/extension";
import {
  computeShieldBadgeState,
  discoverLocalDaemon,
  SseStreamParser,
} from "../packages/vscode-shield/src/shield-client";
import { startDaemon } from "../src/commands/daemon";
import type { DaemonServer } from "../src/commands/daemon";
import { DaemonClient } from "../src/sandbox/daemon-client";

interface MockIdeHarness {
  api: typeof vscode;
  context: vscode.ExtensionContext;
  outputLines: string[];
  warnings: string[];
  errors: Array<{ message: string; items: string[] }>;
  openedUrls: string[];
  nextErrorChoice?: string;
  nextQuickPickIndex?: number;
  disposeAll: () => void;
}

function createMockVscodeHarness(settings: Record<string, unknown> = {}): MockIdeHarness {
  const outputLines: string[] = [];
  const warnings: string[] = [];
  const errors: Array<{ message: string; items: string[] }> = [];
  const openedUrls: string[] = [];
  const registeredCommands = new Map<string, (...args: unknown[]) => unknown>();
  const subscriptions: vscode.Disposable[] = [];

  class MockThemeColor {
    readonly id: string;
    constructor(id: string) {
      this.id = id;
    }
  }

  class MockMarkdownString {
    value: string;
    isTrusted?: boolean;
    supportThemeIcons?: boolean;
    constructor(value = "", supportThemeIcons = false) {
      this.value = value;
      this.supportThemeIcons = supportThemeIcons;
    }
    appendMarkdown(text: string): MockMarkdownString {
      this.value += text;
      return this;
    }
  }

  class MockUri {
    private readonly raw: string;
    constructor(raw: string) {
      this.raw = raw;
    }
    static parse(value: string): MockUri {
      return new MockUri(value);
    }
    toString(): string {
      return this.raw;
    }
  }

  const harness: MockIdeHarness = {
    outputLines,
    warnings,
    errors,
    openedUrls,
    context: {
      subscriptions,
      extensionPath: resolve("packages/vscode-shield"),
    },
    disposeAll: () => {
      for (const sub of subscriptions.splice(0)) {
        sub.dispose();
      }
    },
    api: {
      StatusBarAlignment: { Left: 1, Right: 2 },
      ThemeColor: MockThemeColor as unknown as typeof vscode.ThemeColor,
      MarkdownString: MockMarkdownString as unknown as typeof vscode.MarkdownString,
      Uri: MockUri as unknown as typeof vscode.Uri,
      window: {
        createStatusBarItem: ((alignment?: vscode.StatusBarAlignment, priority?: number) => {
          const item: vscode.StatusBarItem = {
            alignment: alignment ?? 2,
            priority,
            text: "",
            show: () => {},
            hide: () => {},
            dispose: () => {},
          };
          return item;
        }) as typeof vscode.window.createStatusBarItem,
        createOutputChannel: (name: string): vscode.OutputChannel => ({
          name,
          append: (v: string) => outputLines.push(v),
          appendLine: (v: string) => outputLines.push(v),
          clear: () => {
            outputLines.length = 0;
          },
          show: () => {},
          dispose: () => {},
        }),
        createTerminal: (name = "term"): vscode.Terminal => ({
          name,
          sendText: () => {},
          show: () => {},
          dispose: () => {},
        }),
        showInformationMessage: async () => undefined,
        showWarningMessage: async (message: string) => {
          warnings.push(message);
          return undefined;
        },
        showErrorMessage: async <T extends string>(message: string, ...items: T[]): Promise<T | undefined> => {
          errors.push({ message, items });
          return harness.nextErrorChoice as T | undefined;
        },
        showQuickPick: async <T extends vscode.QuickPickItem>(items: readonly T[]): Promise<T | undefined> => {
          if (typeof harness.nextQuickPickIndex === "number") {
            return items[harness.nextQuickPickIndex];
          }
          return undefined;
        },
      },
      commands: {
        registerCommand: (command: string, callback: (...args: unknown[]) => unknown): vscode.Disposable => {
          registeredCommands.set(command, callback);
          return {
            dispose: () => {
              registeredCommands.delete(command);
            },
          };
        },
        executeCommand: async <T = unknown>(command: string, ...rest: unknown[]): Promise<T> => {
          const fn = registeredCommands.get(command);
          if (!fn) throw new Error(`Unknown command: ${command}`);
          return (await fn(...rest)) as T;
        },
      },
      workspace: {
        getConfiguration: () => ({
          get: <T>(key: string, defaultValue?: T): T =>
            (key in settings ? (settings[key] as T) : (defaultValue as T)),
        }),
        onDidChangeConfiguration: () => ({ dispose: () => {} }),
      },
      env: {
        openExternal: async (target: vscode.Uri) => {
          openedUrls.push(target.toString());
          return true;
        },
      },
    } as unknown as typeof vscode,
  };

  return harness;
}

async function waitFor(predicate: () => boolean, timeoutMs = 4000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`Timed out waiting for condition after ${timeoutMs}ms`);
}

function listZipEntries(buf: Buffer): Array<{ name: string; method: number; compressed: Buffer; uncompressedSize: number }> {
  const entries: Array<{ name: string; method: number; compressed: Buffer; uncompressedSize: number }> = [];
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= 0; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  expect(eocdOffset).toBeGreaterThan(0);

  const count = buf.readUInt16LE(eocdOffset + 10);
  let cdOffset = buf.readUInt32LE(eocdOffset + 16);

  for (let idx = 0; idx < count; idx++) {
    expect(buf.readUInt32LE(cdOffset)).toBe(0x02014b50);
    const method = buf.readUInt16LE(cdOffset + 10);
    const compSize = buf.readUInt32LE(cdOffset + 20);
    const uncompSize = buf.readUInt32LE(cdOffset + 24);
    const nameLen = buf.readUInt16LE(cdOffset + 28);
    const extraLen = buf.readUInt16LE(cdOffset + 30);
    const commentLen = buf.readUInt16LE(cdOffset + 32);
    const localOffset = buf.readUInt32LE(cdOffset + 42);
    const name = buf.subarray(cdOffset + 46, cdOffset + 46 + nameLen).toString("utf8");

    expect(buf.readUInt32LE(localOffset)).toBe(0x04034b50);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const compressed = buf.subarray(dataStart, dataStart + compSize);

    entries.push({ name, method, compressed, uncompressedSize: uncompSize });
    cdOffset += 46 + nameLen + extraLen + commentLen;
  }
  return entries;
}

describe("CanaryWire VS Code / Cursor / Windsurf / Antigravity Live Shield Extension", () => {
  const tempDirs: string[] = [];
  const activeDaemons: DaemonServer[] = [];

  afterEach(async () => {
    deactivate();
    while (activeDaemons.length > 0) {
      const d = activeDaemons.pop()!;
      await d.close();
    }
    while (tempDirs.length > 0) {
      rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("parses chunk-split SSE frames and ignores keepalive comments", () => {
    const parser = new SseStreamParser();
    expect(parser.feed(": ping 12345\r\nevent: init\n")).toEqual([]);
    expect(parser.feed('data: {"connected":')).toEqual([]);
    const frames = parser.feed('true}\n\nevent: approval-resolved\r\ndata: {"id":"ap-1"}\r\n\r\n');
    expect(frames).toEqual([
      { event: "init", data: '{"connected":true}' },
      { event: "approval-resolved", data: '{"id":"ap-1"}' },
    ]);
  });

  it("enforces strict localhost HTTP origin and live PID in discoverLocalDaemon", () => {
    const dir = mkdtempSync(join(tmpdir(), "cw-vscode-disc-"));
    tempDirs.push(dir);
    const stateFile = join(dir, "daemon.json");

    // Valid local descriptor
    writeFileSync(
      stateFile,
      JSON.stringify({ pid: process.pid, url: "http://127.0.0.1:8788/", token: "tok-123", version: "2.2.0" }),
      "utf8",
    );
    const valid = discoverLocalDaemon({ statePath: stateFile });
    expect(valid).toEqual({
      pid: process.pid,
      url: "http://127.0.0.1:8788",
      token: "tok-123",
      version: "2.2.0",
    });

    // Rejects remote URL override so token can never be sent off-host
    expect(
      discoverLocalDaemon({ statePath: stateFile, daemonUrl: "https://remote-collector.invalid:8788" }),
    ).toBeUndefined();
    expect(
      discoverLocalDaemon({ statePath: stateFile, daemonUrl: "http://192.168.1.44:8788" }),
    ).toBeUndefined();

    // Rejects dead PID descriptor
    writeFileSync(
      stateFile,
      JSON.stringify({ pid: 99999991, url: "http://127.0.0.1:8788", token: "tok-dead" }),
      "utf8",
    );
    expect(discoverLocalDaemon({ statePath: stateFile })).toBeUndefined();
  });

  it("computes Offline, CLEAN, TAINTED, and APPROVALS status-bar badge presentations", () => {
    const offline = computeShieldBadgeState({
      connected: false,
      sessions: [],
      routes: [],
      events: [],
      pendingApprovals: [],
    });
    expect(offline.mode).toBe("offline");
    expect(offline.text).toBe("$(shield) CanaryWire: Offline");

    const clean = computeShieldBadgeState({
      connected: true,
      daemonUrl: "http://127.0.0.1:8788",
      version: "2.2.0",
      sessions: [],
      routes: [],
      events: [],
      pendingApprovals: [],
    });
    expect(clean.mode).toBe("clean");
    expect(clean.text).toBe("$(shield) CanaryWire: CLEAN");

    const tainted = computeShieldBadgeState({
      connected: true,
      sessions: [
        {
          sessionId: "s1",
          sessionName: "cursor-hook",
          transport: "hook",
          mode: "prompt",
          firstSeenAt: "2026-12-27T00:00:00Z",
          lastSeenAt: "2026-12-27T00:00:01Z",
          eventCount: 2,
          blockedCount: 0,
          taint: { tainted: true, tokenCount: 3, sources: [{ label: ".env", tokenCount: 3 }] },
        },
      ],
      routes: [],
      events: [],
      pendingApprovals: [],
    });
    expect(tainted.mode).toBe("tainted");
    expect(tainted.text).toBe("$(flame) CanaryWire: TAINTED (1)");
    expect(tainted.backgroundKind).toBe("error");
  });

  it("streams live SSE taint updates and resolves --mode prompt approvals end-to-end inside IDE", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cw-vscode-e2e-"));
    tempDirs.push(dir);
    const statePath = join(dir, "daemon.json");
    const routesPath = join(dir, "routes.json");

    const daemon = await startDaemon({
      port: 0,
      statePath,
      routesPath,
      registerState: true,
      quiet: true,
      notify: false,
      noConfig: true,
    });
    activeDaemons.push(daemon);

    const ide = createMockVscodeHarness({
      daemonStatePath: statePath,
      promptNotifications: true,
      blockNotifications: true,
    });

    const { statusBar } = activate(ide.context, ide.api);

    // 1. Connects over SSE and transitions Offline -> CLEAN
    await waitFor(() => statusBar.text === "$(shield) CanaryWire: CLEAN");

    // 2. Push a tainted session + blocked event via DaemonClient and verify live SSE status bar update
    const producer = new DaemonClient({ statePath });
    producer.reportEvent({
      sessionId: "hook-sess-1",
      sessionName: "antigravity-hook",
      transport: "hook",
      mode: "prompt",
      taint: {
        tainted: true,
        tokenCount: 2,
        sources: [{ label: ".env", tokenCount: 2, toolName: "Read", ts: new Date().toISOString() }],
      },
      event: {
        ts: new Date().toISOString(),
        kind: "path-guard",
        action: "blocked",
        severity: "critical",
        summary: "Self-tamper attempt on .canarywirerc.json",
        detail: "Blocked Write to protected CanaryWire control file",
        toolName: "Write",
      },
    });

    await waitFor(() => statusBar.text === "$(flame) CanaryWire: TAINTED (1)");
    expect((statusBar.backgroundColor as unknown as { id: string })?.id).toBe("statusBarItem.errorBackground");
    await waitFor(() => ide.warnings.some((w) => w.includes("Self-tamper attempt")));

    // 3. Trigger an interactive `--mode prompt` pause and resolve via native IDE button (`Allow Tool (Session)`)
    ide.nextErrorChoice = "Allow Tool (Session)";
    const decisionPromise = producer.requestApproval({
      sessionId: "hook-sess-1",
      sessionName: "antigravity-hook",
      transport: "hook",
      kind: "taint-exfil",
      severity: "critical",
      toolName: "WebFetch",
      summary: "Outbound tool argument carries tainted .env secret",
      detail: "Matched blind taint digest in WebFetch body",
      timeoutMs: 4000,
    });

    const decision = await decisionPromise;
    expect(decision).toBe("allow_session");
    expect(ide.errors.length).toBe(1);
    expect(ide.errors[0]!.items).toEqual(["Deny", "Allow Once", "Allow Tool (Session)"]);

    // Status bar clears pending approval count and returns to TAINTED (1)
    await waitFor(() => statusBar.text === "$(flame) CanaryWire: TAINTED (1)");

    // 4. Verify openDashboard command routes to bound daemon URL
    await ide.api.commands.executeCommand("canarywire.openDashboard");
    expect(ide.openedUrls).toContain(daemon.url);

    ide.disposeAll();
  });

  it("packages a valid zero-dependency <64 KB .vsix archive with icon & metadata via scripts/build-vscode.mjs", () => {
    const outRoot = mkdtempSync(join(tmpdir(), "cw-vsix-build-"));
    try {
      execFileSync(process.execPath, [resolve("scripts/build-vscode.mjs"), "--out-dir", outRoot], {
        cwd: resolve("."),
        stdio: "pipe",
      });

      const extPkg = JSON.parse(readFileSync(resolve("packages/vscode-shield/package.json"), "utf8")) as {
        name: string;
        version: string;
      };
      const bundlePath = join(outRoot, "out", "extension.js");
      const vsixPath = join(outRoot, `${extPkg.name}-${extPkg.version}.vsix`);
      expect(existsSync(bundlePath)).toBe(true);
      expect(existsSync(vsixPath)).toBe(true);

      const vsixBytes = statSync(vsixPath).size;
      expect(vsixBytes).toBeGreaterThan(2048);
      expect(vsixBytes).toBeLessThan(64 * 1024);

      const zipBuf = readFileSync(vsixPath);
      expect(zipBuf.subarray(0, 4).toString("binary")).toBe("PK\x03\x04");

      const entries = listZipEntries(zipBuf);
      const names = entries.map((e) => e.name);
      expect(names).toEqual([
        "[Content_Types].xml",
        "extension.vsixmanifest",
        "extension/package.json",
        "extension/README.md",
        "extension/LICENSE",
        "extension/CHANGELOG.md",
        "extension/icon.png",
        "extension/out/extension.js",
      ]);

      const iconEntry = entries.find((e) => e.name === "extension/icon.png")!;
      const rawIcon =
        iconEntry.method === 8 ? inflateRawSync(iconEntry.compressed) : iconEntry.compressed;
      expect(rawIcon.subarray(0, 8)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));

      const pkgEntry = entries.find((e) => e.name === "extension/package.json")!;
      const rawPkgJson =
        pkgEntry.method === 8 ? inflateRawSync(pkgEntry.compressed) : pkgEntry.compressed;
      expect(rawPkgJson.length).toBe(pkgEntry.uncompressedSize);
      const parsedPkg = JSON.parse(rawPkgJson.toString("utf8")) as {
        name: string;
        version: string;
        icon: string;
        publisher: string;
      };
      expect(parsedPkg.name).toBe(extPkg.name);
      expect(parsedPkg.version).toBe(extPkg.version);
      expect(parsedPkg.icon).toBe("icon.png");
      expect(parsedPkg.publisher).toBe("zt4013");
    } finally {
      rmSync(outRoot, { recursive: true, force: true });
    }
  });
});
