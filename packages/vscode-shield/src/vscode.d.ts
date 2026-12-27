/**
 * Minimal ambient declaration for the stable VS Code Extension Host API (`^1.80.0`),
 * shared identically across VS Code, Cursor, Windsurf, and Antigravity IDE.
 *
 * Keeps the repository 100% free of extra npm dependencies while maintaining
 * strict TypeScript type-checking (`tsc --noEmit`).
 */
declare module "vscode" {
  export interface Thenable<T> extends PromiseLike<T> {}

  export interface Disposable {
    dispose(): unknown;
  }

  export enum StatusBarAlignment {
    Left = 1,
    Right = 2,
  }

  export class ThemeColor {
    constructor(id: string);
  }

  export class MarkdownString {
    value: string;
    isTrusted?: boolean;
    supportThemeIcons?: boolean;
    constructor(value?: string, supportThemeIcons?: boolean);
    appendMarkdown(value: string): MarkdownString;
  }

  export class Uri {
    static parse(value: string, strict?: boolean): Uri;
    toString(): string;
  }

  export interface StatusBarItem extends Disposable {
    alignment: StatusBarAlignment;
    priority?: number;
    text: string;
    tooltip?: string | MarkdownString;
    color?: string | ThemeColor;
    backgroundColor?: ThemeColor;
    command?: string;
    name?: string;
    accessibilityInformation?: { label: string; role?: string };
    show(): void;
    hide(): void;
  }

  export interface OutputChannel extends Disposable {
    readonly name: string;
    append(value: string): void;
    appendLine(value: string): void;
    clear(): void;
    show(preserveFocus?: boolean): void;
  }

  export interface Terminal extends Disposable {
    readonly name: string;
    sendText(text: string, shouldExecute?: boolean): void;
    show(preserveFocus?: boolean): void;
  }

  export interface QuickPickItem {
    label: string;
    description?: string;
    detail?: string;
    picked?: boolean;
    alwaysShow?: boolean;
  }

  export interface WorkspaceConfiguration {
    get<T>(section: string): T | undefined;
    get<T>(section: string, defaultValue: T): T;
  }

  export interface ConfigurationChangeEvent {
    affectsConfiguration(section: string): boolean;
  }

  export interface ExtensionContext {
    readonly subscriptions: Disposable[];
    readonly extensionPath: string;
  }

  export namespace window {
    export function createStatusBarItem(alignment?: StatusBarAlignment, priority?: number): StatusBarItem;
    export function createStatusBarItem(
      id: string,
      alignment?: StatusBarAlignment,
      priority?: number,
    ): StatusBarItem;
    export function createOutputChannel(name: string): OutputChannel;
    export function createTerminal(name?: string): Terminal;
    export function showInformationMessage<T extends string>(message: string, ...items: T[]): Thenable<T | undefined>;
    export function showWarningMessage<T extends string>(message: string, ...items: T[]): Thenable<T | undefined>;
    export function showErrorMessage<T extends string>(message: string, ...items: T[]): Thenable<T | undefined>;
    export function showQuickPick<T extends QuickPickItem>(
      items: readonly T[],
      options?: { placeHolder?: string; title?: string; matchOnDescription?: boolean; matchOnDetail?: boolean },
    ): Thenable<T | undefined>;
  }

  export namespace commands {
    export function registerCommand(command: string, callback: (...args: unknown[]) => unknown): Disposable;
    export function executeCommand<T = unknown>(command: string, ...rest: unknown[]): Thenable<T>;
  }

  export namespace workspace {
    export function getConfiguration(section?: string): WorkspaceConfiguration;
    export function onDidChangeConfiguration(
      listener: (e: ConfigurationChangeEvent) => unknown,
    ): Disposable;
  }

  export namespace env {
    export function openExternal(target: Uri): Thenable<boolean>;
  }
}
