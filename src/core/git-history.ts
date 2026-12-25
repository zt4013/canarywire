import { spawn } from "node:child_process";

export interface GitAddedLine {
  line: number;
  text: string;
}

export interface GitFileDiff {
  path: string;
  addedLines: GitAddedLine[];
}

export interface GitCommitDiff {
  hash: string;
  date: string;
  author: string;
  subject: string;
  files: GitFileDiff[];
  skippedFiles: number;
}

export interface GitHistoryOptions {
  cwd: string;
  /** Optional relative or absolute path scope passed after `--`. */
  targetPath?: string;
  /** Git ref to walk backwards from (default: HEAD). */
  ref?: string;
  /** Maximum number of non-merge commits to inspect (default: 200). */
  limit?: number;
  /** Passed to `git log --since=<expr>`. */
  since?: string;
  /** Passed to `git log --author=<pattern>`. */
  author?: string;
  /** Maximum diff bytes accepted for a single file in a commit (default: 1 MiB). */
  maxFileBytes?: number;
}

export interface GitHistoryResult {
  commits: GitCommitDiff[];
  skippedFiles: number;
}

const COMMIT_MARKER = "__CANARYWIRE_COMMIT__";
const FIELD_SEP = "\x1f";
const DEFAULT_LIMIT = 200;
const DEFAULT_MAX_FILE_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".venv",
  "venv",
  "__pycache__",
  ".next",
  "target",
]);
const SKIP_BASENAMES = new Set([
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "Cargo.lock",
  "poetry.lock",
  "composer.lock",
]);

export function shouldSkipHistoryPath(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, "/");
  const parts = norm.split("/");
  const base = parts[parts.length - 1] ?? "";
  if (SKIP_BASENAMES.has(base) || base.endsWith(".lock")) return true;
  for (let i = 0; i < parts.length - 1; i++) {
    if (SKIP_DIRS.has(parts[i]!)) return true;
  }
  return false;
}

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, "\\");
  }
  return trimmed;
}

/** Parse one commit body produced by `git log -p -U0` into added lines per file. */
export function parseCommitBody(
  headerLine: string,
  bodyLines: string[],
  maxFileBytes = DEFAULT_MAX_FILE_BYTES,
): GitCommitDiff | undefined {
  const parts = headerLine.split(FIELD_SEP);
  if (parts.length < 4) return undefined;
  const hash = parts[0]!.trim();
  const date = parts[1]!.trim();
  const author = parts[2]!.trim();
  const subject = parts.slice(3).join(" ").trim();
  if (!hash) return undefined;

  const files: GitFileDiff[] = [];
  let skippedFiles = 0;

  let currentPath: string | undefined;
  let currentAdded: GitAddedLine[] = [];
  let currentBytes = 0;
  let currentSkipped = false;
  let currentLine = 0;
  let inHunk = false;

  const flushFile = (): void => {
    if (!currentPath) return;
    if (currentSkipped) {
      skippedFiles += 1;
    } else if (currentAdded.length > 0) {
      files.push({ path: currentPath, addedLines: currentAdded });
    }
    currentPath = undefined;
    currentAdded = [];
    currentBytes = 0;
    currentSkipped = false;
    currentLine = 0;
    inHunk = false;
  };

  for (const rawLine of bodyLines) {
    if (rawLine.startsWith("diff --git ")) {
      flushFile();
      continue;
    }
    if (rawLine.startsWith("Binary files ") && rawLine.endsWith(" differ")) {
      currentSkipped = true;
      inHunk = false;
      continue;
    }
    if (rawLine.startsWith("GIT binary patch")) {
      currentSkipped = true;
      inHunk = false;
      continue;
    }
    if (!inHunk && rawLine.startsWith("+++ ")) {
      const target = rawLine.slice(4);
      if (target.trim() === "/dev/null") {
        currentPath = undefined;
        continue;
      }
      const cleaned = unquoteGitPath(target.startsWith("b/") ? target.slice(2) : target);
      if (shouldSkipHistoryPath(cleaned)) {
        currentPath = undefined;
        skippedFiles += 1;
        continue;
      }
      currentPath = cleaned;
      continue;
    }
    if (rawLine.startsWith("@@ ")) {
      const match = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(rawLine);
      if (match) {
        currentLine = Number(match[1]);
        inHunk = true;
      }
      continue;
    }
    if (!inHunk || !currentPath || currentSkipped) continue;

    if (rawLine.startsWith("+")) {
      const text = rawLine.slice(1);
      if (text.includes("\0")) {
        currentSkipped = true;
        continue;
      }
      currentBytes += Buffer.byteLength(text, "utf8") + 1;
      if (currentBytes > maxFileBytes) {
        currentSkipped = true;
        continue;
      }
      currentAdded.push({ line: currentLine, text });
      currentLine += 1;
    } else if (rawLine.startsWith(" ")) {
      currentLine += 1;
    }
  }
  flushFile();

  return { hash, date, author, subject, files, skippedFiles };
}

/** Verify the directory is inside a git repository and return its root path. */
export function resolveGitRoot(cwd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn("git", ["rev-parse", "--show-toplevel"], {
      cwd,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.on("error", (err) => reject(new Error(`failed to run git: ${err.message}`)));
    child.on("close", (code) => {
      if (code === 0 && stdout.trim()) {
        resolve(stdout.trim());
      } else {
        reject(new Error(stderr.trim() || "not a git repository"));
      }
    });
  });
}

/** Read a single file snapshot from a commit via `git show <hash>:<path>`. */
export function gitShowFile(cwd: string, hash: string, filePath: string, maxBytes = DEFAULT_MAX_FILE_BYTES): Promise<string | undefined> {
  return new Promise((resolve) => {
    const child = spawn("git", ["show", `${hash}:${filePath}`], {
      cwd,
      shell: false,
      stdio: ["ignore", "pipe", "ignore"],
    });
    const chunks: Buffer[] = [];
    let total = 0;
    let aborted = false;
    child.stdout.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        aborted = true;
        child.kill();
        return;
      }
      chunks.push(chunk);
    });
    child.on("error", () => resolve(undefined));
    child.on("close", (code) => {
      if (aborted || code !== 0) {
        resolve(undefined);
        return;
      }
      const buf = Buffer.concat(chunks);
      if (buf.includes(0)) {
        resolve(undefined);
        return;
      }
      resolve(buf.toString("utf8"));
    });
  });
}

/** Stream `git log -p -U0` and parse commits incrementally to bound memory usage. */
export async function readGitHistory(options: GitHistoryOptions): Promise<GitHistoryResult> {
  const limit = Math.max(1, Math.floor(options.limit ?? DEFAULT_LIMIT));
  const ref = options.ref?.trim() || "HEAD";
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  const format = `${COMMIT_MARKER}${FIELD_SEP}%h${FIELD_SEP}%ad${FIELD_SEP}%an${FIELD_SEP}%s`;
  const args: string[] = [
    "log",
    "-p",
    "-U0",
    "--no-color",
    "--no-ext-diff",
    "--no-merges",
    "--date=short",
    `--max-count=${limit}`,
    `--format=${format}`,
  ];
  if (options.since) args.push(`--since=${options.since}`);
  if (options.author) args.push(`--author=${options.author}`);
  args.push(ref);
  if (options.targetPath) args.push("--", options.targetPath);

  return new Promise((resolve, reject) => {
    const child = spawn("git", args, {
      cwd: options.cwd,
      shell: false,
      stdio: ["ignore", "pipe", "pipe"],
    });

    const commits: GitCommitDiff[] = [];
    let skippedFiles = 0;
    let stderr = "";
    let remainder = "";
    let currentHeader: string | undefined;
    let currentBody: string[] = [];

    const flushCommit = (): void => {
      if (!currentHeader) return;
      const parsed = parseCommitBody(currentHeader, currentBody, maxFileBytes);
      if (parsed) {
        commits.push(parsed);
        skippedFiles += parsed.skippedFiles;
      }
      currentHeader = undefined;
      currentBody = [];
    };

    const handleLine = (line: string): void => {
      const clean = line.endsWith("\r") ? line.slice(0, -1) : line;
      if (clean.startsWith(`${COMMIT_MARKER}${FIELD_SEP}`)) {
        flushCommit();
        currentHeader = clean.slice(COMMIT_MARKER.length + FIELD_SEP.length);
      } else if (currentHeader !== undefined) {
        currentBody.push(clean);
      }
    };

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");

    child.stdout.on("data", (chunk: string) => {
      const data = remainder + chunk;
      const lines = data.split("\n");
      remainder = lines.pop() ?? "";
      for (const line of lines) handleLine(line);
    });

    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });

    child.on("error", (err) => reject(new Error(`failed to run git log: ${err.message}`)));
    child.on("close", (code) => {
      if (remainder) handleLine(remainder);
      flushCommit();
      if (code !== 0) {
        const msg = stderr.trim();
        if (/does not have any commits yet/i.test(msg)) {
          resolve({ commits: [], skippedFiles: 0 });
          return;
        }
        reject(new Error(msg || `git log exited with code ${code}`));
        return;
      }
      resolve({ commits, skippedFiles });
    });
  });
}
