/**
 * Tiny, dependency-free parsers for the config dialects AI clients use.
 * Only what CanaryWire needs: tolerant JSONC and the `[mcp_servers.*]`
 * subset of TOML used by Codex.
 */

/** Parse JSON with comments and trailing commas (VS Code `mcp.json` style). */
export function parseJsonc(input: string): unknown {
  const text = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;

  // Pass 1: strip // and /* */ comments outside strings.
  let noComments = "";
  let inStr = false;
  let esc = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    const n = text[i + 1];
    if (inStr) {
      noComments += c;
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      noComments += c;
    } else if (c === "/" && n === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      noComments += "\n";
    } else if (c === "/" && n === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++;
      i += 1;
    } else {
      noComments += c;
    }
  }

  // Pass 2: drop trailing commas outside strings.
  let out = "";
  inStr = false;
  esc = false;
  for (let i = 0; i < noComments.length; i++) {
    const c = noComments[i]!;
    if (inStr) {
      out += c;
      if (esc) esc = false;
      else if (c === "\\") esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      out += c;
    } else if (c === ",") {
      let j = i + 1;
      while (j < noComments.length && /\s/.test(noComments[j]!)) j++;
      if (noComments[j] === "}" || noComments[j] === "]") continue;
      out += c;
    } else {
      out += c;
    }
  }
  return JSON.parse(out);
}

type TomlValue = string | number | boolean | TomlValue[] | { [k: string]: TomlValue };
type TomlTable = { [k: string]: TomlValue };

export function splitTomlDotted(path: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let q: string | null = null;
  for (const c of path) {
    if (q) {
      if (c === q) q = null;
      else cur += c;
    } else if (c === '"' || c === "'") q = c;
    else if (c === ".") {
      parts.push(cur.trim());
      cur = "";
    } else cur += c;
  }
  parts.push(cur.trim());
  return parts.filter((p) => p.length > 0);
}

export function stripTomlComment(line: string): string {
  let q: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (q) {
      if (c === "\\" && q === '"') i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === "#") return line.slice(0, i);
  }
  return line;
}

export function formatTomlString(value: string): string {
  return JSON.stringify(value);
}

export function formatTomlStringArray(values: readonly string[]): string {
  return `[${values.map((v) => formatTomlString(v)).join(", ")}]`;
}

function parseTomlScalar(src: string): TomlValue {
  const s = src.trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return s
      .slice(1, -1)
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)))
      .replace(/\\(["\\nrt])/g, (_, c: string) => ({ '"': '"', "\\": "\\", n: "\n", r: "\r", t: "\t" })[c] ?? c);
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) return s.slice(1, -1);
  if (s === "true") return true;
  if (s === "false") return false;
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return Number(s);
  return s;
}

function splitTopLevel(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let q: string | null = null;
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) {
      cur += c;
      if (c === "\\" && q === '"') cur += s[++i] ?? "";
      else if (c === q) q = null;
      continue;
    }
    if (c === '"' || c === "'") {
      q = c;
      cur += c;
    } else if (c === "[" || c === "{") {
      depth++;
      cur += c;
    } else if (c === "]" || c === "}") {
      depth--;
      cur += c;
    } else if (c === "," && depth === 0) {
      out.push(cur);
      cur = "";
    } else cur += c;
  }
  if (cur.trim().length > 0) out.push(cur);
  return out;
}

function parseTomlValue(src: string): TomlValue {
  const s = src.trim();
  if (s.startsWith("[") && s.endsWith("]")) return splitTopLevel(s.slice(1, -1)).map(parseTomlValue);
  if (s.startsWith("{") && s.endsWith("}")) {
    const obj: TomlTable = {};
    for (const part of splitTopLevel(s.slice(1, -1))) {
      const eq = part.indexOf("=");
      if (eq < 0) continue;
      const key = splitTomlDotted(part.slice(0, eq).trim()).join(".");
      obj[key] = parseTomlValue(part.slice(eq + 1));
    }
    return obj;
  }
  return parseTomlScalar(s);
}

export function tomlBracketBalance(s: string): number {
  let bal = 0;
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) {
      if (c === "\\" && q === '"') i++;
      else if (c === q) q = null;
    } else if (c === '"' || c === "'") q = c;
    else if (c === "[" || c === "{") bal++;
    else if (c === "]" || c === "}") bal--;
  }
  return bal;
}

/** Minimal TOML reader: tables, dotted keys, strings, arrays, inline tables. */
export function parseToml(input: string): TomlTable {
  const root: TomlTable = {};
  let current: TomlTable = root;
  const lines = input.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = stripTomlComment(lines[i]!).trim();
    if (line === "") continue;

    const header = line.match(/^\[\[?\s*([^\]]+?)\s*\]\]?$/);
    if (header) {
      current = root;
      for (const part of splitTomlDotted(header[1]!)) {
        const next = current[part];
        if (typeof next === "object" && next !== null && !Array.isArray(next)) current = next as TomlTable;
        else {
          const created: TomlTable = {};
          current[part] = created;
          current = created;
        }
      }
      continue;
    }

    const eq = line.indexOf("=");
    if (eq < 0) continue;
    const keyPath = splitTomlDotted(line.slice(0, eq).trim());
    let value = line.slice(eq + 1).trim();
    while (tomlBracketBalance(value) > 0 && i + 1 < lines.length) {
      i++;
      value += " " + stripTomlComment(lines[i]!).trim();
    }
    let target = current;
    for (const part of keyPath.slice(0, -1)) {
      const next = target[part];
      if (typeof next === "object" && next !== null && !Array.isArray(next)) target = next as TomlTable;
      else {
        const created: TomlTable = {};
        target[part] = created;
        target = created;
      }
    }
    const last = keyPath[keyPath.length - 1];
    if (last) target[last] = parseTomlValue(value);
  }
  return root;
}
