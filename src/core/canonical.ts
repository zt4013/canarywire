import { createHash } from "node:crypto";

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS) + SHA-256 helpers.
 *
 * Ensures deterministic serialization across Node.js versions and OSes:
 * - Object keys sorted strictly by UTF-16 code units (`a < b ? -1 : a > b ? 1 : 0`)
 * - Object properties with `undefined`, function, or symbol values are omitted
 * - Array elements that are `undefined`, function, or symbol serialize as `null`
 * - `-0` normalizes to `0`; non-finite numbers serialize as `null`
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) return "null";

  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "string") return JSON.stringify(value);
  if (t === "number") {
    const n = value as number;
    if (!Number.isFinite(n)) return "null";
    return Object.is(n, -0) ? "0" : JSON.stringify(n);
  }
  if (t === "bigint") {
    return JSON.stringify((value as bigint).toString());
  }
  if (t === "undefined" || t === "function" || t === "symbol") {
    return "null";
  }

  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      const el = value[i];
      const et = typeof el;
      if (el === undefined || et === "function" || et === "symbol") {
        items.push("null");
      } else {
        items.push(canonicalizeJson(el));
      }
    }
    return `[${items.join(",")}]`;
  }

  const record = value as Record<string, unknown>;
  // Respect custom toJSON if present (e.g., Date)
  if (typeof (record as { toJSON?: unknown }).toJSON === "function") {
    return canonicalizeJson((record as { toJSON: () => unknown }).toJSON());
  }

  const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const props: string[] = [];
  for (const k of keys) {
    const v = record[k];
    const vt = typeof v;
    if (v === undefined || vt === "function" || vt === "symbol") continue;
    props.push(`${JSON.stringify(k)}:${canonicalizeJson(v)}`);
  }
  return `{${props.join(",")}}`;
}

export function sha256Hex(input: string | Buffer): string {
  return `sha256:${createHash("sha256").update(input).digest("hex")}`;
}

export function canonicalHash(value: unknown): string {
  return sha256Hex(canonicalizeJson(value));
}
