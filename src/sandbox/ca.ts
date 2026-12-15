import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { isIP } from "node:net";

/**
 * Dependency-free ephemeral X.509 v3 Root CA and dynamic SAN leaf certificate
 * minting using pure `node:crypto` + minimal ASN.1 DER encoding.
 *
 * Uses ECDSA P-256 (`prime256v1`) so key generation takes <5ms and the Root CA
 * disappears completely when the sandbox temp directory is cleaned up.
 */

function derLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

const tlv = (tag: number, body: Buffer): Buffer => Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
const seq = (...items: Buffer[]): Buffer => tlv(0x30, Buffer.concat(items));
const set = (...items: Buffer[]): Buffer => tlv(0x31, Buffer.concat(items));
const octet = (buf: Buffer): Buffer => tlv(0x04, buf);
const utf8 = (s: string): Buffer => tlv(0x0c, Buffer.from(s, "utf8"));
const ia5 = (s: string): Buffer => tlv(0x16, Buffer.from(s, "ascii"));
const boolTrue = (): Buffer => Buffer.from([0x01, 0x01, 0xff]);
const explicit = (tagNum: number, inner: Buffer): Buffer => tlv(0xa0 | tagNum, inner);
const implicitPrimitive = (tagNum: number, body: Buffer): Buffer => tlv(0x80 | tagNum, body);

function derInt(raw: Buffer | number): Buffer {
  if (typeof raw === "number") {
    if (raw === 0) return tlv(0x02, Buffer.from([0x00]));
    const bytes: number[] = [];
    let n = raw;
    while (n > 0) {
      bytes.unshift(n & 0xff);
      n >>= 8;
    }
    if (bytes[0]! & 0x80) bytes.unshift(0x00);
    return tlv(0x02, Buffer.from(bytes));
  }
  let start = 0;
  while (start < raw.length - 1 && raw[start] === 0 && !(raw[start + 1]! & 0x80)) start++;
  const trimmed = raw.subarray(start);
  const body = trimmed[0]! & 0x80 ? Buffer.concat([Buffer.from([0x00]), trimmed]) : trimmed;
  return tlv(0x02, body);
}

function derBitString(body: Buffer, unusedBits = 0): Buffer {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), body]));
}

/** Encode a dotted OID string such as `1.2.840.10045.4.3.2` into DER. */
function derOid(oid: string): Buffer {
  const parts = oid.split(".").map((n) => Number(n));
  const out: number[] = [40 * parts[0]! + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!;
    if (v === 0) {
      out.push(0);
      continue;
    }
    const stack: number[] = [];
    while (v > 0) {
      stack.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    }
    for (let j = 0; j < stack.length - 1; j++) stack[j]! |= 0x80;
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}

function utcTime(d: Date): Buffer {
  const pad = (n: number): string => String(n).padStart(2, "0");
  const yy = pad(d.getUTCFullYear() % 100);
  const s = `${yy}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, "ascii"));
}

// OIDs
const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const OID_CN = "2.5.4.3";
const OID_ORG = "2.5.4.10";
const OID_SKI = "2.5.29.14";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SAN = "2.5.29.17";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_AKI = "2.5.29.35";
const OID_EKU = "2.5.29.37";
const OID_KP_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

function buildName(cn: string, org: string): Buffer {
  const safeCn = cn.length > 64 ? cn.slice(0, 64) : cn;
  return seq(
    set(seq(derOid(OID_ORG), utf8(org))),
    set(seq(derOid(OID_CN), utf8(safeCn))),
  );
}

function extension(oid: string, critical: boolean, valueDer: Buffer): Buffer {
  return critical
    ? seq(derOid(oid), boolTrue(), octet(valueDer))
    : seq(derOid(oid), octet(valueDer));
}

/** KeyUsage BIT STRING helper (bit 0 is MSB of first byte). */
function keyUsageBits(bits: number[]): Buffer {
  const maxBit = Math.max(...bits);
  const byteLen = Math.floor(maxBit / 8) + 1;
  const buf = Buffer.alloc(byteLen, 0);
  for (const b of bits) {
    buf[Math.floor(b / 8)]! |= 1 << (7 - (b % 8));
  }
  const unusedBits = byteLen * 8 - (maxBit + 1);
  return derBitString(buf, unusedBits);
}

function toPem(label: string, der: Buffer): string {
  const b64 = der.toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function randomSerial(): Buffer {
  const b = randomBytes(16);
  b[0] = (b[0]! & 0x7f) | 0x01; // positive, non-zero
  return derInt(b);
}

function sanExtensionForHost(host: string): Buffer {
  const clean = host.replace(/^\[|\]$/g, "");
  const ipVer = isIP(clean);
  if (ipVer === 4) {
    const octets = Buffer.from(clean.split(".").map((x) => Number(x)));
    return seq(implicitPrimitive(7, octets));
  }
  if (ipVer === 6) {
    const buf = ipv6ToBytes(clean);
    return seq(implicitPrimitive(7, buf));
  }
  return seq(implicitPrimitive(2, Buffer.from(clean, "ascii")));
}

function ipv6ToBytes(ip: string): Buffer {
  const [left = "", right] = ip.split("::");
  const lParts = left ? left.split(":") : [];
  const rParts = right !== undefined ? (right ? right.split(":") : []) : [];
  const missing = right !== undefined ? 8 - lParts.length - rParts.length : 0;
  const full = [...lParts, ...Array.from({ length: missing }, () => "0"), ...rParts];
  const out = Buffer.alloc(16);
  full.slice(0, 8).forEach((hex, idx) => out.writeUInt16BE(parseInt(hex || "0", 16), idx * 2));
  return out;
}

function signX509(tbs: Buffer, issuerKey: KeyObject): Buffer {
  // RFC 5758 Section 3.2: ecdsa-with-SHA256 MUST omit parameters.
  const sigAlg = seq(derOid(OID_ECDSA_SHA256));
  const sigDer = sign("sha256", tbs, issuerKey);
  return seq(tbs, sigAlg, derBitString(sigDer, 0));
}

export interface EphemeralCA {
  readonly caCertPem: string;
  readonly leafKeyPem: string;
  /** Issue (or return cached) PEM certificate for `host` (DNS name or IP). */
  issueLeafCert(host: string): string;
}

export function createEphemeralCA(): EphemeralCA {
  const caKeys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const leafKeys = generateKeyPairSync("ec", { namedCurve: "prime256v1" });

  const caSpki = caKeys.publicKey.export({ type: "spki", format: "der" });
  const leafSpki = leafKeys.publicKey.export({ type: "spki", format: "der" });
  const caKeyId = createHash("sha1").update(caSpki).digest();
  const leafKeyId = createHash("sha1").update(leafSpki).digest();

  const now = Date.now();
  const notBefore = new Date(now - 24 * 3600 * 1000);
  const notAfterCa = new Date(now + 7 * 24 * 3600 * 1000);
  const notAfterLeaf = new Date(now + 2 * 24 * 3600 * 1000);

  const caSubject = buildName("CanaryWire Ephemeral Root CA", "CanaryWire Sandbox");
  const sigAlg = seq(derOid(OID_ECDSA_SHA256));

  // Root CA v3 certificate
  const caExts = seq(
    extension(OID_BASIC_CONSTRAINTS, true, seq(boolTrue(), derInt(0))),
    extension(OID_KEY_USAGE, true, keyUsageBits([5, 6])), // keyCertSign, cRLSign
    extension(OID_SKI, false, octet(caKeyId)),
  );
  const caTbs = seq(
    explicit(0, derInt(2)), // v3
    randomSerial(),
    sigAlg,
    caSubject,
    seq(utcTime(notBefore), utcTime(notAfterCa)),
    caSubject,
    caSpki,
    explicit(3, caExts),
  );
  const caCertPem = toPem("CERTIFICATE", signX509(caTbs, caKeys.privateKey));
  const leafKeyPem = leafKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  const cache = new Map<string, string>();

  function issueLeafCert(rawHost: string): string {
    const host = (rawHost.trim() || "localhost").toLowerCase();
    const hit = cache.get(host);
    if (hit) return hit;

    const leafExts = seq(
      extension(OID_BASIC_CONSTRAINTS, true, seq()), // cA = FALSE
      extension(OID_KEY_USAGE, true, keyUsageBits([0])), // digitalSignature
      extension(OID_EKU, false, seq(derOid(OID_KP_SERVER_AUTH))),
      extension(OID_SKI, false, octet(leafKeyId)),
      extension(OID_AKI, false, seq(implicitPrimitive(0, caKeyId))),
      extension(OID_SAN, false, sanExtensionForHost(host)),
    );

    const leafTbs = seq(
      explicit(0, derInt(2)),
      randomSerial(),
      sigAlg,
      caSubject,
      seq(utcTime(notBefore), utcTime(notAfterLeaf)),
      buildName(host, "CanaryWire Sandbox"),
      leafSpki,
      explicit(3, leafExts),
    );
    const pem = toPem("CERTIFICATE", signX509(leafTbs, caKeys.privateKey)) + caCertPem;
    cache.set(host, pem);
    return pem;
  }

  return { caCertPem, leafKeyPem, issueLeafCert };
}
