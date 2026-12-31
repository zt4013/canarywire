#!/usr/bin/env node
/**
 * Zero-dependency single-file CJS bundler + standards-compliant Open Packaging
 * Conventions (.vsix) packager for `packages/vscode-shield`.
 *
 * Produces:
 *   - packages/vscode-shield/out/extension.js
 *   - packages/vscode-shield/canarywire-vscode-shield-<version>.vsix (~36.5 KB)
 *
 * Supports optional `--out-dir <dir>` to build into an isolated directory
 * (used by tests to avoid racing on the shared workspace `out/` directory).
 *
 * Compatible out of the box with VS Code, Cursor, Windsurf, and Antigravity IDE
 * without pulling `@vscode/vsce` or extra npm dependencies into the repository.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";
import { build } from "tsup";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const extDir = join(root, "packages", "vscode-shield");
const outDirFlagIdx = process.argv.indexOf("--out-dir");
const customOutRoot =
  outDirFlagIdx >= 0 && process.argv[outDirFlagIdx + 1]
    ? resolve(process.argv[outDirFlagIdx + 1])
    : undefined;
const outDir = customOutRoot ? join(customOutRoot, "out") : join(extDir, "out");
const vsixOutDir = customOutRoot ?? extDir;
const pkg = JSON.parse(readFileSync(join(extDir, "package.json"), "utf8"));

rmSync(outDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });
mkdirSync(vsixOutDir, { recursive: true });

// Remove stale versioned .vsix artifacts so only the current version remains
for (const entry of readdirSync(vsixOutDir)) {
  if (entry.startsWith(`${pkg.name}-`) && entry.endsWith(".vsix") && entry !== `${pkg.name}-${pkg.version}.vsix`) {
    rmSync(join(vsixOutDir, entry), { force: true });
  }
}

// 1. Bundle `src/extension.ts` into a single minified CJS file (`out/extension.js`) via official tsup build() API
await build({
  entry: { extension: join(extDir, "src", "extension.ts") },
  config: false,
  format: ["cjs"],
  platform: "node",
  target: "node18",
  external: ["vscode"],
  minify: true,
  splitting: false,
  dts: false,
  outDir,
  silent: false,
  tsconfig: join(root, "tsconfig.json"),
});

const cjsOutput = join(outDir, "extension.cjs");
const jsOutput = join(outDir, "extension.js");
if (existsSync(cjsOutput) && !existsSync(jsOutput)) {
  renameSync(cjsOutput, jsOutput);
}
if (!existsSync(jsOutput)) {
  throw new Error(`Expected bundled extension entrypoint at ${jsOutput}`);
}

// 2. Build OPC `[Content_Types].xml` and `extension.vsixmanifest`
function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const contentTypesXml = [
  '<?xml version="1.0" encoding="utf-8"?>',
  '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
  '  <Default Extension="json" ContentType="application/json"/>',
  '  <Default Extension="js" ContentType="application/javascript"/>',
  '  <Default Extension="md" ContentType="text/markdown"/>',
  '  <Default Extension="png" ContentType="image/png"/>',
  '  <Default Extension="vsixmanifest" ContentType="text/xml"/>',
  '  <Override PartName="/extension/LICENSE" ContentType="text/plain"/>',
  "</Types>",
  "",
].join("\n");

const tags = Array.isArray(pkg.keywords) ? pkg.keywords.join(",") : "";
const categories = Array.isArray(pkg.categories) ? pkg.categories.join(",") : "Other";
const repoUrl = (pkg.repository && pkg.repository.url) || "https://github.com/zt4013/canarywire.git";

const iconPath = join(extDir, "icon.png");
const hasIcon = existsSync(iconPath);
const changelogPath = join(root, "CHANGELOG.md");
const hasChangelog = existsSync(changelogPath);

const vsixManifestXml = [
  '<?xml version="1.0" encoding="utf-8"?>',
  '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">',
  "  <Metadata>",
  `    <Identity Language="en-US" Id="${escapeXml(pkg.name)}" Version="${escapeXml(pkg.version)}" Publisher="${escapeXml(pkg.publisher)}" />`,
  `    <DisplayName>${escapeXml(pkg.displayName)}</DisplayName>`,
  `    <Description xml:space="preserve">${escapeXml(pkg.description)}</Description>`,
  `    <Tags>${escapeXml(tags)}</Tags>`,
  `    <Categories>${escapeXml(categories)}</Categories>`,
  "    <GalleryFlags>Public</GalleryFlags>",
  ...(hasIcon ? ["    <Icon>extension/icon.png</Icon>"] : []),
  "    <Properties>",
  `      <Property Id="Microsoft.VisualStudio.Code.Engine" Value="${escapeXml(pkg.engines.vscode)}" />`,
  '      <Property Id="Microsoft.VisualStudio.Code.ExtensionDependencies" Value="" />',
  '      <Property Id="Microsoft.VisualStudio.Code.ExtensionPack" Value="" />',
  '      <Property Id="Microsoft.VisualStudio.Code.ExtensionKind" Value="ui,workspace" />',
  `      <Property Id="Microsoft.VisualStudio.Services.Links.Source" Value="${escapeXml(repoUrl)}" />`,
  `      <Property Id="Microsoft.VisualStudio.Services.Links.Getstarted" Value="${escapeXml(repoUrl)}" />`,
  `      <Property Id="Microsoft.VisualStudio.Services.Links.GitHub" Value="${escapeXml(repoUrl)}" />`,
  `      <Property Id="Microsoft.VisualStudio.Services.Links.Support" Value="${escapeXml(pkg.bugs?.url || repoUrl)}" />`,
  ...(pkg.galleryBanner?.color
    ? [`      <Property Id="Microsoft.VisualStudio.Services.Branding.Color" Value="${escapeXml(pkg.galleryBanner.color)}" />`]
    : []),
  ...(pkg.galleryBanner?.theme
    ? [`      <Property Id="Microsoft.VisualStudio.Services.Branding.Theme" Value="${escapeXml(pkg.galleryBanner.theme)}" />`]
    : []),
  "    </Properties>",
  "    <License>extension/LICENSE</License>",
  "  </Metadata>",
  "  <Installation>",
  '    <InstallationTarget Id="Microsoft.VisualStudio.Code" />',
  "  </Installation>",
  "  <Dependencies />",
  "  <Assets>",
  '    <Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json" Addressable="true" />',
  '    <Asset Type="Microsoft.VisualStudio.Services.Content.Details" Path="extension/README.md" Addressable="true" />',
  '    <Asset Type="Microsoft.VisualStudio.Services.Content.License" Path="extension/LICENSE" Addressable="true" />',
  ...(hasChangelog
    ? ['    <Asset Type="Microsoft.VisualStudio.Services.Content.Changelog" Path="extension/CHANGELOG.md" Addressable="true" />']
    : []),
  ...(hasIcon
    ? ['    <Asset Type="Microsoft.VisualStudio.Services.Icons.Default" Path="extension/icon.png" Addressable="true" />']
    : []),
  "  </Assets>",
  "</PackageManifest>",
  "",
].join("\n");

// 3. Pure Node.js IEEE 802.3 CRC32 + PKZIP DEFLATE writer (`node:zlib`)
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// Deterministic archive timestamp (SOURCE_DATE_EPOCH or fixed reproducible UTC epoch)
const FIXED_ARCHIVE_EPOCH_MS = (() => {
  const raw = process.env["SOURCE_DATE_EPOCH"];
  if (raw && /^\d+$/.test(raw.trim())) {
    return Number(raw.trim()) * 1000;
  }
  return Date.UTC(2026, 0, 1, 0, 0, 0);
})();

function dosDateTime(date = new Date(FIXED_ARCHIVE_EPOCH_MS)) {
  const year = Math.max(1980, date.getUTCFullYear());
  const dosDate = ((year - 1980) << 9) | ((date.getUTCMonth() + 1) << 5) | date.getUTCDate();
  const dosTime = (date.getUTCHours() << 11) | (date.getUTCMinutes() << 5) | (date.getUTCSeconds() >> 1);
  return { dosDate, dosTime };
}

function buildZipArchive(entries) {
  const localParts = [];
  const centralParts = [];
  let localOffset = 0;
  const { dosDate, dosTime } = dosDateTime();

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const rawBuf = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data, "utf8");
    const deflated = deflateRawSync(rawBuf, { level: 9 });
    const useDeflate = deflated.length < rawBuf.length;
    const body = useDeflate ? deflated : rawBuf;
    const method = useDeflate ? 8 : 0;
    const checksum = crc32(rawBuf);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // Local file header signature
    localHeader.writeUInt16LE(20, 4); // Version needed (2.0)
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename bit
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(body.length, 18);
    localHeader.writeUInt32LE(rawBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // Central directory signature
    centralHeader.writeUInt16LE((3 << 8) | 20, 4); // Made by UNIX, spec 2.0
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(body.length, 20);
    centralHeader.writeUInt32LE(rawBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // Extra len
    centralHeader.writeUInt16LE(0, 32); // Comment len
    centralHeader.writeUInt16LE(0, 34); // Disk start
    centralHeader.writeUInt16LE(0, 36); // Internal attrs
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38); // POSIX regular file 0644
    centralHeader.writeUInt32LE(localOffset, 42);

    localParts.push(localHeader, nameBuf, body);
    centralParts.push(centralHeader, nameBuf);
    localOffset += localHeader.length + nameBuf.length + body.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // End of central directory signature
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(localOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

const vsixName = `${pkg.name}-${pkg.version}.vsix`;
const vsixPath = join(vsixOutDir, vsixName);
const archiveEntries = [
  { name: "[Content_Types].xml", data: contentTypesXml },
  { name: "extension.vsixmanifest", data: vsixManifestXml },
  { name: "extension/package.json", data: readFileSync(join(extDir, "package.json")) },
  { name: "extension/README.md", data: readFileSync(join(extDir, "README.md")) },
  { name: "extension/LICENSE", data: readFileSync(join(root, "LICENSE")) },
  ...(hasChangelog ? [{ name: "extension/CHANGELOG.md", data: readFileSync(changelogPath) }] : []),
  ...(hasIcon ? [{ name: "extension/icon.png", data: readFileSync(iconPath) }] : []),
  { name: "extension/out/extension.js", data: readFileSync(jsOutput) },
];
const archiveBuf = buildZipArchive(archiveEntries);

writeFileSync(vsixPath, archiveBuf);
const bundleBytes = statSync(jsOutput).size;
console.log(
  `\nPackaged ${vsixName}: ${(archiveBuf.length / 1024).toFixed(2)} KB (bundle out/extension.js: ${(bundleBytes / 1024).toFixed(2)} KB)`,
);
