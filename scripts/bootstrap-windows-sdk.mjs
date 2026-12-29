#!/usr/bin/env node
import { createHash } from "node:crypto";
import { createWriteStream } from "node:fs";
import { access, mkdir, readFile, readdir, rename, rm, writeFile } from "node:fs/promises";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const sdkVersion = "10.0.28000.3231";
const sdkUrl =
  "https://download.microsoft.com/download/1212c40d-4d67-46b9-a835-3dd8e9bbfcc4/28000.3231.261009-2239.br_release_svc_prod1_WindowsSDK.iso";
const defaultRoot = path.resolve(process.env.KMDO_TOOLCHAIN_ROOT ?? ".kmdo/toolchain");
const options = new Map();
for (let index = 2; index < process.argv.length; index++) {
  const key = process.argv[index];
  if (key === "--help" || key === "-h") {
    process.stdout.write(
      "Usage: node scripts/bootstrap-windows-sdk.mjs [--root DIR] [--iso FILE] [--7z FILE]\n",
    );
    process.exit(0);
  }
  if (!key?.startsWith("--")) throw new Error(`Unexpected argument ${key}`);
  const value = process.argv[++index];
  if (!value) throw new Error(`Missing value for ${key}`);
  options.set(key.slice(2), value);
}

const root = path.resolve(options.get("root") ?? defaultRoot);
const cacheDir = path.join(root, "downloads");
const sdkDir = path.join(root, "windows-sdk", sdkVersion);
const isoPath = path.resolve(
  options.get("iso") ?? path.join(cacheDir, `WindowsSDK-${sdkVersion}.iso`),
);
const sevenZip = options.get("7z") ?? process.env.KMDO_7Z ?? "7z";

function run(command, args, label) {
  const result = spawnSync(command, args, { stdio: "inherit", windowsHide: true });
  if (result.error) throw new Error(`${label}: ${result.error.message}`);
  if (result.status !== 0) {
    throw new Error(`${label}: ${command} exited with status ${result.status ?? "unknown"}`);
  }
}

async function sha256(file) {
  const bytes = await readFile(file);
  return createHash("sha256").update(bytes).digest("hex");
}

async function downloadIso() {
  await access(isoPath).then(
    () => undefined,
    async () => {
      await mkdir(path.dirname(isoPath), { recursive: true });
      const response = await fetch(sdkUrl, { redirect: "follow" });
      if (!response.ok || !response.body) {
        throw new Error(`Windows SDK download failed with HTTP ${response.status}`);
      }
      const temporary = `${isoPath}.${process.pid}.partial`;
      try {
        await pipeline(Readable.fromWeb(response.body), createWriteStream(temporary));
        await rename(temporary, isoPath);
      } catch (error) {
        await rm(temporary, { force: true });
        throw error;
      }
    },
  );
}

async function collectFiles(directory, extension, found = []) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) await collectFiles(file, extension, found);
    else if (entry.isFile() && entry.name.toLowerCase().endsWith(extension)) found.push(file);
  }
  return found;
}

await downloadIso();
const isoSha256 = await sha256(isoPath);
const verifiedHash = process.env.KMDO_WINDOWS_SDK_SHA256?.toLowerCase();
if (verifiedHash && isoSha256 !== verifiedHash) {
  throw new Error(`Windows SDK ISO checksum mismatch, got ${isoSha256}`);
}

const workDir = path.join(root, "work", `windows-sdk-${process.pid}`);
await rm(workDir, { recursive: true, force: true });
await mkdir(workDir, { recursive: true });
try {
  run(sevenZip, ["x", "-y", `-o${workDir}`, isoPath], "Extracting Windows SDK ISO");
  const installers = await collectFiles(workDir, ".msi");
  if (installers.length === 0) throw new Error("Windows SDK ISO contains no MSI installers");
  await rm(sdkDir, { recursive: true, force: true });
  await mkdir(sdkDir, { recursive: true });
  for (const installer of installers) {
    run(
      sevenZip,
      ["x", "-y", `-o${sdkDir}`, installer],
      `Extracting ${path.basename(installer)}`,
    );
  }
} finally {
  await rm(workDir, { recursive: true, force: true });
}

const manifest = {
  format: "kmdo-windows-sdk",
  version: 1,
  sdkVersion,
  source: sdkUrl,
  iso: path.relative(root, isoPath).split(path.sep).join("/"),
  isoSha256,
  checksumComparedToPublisherValue: Boolean(verifiedHash),
  extractedTo: path.relative(root, sdkDir).split(path.sep).join("/"),
  extractedAt: new Date().toISOString(),
  host: `${os.platform()}-${os.arch()}`,
};
await writeFile(
  path.join(sdkDir, "kmdo-sdk-manifest.json"),
  `${JSON.stringify(manifest, null, 2)}\n`,
);
process.stdout.write(`Windows SDK ${sdkVersion} extracted to ${sdkDir}\n`);
process.stdout.write(`ISO SHA-256 ${isoSha256}\n`);
if (!verifiedHash) {
  process.stdout.write(
    "No publisher checksum was supplied, so the recorded hash is not an independent authenticity check.\n",
  );
}
