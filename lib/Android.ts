import { createHash, randomUUID } from "node:crypto";
import { createReadStream, createWriteStream, openAsBlob } from "node:fs";
import {
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { pipeline } from "node:stream/promises";
import { buildApk } from "./android/src/android/build.js";
import {
  defaultPackage,
  validatePackage,
} from "./android/src/android/manifest.js";
import { generateKey } from "./android/src/android/sign.js";
import { downloadSplit } from "./android/src/android/download.js";
import { latestAlpha, selectedSplits } from "./android/src/android/splits.js";
import { readZip, replaceEntry, unpack } from "./android/src/shared/zip.js";
import {
  patchPhoenixBinary,
  verifyPatchedBinary,
  writePatchedBinary,
} from "./sidecar/Patcher.js";
import { toNodeReadable } from "./WebStream.js";

interface AndroidOptions {
  architecture: string;
  density: string;
  language: string;
  packageName: string;
  inputDirectory?: string;
  outputPath?: string;
  apkPath?: string;
}

const STATE = path.resolve(".kmdo");
const DOWNLOADS = path.join(STATE, "downloads", "android");
const DEFAULT_APK = path.join(
  STATE,
  "build",
  "android",
  "discord-phoenix.komodo.apk",
);
const KEY_PATH = path.join(STATE, "keys", "android-signing-key.json");

function errorDetail(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = error.cause;
  return cause instanceof Error
    ? `${error.message} (${cause.message})`
    : error.message;
}

function parseOptions(args: string[]): AndroidOptions {
  const options: AndroidOptions = {
    architecture: "arm64_v8a",
    density: "xxhdpi",
    language: "en",
    packageName: defaultPackage,
  };
  for (let index = 0; index < args.length; index++) {
    const argument = args[index]!;
    const value = args[++index];
    if (argument === "--arch") options.architecture = value ?? "";
    else if (argument === "--density") options.density = value ?? "";
    else if (argument === "--language") options.language = value ?? "";
    else if (argument === "--package") options.packageName = value ?? "";
    else if (argument === "--input") options.inputDirectory = value;
    else if (argument === "--output") options.outputPath = value;
    else if (argument === "--apk") options.apkPath = value;
    else throw new Error(`Unknown Android option ${argument}`);
  }
  return options;
}

async function fileHash(filePath: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(filePath)) hash.update(chunk);
  return hash.digest("hex");
}

async function isApk(filePath: string): Promise<boolean> {
  const handle = await open(filePath, "r").catch(() => undefined);
  if (!handle) return false;
  try {
    const metadata = await handle.stat();
    if (metadata.size < 22) return false;
    const header = Buffer.alloc(22);
    const { bytesRead } = await handle.read(
      header,
      0,
      header.length,
      metadata.size - header.length,
    );
    return bytesRead === header.length && header.readUInt32LE(0) === 0x06054b50;
  } finally {
    await handle.close();
  }
}

async function writeResponse(
  version: number,
  split: string,
  destination: string,
  signal: AbortSignal,
): Promise<void> {
  const response = await downloadSplit(version, split, { signal });
  if (!response.ok || !response.body) {
    await response.body?.cancel();
    throw new Error(
      `Phoenix tracker download failed with HTTP ${response.status} for ${split}.apk`,
    );
  }
  const temporary = `${destination}.${randomUUID()}.part`;
  try {
    await pipeline(
      toNodeReadable(response.body),
      createWriteStream(temporary, { flags: "wx", mode: 0o600 }),
      { signal },
    );
    const { size } = await stat(temporary);
    if (size < 1024 || !(await isApk(temporary)))
      throw new Error(
        `Tracker did not return a complete APK split for ${destination}`,
      );
    await rename(temporary, destination);
  } finally {
    await rm(temporary, { force: true });
  }
}

async function downloadAndroidSplits(
  options: AndroidOptions,
): Promise<{ version: number; directory: string }> {
  const splits = selectedSplits(
    options.architecture,
    options.density,
    options.language,
  );
  let version: number;
  try {
    version = await latestAlpha();
  } catch (error) {
    throw new Error(
      `Could not read the Phoenix Android tracker. ${errorDetail(error)}`,
      { cause: error },
    );
  }
  const directory = path.join(
    DOWNLOADS,
    String(version),
    options.architecture,
    options.density,
    options.language,
  );
  await mkdir(directory, { recursive: true });
  const abort = new AbortController();
  const paths = splits.map((split) => path.join(directory, `${split}.apk`));
  for (let index = 0; index < splits.length; index++) {
    const split = splits[index]!;
    const destination = paths[index]!;
    console.log(
      `Downloading Phoenix Android ${version}, ${split} (${index + 1}/${splits.length})`,
    );
    if (!(await isApk(destination))) {
      try {
        await writeResponse(version, split, destination, abort.signal);
      } catch (error) {
        throw new Error(
          `Could not download ${split}.apk from the Phoenix Android tracker. ${errorDetail(error)}`,
          { cause: error },
        );
      }
    } else {
      console.log(`Using cached ${destination}`);
    }
    console.log(`SHA-256 ${await fileHash(destination)}`);
  }
  return { version, directory };
}

async function signingKey(): Promise<JsonWebKey> {
  try {
    return JSON.parse(await readFile(KEY_PATH, "utf8")) as JsonWebKey;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  await mkdir(path.dirname(KEY_PATH), { recursive: true, mode: 0o700 });
  const key = await generateKey();
  const temporary = `${KEY_PATH}.${randomUUID()}.part`;
  try {
    await writeFile(temporary, JSON.stringify(key), {
      flag: "wx",
      mode: 0o600,
    });
    await rename(temporary, KEY_PATH);
  } finally {
    await rm(temporary, { force: true });
  }
  return key;
}

async function androidMatcherProfiles(): Promise<string[]> {
  const apiRoot = path.resolve("integrations", "APIs");
  const apiDirectories = await readdir(apiRoot, { withFileTypes: true });
  const profiles: string[] = [];
  for (const api of apiDirectories) {
    if (!api.isDirectory()) continue;
    const directory = path.join(apiRoot, api.name, "android-arm64");
    const files = await readdir(directory, { withFileTypes: true }).catch(
      () => [],
    );
    profiles.push(
      ...files
        .filter((file) => file.isFile() && file.name.endsWith(".kmd"))
        .map((file) => path.join(directory, file.name)),
    );
  }
  return profiles;
}

async function buildAndroidMatcherProfiles(
  profiles: string[],
  buildDirectory: string,
): Promise<string[]> {
  const profileDirectory = path.join(buildDirectory, "profiles");
  await mkdir(profileDirectory, { recursive: true });
  const output: string[] = [];
  for (const [index, profile] of profiles.entries()) {
    let source = await readFile(profile, "utf8");
    const rule = 'rule "android.expose.app-access-gate"';
    const ruleStart = source.indexOf(rule);
    if (ruleStart >= 0) {
      const bodyStart = source.indexOf("{", ruleStart + rule.length);
      let depth = 0;
      let ruleEnd = -1;
      for (let cursor = bodyStart; cursor < source.length; cursor++) {
        if (source[cursor] === "{") depth++;
        else if (source[cursor] === "}" && --depth === 0) {
          ruleEnd = cursor + 1;
          break;
        }
      }
      if (ruleEnd < 0) throw new Error(`Unclosed KMD rule in ${profile}`);
      source = source.slice(0, ruleStart) + source.slice(ruleEnd);
    }
    const destination = path.join(
      profileDirectory,
      `${String(index).padStart(3, "0")}-${path.basename(profile)}`,
    );
    await writeFile(destination, source);
    output.push(destination);
  }
  return output;
}

async function patchAndroidLibraries(
  entries: Awaited<ReturnType<typeof readZip>>,
  profiles: string[],
  buildDirectory: string,
): Promise<number> {
  let installed = 0;
  for (const entry of entries) {
    if (!/^lib\/arm64-v8a\/[^/]+\.so$/.test(entry.name)) continue;
    const basename = path.basename(entry.name);
    const imageProfiles = await Promise.all(
      profiles.map(async (profile) => {
        const source = await readFile(profile, "utf8");
        const image = /^\s*image\s+["']([^"']+)["']/m.exec(source)?.[1];
        return !image || image === basename ? profile : undefined;
      }),
    );
    const applicableProfiles = imageProfiles.filter(
      (profile): profile is string => profile !== undefined,
    );
    if (!applicableProfiles.length) continue;
    const libraryBuild = path.join(buildDirectory, basename);
    await mkdir(libraryBuild, { recursive: true });
    const sourcePath = path.join(libraryBuild, basename);
    const outputPath = path.join(libraryBuild, `patched-${basename}`);
    await writeFile(sourcePath, await unpack(entry));
    const { discovery, plan } = await patchPhoenixBinary(
      sourcePath,
      applicableProfiles,
    );
    if (!discovery.matches.length) continue;
    if (!plan.ready) {
      throw new Error(
        `${entry.name}: Android hook plan is blocked${plan.blockedBy ? ` (${plan.blockedBy})` : ""}${plan.errors.length ? `, ${plan.errors.join("; ")}` : ""}`,
      );
    }
    const written = await writePatchedBinary(sourcePath, plan, outputPath);
    const verification = await verifyPatchedBinary(outputPath, plan, written);
    if (!verification.ok) {
      throw new Error(
        `${entry.name}: Android detour verification failed: ${verification.issues.join("; ")}`,
      );
    }
    await replaceEntry(entry, await readFile(outputPath), false);
    const nativeHooks = plan.patches.map((patch) => {
      const appliedPatch = written.applied.find((item) => item.id === patch.id);
      if (!appliedPatch) {
        throw new Error(`${entry.name}: patch output omitted ${patch.id}`);
      }
      const expected = Buffer.from(patch.originalBytes, "hex");
      Buffer.from(appliedPatch.detourBytes, "hex").copy(expected);
      return {
        id: patch.id,
        hookId: patch.hookId,
        address: patch.address,
        stolenLength: patch.stolenLength,
        originalBytes: patch.originalBytes,
        expectedCurrentBytes: expected.toString("hex"),
        relocatedBytes: patch.relocatedBytes,
        relocations: patch.relocations,
      };
    });
    await writeFile(
      path.join(libraryBuild, "native-hooks.json"),
      JSON.stringify(
        {
          format: "komodo-native-hooks",
          version: 1,
          binarySha256: written.outputSha256,
          sourceSha256: written.sourceSha256,
          matcherSetSha256: plan.matcherSetSha256,
          architecture: "aarch64",
          targetTriple: discovery.targetTriple,
          library: entry.name,
          hooks: nativeHooks,
        },
        null,
        2,
      ),
    );
    await writeFile(
      path.join(libraryBuild, "patch-report.json"),
      JSON.stringify(
        {
          format: "komodo-android-native-patch",
          version: 1,
          library: entry.name,
          discovery,
          plan,
          result: written,
          verification,
        },
        null,
        2,
      ),
    );
    installed += verification.applied;
    console.log(
      `Applied and verified ${verification.applied} ARM64 pass-through detours in ${entry.name}`,
    );
  }
  return installed;
}

async function buildAndroid(options: AndroidOptions): Promise<string> {
  validatePackage(options.packageName);
  let inputDirectory = options.inputDirectory;
  let version = "local";
  if (!inputDirectory) {
    const downloaded = await downloadAndroidSplits(options);
    inputDirectory = downloaded.directory;
    version = String(downloaded.version);
  }
  const splits = selectedSplits(
    options.architecture,
    options.density,
    options.language,
  );
  const files = await Promise.all(
    splits.map((split) =>
      openAsBlob(path.join(inputDirectory!, `${split}.apk`)),
    ),
  );
  const nativeBuild = path.join(STATE, "build", "android", "native");
  await mkdir(nativeBuild, { recursive: true });
  const profiles = await androidMatcherProfiles();
  if (!profiles.length) {
    throw new Error("No Android ARM64 API matcher profiles were found.");
  }
  const buildProfiles = await buildAndroidMatcherProfiles(
    profiles,
    nativeBuild,
  );
  console.log(
    `Patching ARM64 Phoenix host and assembling Android APK from ${version} splits`,
  );
  const apk = await buildApk(
    files,
    options.packageName,
    await signingKey(),
    (progress) => {
      console.log(`${progress.status} ${progress.completed}/${progress.total}`);
    },
    async (architecture) => {
      const applied = await patchAndroidLibraries(
        architecture,
        buildProfiles,
        nativeBuild,
      );
      if (!applied) {
        throw new Error(
          "No Android ARM64 API detours matched the Phoenix libraries.",
        );
      }
      console.log(`Prepared ${applied} verified ARM64 native detours`);
    },
  );
  const output = path.resolve(options.outputPath ?? DEFAULT_APK);
  await mkdir(path.dirname(output), { recursive: true });
  const temporary = `${output}.${randomUUID()}.part`;
  try {
    await pipeline(
      toNodeReadable(apk.stream() as ReadableStream<Uint8Array>),
      createWriteStream(temporary, { flags: "wx", mode: 0o600 }),
    );
    await rename(temporary, output);
  } finally {
    await rm(temporary, { force: true });
  }
  console.log(`Built ${output} (${apk.size} bytes)`);
  console.log(`SHA-256 ${await fileHash(output)}`);
  return output;
}

function installAndroid(apkPath: string): void {
  const result = spawnSync("adb", ["install", "-r", path.resolve(apkPath)], {
    stdio: "inherit",
  });
  if (result.error)
    throw new Error(`Could not start adb: ${result.error.message}`);
  if (result.status !== 0)
    throw new Error(
      `adb install failed with exit status ${result.status ?? "unknown"}`,
    );
}

export async function androidCommand(args: string[]): Promise<void> {
  const [action, ...rest] = args;
  if (action === "download") {
    const options = parseOptions(rest);
    const result = await downloadAndroidSplits(options);
    console.log(
      `Downloaded Phoenix Android splits ${result.version} to ${result.directory}`,
    );
    return;
  }
  if (action === "build") {
    await buildAndroid(parseOptions(rest));
    return;
  }
  if (action === "install") {
    const options = parseOptions(rest);
    const apk = options.apkPath ?? (await buildAndroid(options));
    installAndroid(apk);
    return;
  }
  if (action === "help" || action === undefined) {
    console.log(
      "Usage: kmdo android download|build|install [--arch arm64_v8a] [--density xxhdpi] [--language en] [--package id] [--input dir] [--output file] [--apk file]",
    );
    return;
  }
  throw new Error(`Unknown Android action ${action}`);
}
