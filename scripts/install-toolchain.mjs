#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const registryDefault = "https://codeberg.org/api/packages/Kmdo/npm/";
const values = new Map();
for (let index = 2; index < process.argv.length; index++) {
  const argument = process.argv[index];
  if (argument === "--help" || argument === "-h") {
    process.stdout.write(
      "Usage: node scripts/install-toolchain.mjs [--local <folder-or-tgz>] [--prefix <folder>] [--bin-dir <folder>] [--registry <url>] [--version <semver>]\n",
    );
    process.exit(0);
  }
  if (!argument?.startsWith("--")) throw new Error(`Unexpected argument ${argument}`);
  const value = process.argv[++index];
  if (!value) throw new Error(`Missing value for ${argument}`);
  values.set(argument.slice(2), value);
}

const home = os.homedir();
const platformPrefix =
  process.platform === "win32"
    ? path.join(
        process.env.LOCALAPPDATA ?? path.join(home, "AppData", "Local"),
        "Komodo",
        "toolchain",
      )
    : process.platform === "darwin"
      ? path.join(home, "Library", "Application Support", "Komodo", "toolchain")
      : path.join(
          process.env.XDG_DATA_HOME ?? path.join(home, ".local", "share"),
          "kmdo",
          "toolchain",
        );
const prefix = path.resolve(values.get("prefix") ?? platformPrefix);
const binDirectory = path.resolve(
  values.get("bin-dir") ??
    (process.platform === "win32"
      ? path.join(process.env.LOCALAPPDATA ?? path.join(home, "AppData", "Local"), "Komodo", "bin")
      : path.join(home, ".local", "bin")),
);
const registry = values.get("registry") ?? process.env.KMDO_NPM_REGISTRY ?? registryDefault;
const packageSpec = `@kmdo/komodo${values.has("version") ? `@${values.get("version")}` : "@latest"}`;
const localSource = values.get("local");

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    stdio: "inherit",
    shell: process.platform === "win32",
    ...options,
  });
  if (result.error) throw result.error;
  if (result.status !== 0)
    throw new Error(`${command} exited with status ${result.status ?? "unknown"}`);
  return result;
}

await mkdir(prefix, { recursive: true });
await mkdir(binDirectory, { recursive: true });
const temporary = await mkdtemp(path.join(os.tmpdir(), "kmdo-toolchain-"));
const npmrc = path.join(temporary, "npmrc");
const npmrcLines = ["registry=https://registry.npmjs.org/", `@kmdo:registry=${registry}`];
if (process.env.CODEBERG_TOKEN) {
  const registryUrl = new URL(registry);
  npmrcLines.push(
    `//${registryUrl.host}${registryUrl.pathname.replace(/\/?$/, "/")}:_authToken=${process.env.CODEBERG_TOKEN}`,
  );
}
await writeFile(npmrc, `${npmrcLines.join("\n")}\n`, { mode: 0o600 });

try {
  let installSpec = packageSpec;
  if (localSource) {
    const source = path.resolve(localSource);
    if (/\.tgz$/i.test(source)) {
      installSpec = source;
    } else {
      const packedDir = path.join(temporary, "packed");
      await mkdir(packedDir, { recursive: true });
      run("npm", ["pack", source, "--pack-destination", packedDir]);
      const archives = (await readdir(packedDir)).filter((name) => name.endsWith(".tgz"));
      if (archives.length !== 1)
        throw new Error(`Expected one local npm archive, found ${archives.length}`);
      installSpec = path.join(packedDir, archives[0]);
    }
  }

  run("npm", [
    "install",
    "--prefix",
    prefix,
    "--userconfig",
    npmrc,
    "--no-audit",
    "--no-fund",
    installSpec,
  ]);

  const launcher = path.join(binDirectory, process.platform === "win32" ? "kmdo.cmd" : "kmdo");
  if (process.platform === "win32") {
    const npmLauncher = path.join(prefix, "node_modules", ".bin", "kmdo.cmd");
    const localBins = path.join(prefix, "node_modules", ".bin");
    await writeFile(
      launcher,
      `@echo off\r\nset "PATH=${localBins};%PATH%"\r\ncall "${npmLauncher}" %*\r\n`,
      "utf8",
    );
  } else {
    const localBins = path.join(prefix, "node_modules", ".bin");
    const quote = (value) => `'${value.replace(/'/g, `'\\''`)}'`;
    await writeFile(
      launcher,
      `#!/bin/sh\nKMDO_TOOLCHAIN_BIN=${quote(localBins)}\nPATH="$KMDO_TOOLCHAIN_BIN:$PATH"\nexport PATH\nexec "$KMDO_TOOLCHAIN_BIN/kmdo" "$@"\n`,
      { mode: 0o755 },
    );
    await chmod(launcher, 0o755);
  }

  process.stdout.write(`Installed ${packageSpec} under ${prefix}\n`);
  process.stdout.write(`Launcher written to ${launcher}\n`);
  process.stdout.write(`Add ${binDirectory} to PATH to use kmdo from any folder.\n`);
} finally {
  await rm(temporary, { recursive: true, force: true });
}
