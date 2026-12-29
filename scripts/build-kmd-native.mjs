import { chmod, copyFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const isWindows = process.platform === "win32";
const executableSuffix = isWindows ? ".exe" : "";
const buildDirectory = path.join(root, ".kmdo", "kmd-native");
const toolDirectory = path.join(root, ".kmdo", "toolchain", "bin");
const ninjaPath = path.join(toolDirectory, `ninja${executableSuffix}`);

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { stdio: "inherit", ...options });
  if (result.error) throw result.error;
  if (result.status !== 0)
    throw new Error(`${command} failed with exit code ${result.status ?? "unknown"}`);
}

function findOnPath(name) {
  const pathValue = process.env.PATH ?? "";
  for (const directory of pathValue.split(path.delimiter)) {
    const candidate = path.join(directory, name);
    if (existsSync(candidate)) return candidate;
    if (isWindows && existsSync(`${candidate}.exe`)) return `${candidate}.exe`;
  }
  return undefined;
}

function resolveExecutable(value) {
  if (!value) return undefined;
  if (path.isAbsolute(value) || value.includes(path.sep)) {
    return existsSync(value) ? path.resolve(value) : undefined;
  }
  return findOnPath(value);
}

await mkdir(toolDirectory, { recursive: true });
if (!existsSync(ninjaPath)) {
  const systemNinja = resolveExecutable(process.env.NINJA) ?? findOnPath("ninja");
  if (systemNinja) {
    await copyFile(systemNinja, ninjaPath);
  } else {
    const vendorDirectory = path.join(root, "vendor", "ninja");
    const python = isWindows
      ? findOnPath("python") ?? findOnPath("py")
      : findOnPath("python3") ?? findOnPath("python");
    if (!python) throw new Error("Python is required to bootstrap the vendored Ninja build tool");
    run(python, ["configure.py", "--bootstrap"], { cwd: vendorDirectory });
    const builtNinja = path.join(vendorDirectory, `ninja${executableSuffix}`);
    if (!existsSync(builtNinja)) throw new Error(`Ninja bootstrap did not produce ${builtNinja}`);
    await copyFile(builtNinja, ninjaPath);
  }
}
if (!isWindows) await chmod(ninjaPath, 0o755);

const executableDirectory = path.dirname(process.execPath);
const nodeInclude = process.env.NODE_INCLUDE_DIR ?? [
  path.resolve(executableDirectory, "../include/node"),
  path.resolve(executableDirectory, "include/node"),
].find((candidate) => existsSync(path.join(candidate, "node_api.h")));
if (!nodeInclude) throw new Error("Node.js headers were not found. Set NODE_INCLUDE_DIR to their folder.");

const compiler = process.env.CC ?? (isWindows ? "clang-cl" : "cc");
const cxxCompiler = process.env.CXX ?? (isWindows ? "clang-cl" : "c++");
const environment = { ...process.env, CCACHE_DISABLE: "1", CC: compiler, CXX: cxxCompiler };
run("cmake", [
  "-S", path.join(root, "kmd"),
  "-B", buildDirectory,
  "-G", "Ninja",
  `-DCMAKE_MAKE_PROGRAM=${ninjaPath}`,
  `-DKMDO_NODE_INCLUDE_DIR=${nodeInclude}`,
  `-DCMAKE_C_COMPILER=${compiler}`,
  `-DCMAKE_CXX_COMPILER=${cxxCompiler}`,
], { cwd: root, env: environment });
run("cmake", ["--build", buildDirectory, "--target", "kmdo-kmd", "kmdo-hook-core", "--parallel"], { cwd: root, env: environment });

const candidates = [
  path.join(buildDirectory, "output", `kmdo-kmd${executableSuffix}.node`),
  path.join(buildDirectory, "output", `kmdo-kmd.node`),
];
const modulePath = candidates.find((candidate) => existsSync(candidate));
if (!modulePath) throw new Error("CMake built no KMD Node addon");
await copyFile(modulePath, path.join(root, ".kmdo", "kmd-napi.node"));
