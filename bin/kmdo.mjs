#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const prefixBin = path.resolve(packageRoot, "../../.bin");
const runner = process.env.KMDO_RUNNER ?? "bun";
let command;
let args;
let shell = false;

if (runner === "node") {
  const tsxCandidates = [
    path.join(packageRoot, "node_modules", "tsx", "dist", "loader.mjs"),
    path.resolve(packageRoot, "../../tsx/dist/loader.mjs"),
  ];
  const tsx = tsxCandidates.find(existsSync);
  if (!tsx) {
    process.stderr.write(
      "KMDO_RUNNER=node needs the packaged tsx dependency. Reinstall the toolchain.\n",
    );
    process.exit(1);
  }
  command = process.execPath;
  args = ["--import", tsx, path.join(packageRoot, "kmdo.ts"), ...process.argv.slice(2)];
} else if (runner === "bun") {
  const localBun = path.join(
    prefixBin,
    process.platform === "win32" ? "bun.cmd" : "bun",
  );
  command = process.env.KMDO_BUN ?? (existsSync(localBun) ? localBun : "bun");
  args = [path.join(packageRoot, "kmdo.ts"), ...process.argv.slice(2)];
  shell = process.platform === "win32" && command.endsWith(".cmd");
} else {
  process.stderr.write(
    `KMDO_RUNNER must be bun or node, received ${runner}.\n`,
  );
  process.exit(2);
}

const result = spawnSync(command, args, {
  cwd: process.cwd(),
  stdio: "inherit",
  shell,
});

if (result.error) {
  process.stderr.write(`kmdo could not launch runner ${command}.\n`);
  process.exitCode = 1;
} else {
  process.exitCode = result.status ?? 1;
}
