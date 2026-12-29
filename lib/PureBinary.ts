import { chmod, copyFile, link, mkdir, rename, stat } from "node:fs/promises";
import path from "node:path";
import { digestFile, digestTree, readJson, ROOT, STATE } from "./Repository";

export interface PureBinary {
  binary: string;
  sha256: string;
  source: string;
}

const DELTA_MANIFEST = path.join(ROOT, "discord-Linux-x64-development", "delta_manifest.json");

async function expectedPhoenixSha256(): Promise<string | null> {
  const manifest = await readJson<{
    files?: Record<string, { New?: { Sha256?: string } }>;
  } | null>(DELTA_MANIFEST, null);
  const sha = manifest?.files?.["bin/discord-phoenix"]?.New?.Sha256;
  return sha && /^[a-f0-9]{64}$/.test(sha) ? sha : null;
}

export async function ensurePureBinary(
  platformArch = "linux-x64",
  channel = "development",
): Promise<PureBinary> {
  const downloadDir = path.join(STATE, "downloads", `phoenix-${platformArch}`);
  const candidate = path.join(downloadDir, "bin", "discord-phoenix");
  const expected = await expectedPhoenixSha256();
  const pureRoot = path.join(STATE, "pure");
  await mkdir(pureRoot, { recursive: true, mode: 0o700 });
  await chmod(pureRoot, 0o700);

  if (
    !(await stat(candidate)
      .then((s) => s.isFile())
      .catch(() => false))
  ) {
    const { downloadCommand } = await import("./Kmdo");
    await downloadCommand(platformArch, channel);
  }
  if (
    !(await stat(candidate)
      .then((s) => s.isFile())
      .catch(() => false))
  ) {
    throw new Error(`Pure Phoenix ELF missing after download: ${candidate}`);
  }
  const sha256 = await digestFile(candidate);
  if (expected && sha256 !== expected) {
    throw new Error(
      `Pure Phoenix ELF sha256 ${sha256} differs from delta_manifest ${expected}; refusing to test`,
    );
  }
  const destination = path.join(pureRoot, sha256, "discord-phoenix");
  if (
    !(await stat(destination)
      .then((s) => s.isFile())
      .catch(() => false))
  ) {
    const dir = path.dirname(destination);
    await mkdir(dir, { recursive: true, mode: 0o700 });
    await chmod(dir, 0o700);
    const temporary = `${destination}.${process.pid}.tmp`;
    await copyFile(candidate, temporary);
    await chmod(temporary, 0o400);
    await rename(temporary, destination);
  }
  return { binary: destination, sha256, source: candidate };
}

export async function createSandbox(runId: string, pure: PureBinary) {
  const root = path.join(STATE, "test", runId);
  const modules = path.join(root, "modules");
  const reports = path.join(root, "reports");
  await mkdir(root, { recursive: true, mode: 0o700 });
  await chmod(root, 0o700);
  await mkdir(modules, { recursive: true, mode: 0o700 });
  await mkdir(reports, { recursive: true, mode: 0o700 });
  const pureDir = path.join(root, "pure");
  await mkdir(pureDir, { recursive: true, mode: 0o700 });
  const pureLink = path.join(pureDir, "discord-phoenix");
  await link(pure.binary, pureLink).catch(async () => {
    const temporary = `${pureLink}.${process.pid}.tmp`;
    await copyFile(pure.binary, temporary);
    await chmod(temporary, 0o400);
    await rename(temporary, pureLink);
  });
  await chmod(pureLink, 0o400);
  return { root, modules, reports, pureBinary: pureLink };
}

export async function digestPureCache(): Promise<{ hash: string; files: number }> {
  return digestTree(path.join(STATE, "pure"));
}
