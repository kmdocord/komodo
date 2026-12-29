import { createWriteStream } from "node:fs";
import fs from "fs/promises";
import path from "path";
import { Readable } from "node:stream";
import { finished } from "node:stream/promises";

interface TarEntry {
  name: string;
  size: number;
  typeflag: string;
  mode: number;
}

function parseOctal(buf: Buffer, offset: number, length: number): number {
  const raw = buf
    .subarray(offset, offset + length)
    .toString("utf8")
    .replace(/\0.*$/, "")
    .trim();
  if (!raw) return 0;
  const parsed = parseInt(raw, 8);
  return Number.isNaN(parsed) ? 0 : parsed;
}

function isZeroBlock(block: Buffer): boolean {
  for (let i = 0; i < block.length; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function parseTarHeader(header: Buffer): TarEntry | null {
  if (isZeroBlock(header)) return null;

  const rawName = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
  const prefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
  const name = prefix ? `${prefix}/${rawName}` : rawName;
  const mode = parseOctal(header, 100, 8);
  const size = parseOctal(header, 124, 12);
  const typeflag = header.subarray(156, 157).toString("utf8") || "0";

  return { name, size, typeflag, mode };
}

function safeResolveTarget(extractRoot: string, entryName: string): string | null {
  const normalized = entryName.replace(/^\.\/+/, "");
  if (!normalized || normalized === ".") return null;

  const resolvedRoot = path.resolve(extractRoot);
  const resolvedTarget = path.resolve(resolvedRoot, normalized);
  const prefixWithSep = resolvedRoot.endsWith(path.sep)
    ? resolvedRoot
    : `${resolvedRoot}${path.sep}`;

  if (resolvedTarget !== resolvedRoot && !resolvedTarget.startsWith(prefixWithSep)) {
    throw new Error(`Unsafe archive entry path blocked: ${entryName}`);
  }

  return resolvedTarget;
}

export async function unpackTarStream(tarStream: Readable, extractRoot: string): Promise<number> {
  await fs.mkdir(extractRoot, { recursive: true });
  const chunks = tarStream[Symbol.asyncIterator]();
  let current = Buffer.alloc(0);
  let offset = 0;
  let extracted = 0;

  async function hasBytes(): Promise<boolean> {
    while (offset >= current.length) {
      const next = await chunks.next();
      if (next.done) return false;
      current = Buffer.isBuffer(next.value) ? next.value : Buffer.from(next.value);
      offset = 0;
    }
    return true;
  }

  async function readExact(byteCount: number, allowCleanEnd = false): Promise<Buffer | null> {
    const result = Buffer.allocUnsafe(byteCount);
    let copied = 0;
    while (copied < byteCount) {
      if (!(await hasBytes())) {
        if (copied === 0 && allowCleanEnd) return null;
        throw new Error("Unexpected end of TAR stream.");
      }
      const count = Math.min(byteCount - copied, current.length - offset);
      current.copy(result, copied, offset, offset + count);
      copied += count;
      offset += count;
    }
    return result;
  }

  async function copyExact(
    destination: ReturnType<typeof createWriteStream>,
    byteCount: number,
  ): Promise<void> {
    let remaining = byteCount;
    while (remaining > 0) {
      if (!(await hasBytes())) throw new Error("Unexpected end of TAR file payload.");
      const count = Math.min(remaining, current.length - offset);
      const chunk = current.subarray(offset, offset + count);
      await new Promise<void>((resolve, reject) => {
        destination.write(chunk, (error) => (error ? reject(error) : resolve()));
      });
      offset += count;
      remaining -= count;
    }
  }

  async function skipExact(byteCount: number): Promise<void> {
    let remaining = byteCount;
    while (remaining > 0) {
      if (!(await hasBytes())) throw new Error("Unexpected end of TAR stream padding.");
      const count = Math.min(remaining, current.length - offset);
      offset += count;
      remaining -= count;
    }
  }

  while (true) {
    const header = await readExact(512, true);
    if (!header) break;

    const entry = parseTarHeader(header);
    if (!entry) continue;

    const paddedSize = Math.ceil(entry.size / 512) * 512;
    const paddingSize = paddedSize - entry.size;
    const destPath = safeResolveTarget(extractRoot, entry.name);
    if (!destPath) {
      await skipExact(paddedSize);
      continue;
    }

    if (entry.typeflag === "5" || entry.name.endsWith("/")) {
      await fs.mkdir(destPath, { recursive: true });
      if (entry.size > 0) await skipExact(entry.size);
    } else if (entry.typeflag === "0" || entry.typeflag === "\0") {
      await fs.mkdir(path.dirname(destPath), { recursive: true });
      const destination = createWriteStream(destPath);
      try {
        await copyExact(destination, entry.size);
        destination.end();
        await finished(destination);
      } catch (error) {
        destination.destroy(error as Error);
        await finished(destination).catch(() => {});
        throw error;
      }
      await fs.chmod(destPath, entry.mode & 0o777);
      extracted++;
    } else {
      await skipExact(entry.size);
    }
    if (paddingSize > 0) await skipExact(paddingSize);
  }
  return extracted;
}
