import { open, readFile, stat } from "node:fs/promises";

export interface ElfSection {
  name: string;
  address: bigint;
  offset: bigint;
  size: bigint;
  flags: bigint;
  type: number;
  link: number;
  entrySize: bigint;
}

export interface CodeSection {
  name: string;
  address: bigint;
  offset: bigint;
  size: bigint;
  flags: bigint;
  type: number;
}

export interface CodeImage {
  file: string;
  format: "ELF64" | "PE32+" | "Mach-O64";
  architecture: "x86_64" | "x86" | "aarch64";
  imageBase?: bigint;
  sections: CodeSection[];
  readAddress(address: bigint, length: number): Promise<Buffer>;
  addressToOffset(address: bigint, length: number): number;
  section(name: string): CodeSection | undefined;
}

export interface ElfProgramHeader {
  type: number;
  flags: number;
  offset: bigint;
  virtualAddress: bigint;
  physicalAddress: bigint;
  fileSize: bigint;
  memorySize: bigint;
  alignment: bigint;
}

export interface ElfImage extends CodeImage {
  file: string;
  format: "ELF64";
  architecture: "x86_64" | "x86" | "aarch64";
  sections: ElfSection[];
  programHeaders: ElfProgramHeader[];
  entryPoint: bigint;
  sectionHeaderOffset: bigint;
  sectionEntrySize: number;
  programHeaderOffset: bigint;
  programEntrySize: number;
  readAddress(address: bigint, length: number): Promise<Buffer>;
  addressToOffset(address: bigint, length: number): number;
  section(name: string): ElfSection | undefined;
}

export const PT_LOAD = 1;
export const PF_X = 1;
export const PF_W = 2;
export const PF_R = 4;

export async function readElfImage(file: string): Promise<ElfImage> {
  const handle = await open(file, "r");
  try {
    const header = Buffer.alloc(64);
    const first = await handle.read(header, 0, 64, 0);
    if (first.bytesRead !== 64) throw new Error("Truncated ELF header");
    if (
      header.subarray(0, 4).toString("hex") !== "7f454c46" ||
      header[4] !== 2 ||
      header[5] !== 1
    ) {
      throw new Error("Expected a little endian ELF64 image");
    }
    const machine = header.readUInt16LE(18);
    if (machine !== 62 && machine !== 183) {
      throw new Error("Expected an x86_64 or AArch64 ELF image");
    }

    const programHeaderOffset = header.readBigUInt64LE(32);
    const sectionHeaderOffset = header.readBigUInt64LE(40);
    const programEntrySize = header.readUInt16LE(54);
    const programCount = header.readUInt16LE(56);
    const sectionEntrySize = header.readUInt16LE(58);
    const sectionCount = header.readUInt16LE(60);
    const namesIndex = header.readUInt16LE(62);
    const entryPoint = header.readBigUInt64LE(24);
    if (programEntrySize < 56 || !programCount)
      throw new Error("Invalid ELF program header table");
    if (sectionEntrySize < 64 || !sectionCount || namesIndex >= sectionCount)
      throw new Error("Invalid ELF section header table");

    const programHeaders: ElfProgramHeader[] = [];
    for (let index = 0; index < programCount; index++) {
      const raw = Buffer.alloc(programEntrySize);
      const read = await handle.read(
        raw,
        0,
        raw.length,
        Number(programHeaderOffset + BigInt(index * programEntrySize)),
      );
      if (read.bytesRead !== raw.length)
        throw new Error("Truncated ELF program header table");
      programHeaders.push({
        type: raw.readUInt32LE(0),
        flags: raw.readUInt32LE(4),
        offset: raw.readBigUInt64LE(8),
        virtualAddress: raw.readBigUInt64LE(16),
        physicalAddress: raw.readBigUInt64LE(24),
        fileSize: raw.readBigUInt64LE(32),
        memorySize: raw.readBigUInt64LE(40),
        alignment: raw.readBigUInt64LE(48),
      });
    }

    const records: Array<{
      name: number;
      type: number;
      flags: bigint;
      address: bigint;
      offset: bigint;
      size: bigint;
      link: number;
      entrySize: bigint;
    }> = [];
    for (let index = 0; index < sectionCount; index++) {
      const raw = Buffer.alloc(sectionEntrySize);
      const read = await handle.read(
        raw,
        0,
        raw.length,
        Number(sectionHeaderOffset + BigInt(index * sectionEntrySize)),
      );
      if (read.bytesRead !== raw.length)
        throw new Error("Truncated ELF section header table");
      records.push({
        name: raw.readUInt32LE(0),
        type: raw.readUInt32LE(4),
        flags: raw.readBigUInt64LE(8),
        address: raw.readBigUInt64LE(16),
        offset: raw.readBigUInt64LE(24),
        size: raw.readBigUInt64LE(32),
        link: raw.readUInt32LE(40),
        entrySize: raw.readBigUInt64LE(56),
      });
    }
    const namesRecord = records[namesIndex]!;
    if (namesRecord.size > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error("ELF section names are too large");
    const names = Buffer.alloc(Number(namesRecord.size));
    const namesRead = await handle.read(
      names,
      0,
      names.length,
      Number(namesRecord.offset),
    );
    if (namesRead.bytesRead !== names.length)
      throw new Error("Truncated ELF section names");
    const sections: ElfSection[] = records.map((record) => {
      if (record.name >= names.length)
        throw new Error("Invalid ELF section name offset");
      const end = names.indexOf(0, record.name);
      return {
        name: names.toString("utf8", record.name, end < 0 ? undefined : end),
        type: record.type,
        flags: record.flags,
        address: record.address,
        offset: record.offset,
        size: record.size,
        link: record.link,
        entrySize: record.entrySize,
      };
    });

    const addressToOffset = (address: bigint, length: number): number => {
      const segment = programHeaders.find(
        (header) =>
          header.type === PT_LOAD &&
          address >= header.virtualAddress &&
          address + BigInt(length) <= header.virtualAddress + header.fileSize,
      );
      if (!segment)
        throw new Error(
          `ELF virtual address 0x${address.toString(16)} is not file-backed`,
        );
      return Number(segment.offset + (address - segment.virtualAddress));
    };

    return {
      file,
      format: "ELF64",
      architecture: machine === 183 ? "aarch64" : "x86_64",
      sections,
      programHeaders,
      entryPoint,
      sectionHeaderOffset,
      sectionEntrySize,
      programHeaderOffset,
      programEntrySize,
      addressToOffset,
      section: (name) => sections.find((item) => item.name === name),
      async readAddress(address, length) {
        const offset = addressToOffset(address, length);
        const reader = await open(file, "r");
        try {
          const result = Buffer.alloc(length);
          const { bytesRead } = await reader.read(result, 0, length, offset);
          if (bytesRead !== length)
            throw new Error(`Truncated ELF image at ${address.toString(16)}`);
          return result;
        } finally {
          await reader.close();
        }
      },
    };
  } finally {
    await handle.close();
  }
}

export async function sha256File(
  file: string,
  onProgress?: (fraction: number) => void,
): Promise<string> {
  const { createHash } = await import("node:crypto");
  const hash = createHash("sha256");
  const size = (await stat(file)).size;
  let read = 0;
  const handle = await open(file, "r");
  try {
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    while (read < size) {
      const count = Math.min(buffer.length, size - read);
      const { bytesRead } = await handle.read(buffer, 0, count, read);
      if (!bytesRead) break;
      hash.update(buffer.subarray(0, bytesRead));
      read += bytesRead;
      onProgress?.(size ? read / size : 1);
    }
  } finally {
    await handle.close();
  }
  return hash.digest("hex");
}

export async function readWholeFile(file: string): Promise<Buffer> {
  return readFile(file);
}
