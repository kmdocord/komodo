import { open } from "node:fs/promises";
import type { CodeImage, CodeSection } from "./Elf";

function makeImage(
  file: string,
  format: CodeImage["format"],
  sections: CodeSection[],
  imageBase?: bigint,
  architecture: CodeImage["architecture"] = "x86_64",
): CodeImage {
  const addressToOffset = (address: bigint, length: number): number => {
    const section = sections.find(
      (item) =>
        address >= item.address &&
        address + BigInt(length) <= item.address + item.size &&
        item.offset >= 0n,
    );
    if (!section)
      throw new Error(`Address 0x${address.toString(16)} is not file-backed`);
    const offset = section.offset + address - section.address;
    if (offset > BigInt(Number.MAX_SAFE_INTEGER))
      throw new RangeError("File offset is too large");
    return Number(offset);
  };
  return {
    file,
    format,
    architecture,
    ...(imageBase === undefined ? {} : { imageBase }),
    sections,
    addressToOffset,
    section: (name) => sections.find((section) => section.name === name),
    async readAddress(address, length) {
      const offset = addressToOffset(address, length);
      const handle = await open(file, "r");
      try {
        const data = Buffer.alloc(length);
        const { bytesRead } = await handle.read(data, 0, length, offset);
        if (bytesRead !== length)
          throw new Error("Truncated executable code section");
        return data;
      } finally {
        await handle.close();
      }
    },
  };
}

async function readPeImage(file: string): Promise<CodeImage> {
  const handle = await open(file, "r");
  const readAt = async (offset: number, length: number): Promise<Buffer> => {
    if (
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      !Number.isSafeInteger(length) ||
      length < 0
    )
      throw new Error("Invalid PE file range");
    const bytes = Buffer.alloc(length);
    const { bytesRead } = await handle.read(bytes, 0, length, offset);
    if (bytesRead !== length) throw new Error("Truncated PE image");
    return bytes;
  };
  try {
    const dos = await readAt(0, 64);
    if (dos.toString("ascii", 0, 2) !== "MZ")
      throw new Error("Invalid PE DOS header");
    const peOffset = dos.readUInt32LE(0x3c);
    const coff = await readAt(peOffset, 24);
    if (coff.toString("hex", 0, 4) !== "50450000")
      throw new Error("Invalid PE signature");
    const machine = coff.readUInt16LE(4);
    if (machine !== 0x8664 && machine !== 0xaa64)
      throw new Error("PE image is not x86_64 or ARM64");
    const sectionCount = coff.readUInt16LE(6);
    const optionalSize = coff.readUInt16LE(20);
    const optional = await readAt(peOffset + 24, optionalSize);
    if (optional.readUInt16LE(0) !== 0x20b || optional.length < 32)
      throw new Error("Expected a PE32+ image");
    const imageBase = optional.readBigUInt64LE(24);
    const sectionTableOffset = peOffset + 24 + optionalSize;
    const sections: CodeSection[] = [];
    for (let index = 0; index < sectionCount; index++) {
      const raw = await readAt(sectionTableOffset + index * 40, 40);
      const name = raw.toString("ascii", 0, 8).replace(/\0.*$/, "");
      const virtualAddress = raw.readUInt32LE(12);
      const rawSize = raw.readUInt32LE(16);
      const rawOffset = raw.readUInt32LE(20);
      sections.push({
        name,
        address: imageBase + BigInt(virtualAddress),
        offset: BigInt(rawOffset),
        size: BigInt(rawSize),
        flags: BigInt(raw.readUInt32LE(36)),
        type: 0,
      });
    }
    return makeImage(
      file,
      "PE32+",
      sections,
      imageBase,
      machine === 0xaa64 ? "aarch64" : "x86_64",
    );
  } finally {
    await handle.close();
  }
}

async function readMachOImage(file: string): Promise<CodeImage> {
  const handle = await open(file, "r");
  const readAt = async (offset: number, length: number): Promise<Buffer> => {
    if (
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      !Number.isSafeInteger(length) ||
      length < 0
    )
      throw new Error("Invalid Mach-O file range");
    const bytes = Buffer.alloc(length);
    const { bytesRead } = await handle.read(bytes, 0, length, offset);
    if (bytesRead !== length) throw new Error("Truncated Mach-O image");
    return bytes;
  };
  try {
    const header = await readAt(0, 32);
    if (header.readUInt32LE(0) !== 0xfeedfacf)
      throw new Error("Expected little endian Mach-O64");
    const cpuType = header.readUInt32LE(4);
    if (cpuType !== 0x01000007 && cpuType !== 0x0100000c)
      throw new Error("Mach-O image is not x86_64 or ARM64");
    const commandCount = header.readUInt32LE(16);
    const commandBytes = header.readUInt32LE(20);
    if (commandCount > 65535 || commandBytes > 64 * 1024 * 1024)
      throw new Error("Invalid Mach-O load command table");
    const commands = await readAt(32, commandBytes);
    const sections: CodeSection[] = [];
    let imageBase: bigint | undefined;
    let cursor = 0;
    for (let commandIndex = 0; commandIndex < commandCount; commandIndex++) {
      if (cursor + 8 > commands.length)
        throw new Error("Truncated Mach-O load command");
      const command = commands.readUInt32LE(cursor);
      const size = commands.readUInt32LE(cursor + 4);
      if (size < 8 || cursor + size > commands.length)
        throw new Error("Invalid Mach-O load command size");
      if (command === 0x19) {
        if (size < 72) throw new Error("Truncated Mach-O segment command");
        const sectionCount = commands.readUInt32LE(cursor + 64);
        if (72 + sectionCount * 80 > size)
          throw new Error("Invalid Mach-O section table");
        const segmentName = commands
          .toString("ascii", cursor + 8, cursor + 24)
          .replace(/\0.*$/, "");
        if (segmentName === "__TEXT")
          imageBase = commands.readBigUInt64LE(cursor + 24);
        if (sectionCount === 0 && segmentName === "__KOMODO") {
          sections.push({
            name: ".kmdo",
            address: commands.readBigUInt64LE(cursor + 24),
            size: commands.readBigUInt64LE(cursor + 48),
            offset: commands.readBigUInt64LE(cursor + 40),
            flags: BigInt(commands.readUInt32LE(cursor + 60)),
            type: 0,
          });
        }
        for (let index = 0; index < sectionCount; index++) {
          const base = cursor + 72 + index * 80;
          const rawName = commands
            .toString("ascii", base, base + 16)
            .replace(/\0.*$/, "");
          const rawSize = commands.readBigUInt64LE(base + 40);
          const rawOffset = commands.readUInt32LE(base + 48);
          const name =
            rawName === "__text"
              ? ".text"
              : rawName === "__const"
                ? ".rodata"
                : rawName;
          sections.push({
            name,
            address: commands.readBigUInt64LE(base + 32),
            offset: BigInt(rawOffset),
            size: rawSize,
            flags: BigInt(commands.readUInt32LE(base + 64)),
            type: 0,
          });
        }
      }
      cursor += size;
    }
    if (cursor !== commands.length)
      throw new Error("Mach-O load command size mismatch");
    return makeImage(
      file,
      "Mach-O64",
      sections,
      imageBase,
      cpuType === 0x0100000c ? "aarch64" : "x86_64",
    );
  } finally {
    await handle.close();
  }
}

export async function readExecutableImage(file: string): Promise<CodeImage> {
  const handle = await open(file, "r");
  let header: Buffer;
  try {
    header = Buffer.alloc(4);
    const { bytesRead } = await handle.read(header, 0, 4, 0);
    if (bytesRead !== 4) throw new Error("Executable is too short");
  } finally {
    await handle.close();
  }
  if (header.subarray(0, 4).toString("hex") === "7f454c46") {
    const { readElfImage } = await import("./Elf");
    return readElfImage(file);
  }
  if (header.toString("ascii", 0, 2) === "MZ") return readPeImage(file);
  if (header.readUInt32LE(0) === 0xfeedfacf) return readMachOImage(file);
  throw new Error(
    "Unsupported executable format, expected ELF64, PE32+, or Mach-O64 x86_64/ARM64",
  );
}
