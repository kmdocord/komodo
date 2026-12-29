import { open } from "node:fs/promises";

interface PeSectionRange {
  virtualAddress: number;
  rawOffset: number;
  rawSize: number;
}

interface PeDirectories {
  importRva: number;
  importSize: number;
  delayImportRva: number;
  delayImportSize: number;
}

const ORDINAL_FLAG_64 = 0x8000000000000000n;
const MAX_DIRECTORY_ENTRIES = 1_000_000;

export async function peImportedCallTargets(file: string): Promise<Map<bigint, string>> {
  const handle = await open(file, "r");
  const readAt = async (offset: number, length: number): Promise<Buffer> => {
    if (
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      !Number.isSafeInteger(length) ||
      length < 0
    ) {
      throw new Error("Invalid PE import table range");
    }
    const data = Buffer.alloc(length);
    const { bytesRead } = await handle.read(data, 0, length, offset);
    if (bytesRead !== length) throw new Error("Truncated PE import table");
    return data;
  };

  try {
    const dos = await readAt(0, 64);
    if (dos.toString("ascii", 0, 2) !== "MZ") throw new Error("Invalid PE DOS header");
    const peOffset = dos.readUInt32LE(0x3c);
    const coff = await readAt(peOffset, 24);
    if (coff.toString("hex", 0, 4) !== "50450000" || coff.readUInt16LE(4) !== 0x8664) {
      throw new Error("Expected a PE32+ x86_64 image");
    }
    const sectionCount = coff.readUInt16LE(6);
    const optionalSize = coff.readUInt16LE(20);
    if (sectionCount > 4096 || optionalSize < 224) throw new Error("Invalid PE optional header");
    const optionalOffset = peOffset + 24;
    const optional = await readAt(optionalOffset, optionalSize);
    if (optional.readUInt16LE(0) !== 0x20b) throw new Error("Expected a PE32+ image");
    const imageBase = optional.readBigUInt64LE(24);
    const sizeOfHeaders = optional.readUInt32LE(60);
    const directoryCount = optional.readUInt32LE(108);
    const importDirectory = directoryCount > 1 ? 112 + 8 : -1;
    const delayDirectory = directoryCount > 13 ? 112 + 13 * 8 : -1;
    const directories: PeDirectories = {
      importRva: importDirectory >= 0 ? optional.readUInt32LE(importDirectory) : 0,
      importSize: importDirectory >= 0 ? optional.readUInt32LE(importDirectory + 4) : 0,
      delayImportRva: delayDirectory >= 0 ? optional.readUInt32LE(delayDirectory) : 0,
      delayImportSize: delayDirectory >= 0 ? optional.readUInt32LE(delayDirectory + 4) : 0,
    };

    const sectionTableOffset = optionalOffset + optionalSize;
    const sections: PeSectionRange[] = [];
    for (let index = 0; index < sectionCount; index++) {
      const raw = await readAt(sectionTableOffset + index * 40, 40);
      sections.push({
        virtualAddress: raw.readUInt32LE(12),
        rawSize: raw.readUInt32LE(16),
        rawOffset: raw.readUInt32LE(20),
      });
    }
    const rvaToOffset = (rva: number, length: number): number => {
      if (rva < sizeOfHeaders && rva + length <= sizeOfHeaders) return rva;
      const section = sections.find(
        (item) => rva >= item.virtualAddress && rva + length <= item.virtualAddress + item.rawSize,
      );
      if (!section) throw new Error(`PE RVA 0x${rva.toString(16)} is not file-backed`);
      return section.rawOffset + (rva - section.virtualAddress);
    };
    const readRva = async (rva: number, length: number): Promise<Buffer> =>
      readAt(rvaToOffset(rva, length), length);
    const readCString = async (rva: number): Promise<string> => {
      const bytes: number[] = [];
      for (let index = 0; index < 4096; index++) {
        const byte = (await readRva(rva + index, 1))[0]!;
        if (byte === 0) return Buffer.from(bytes).toString("utf8");
        bytes.push(byte);
      }
      throw new Error("PE import name is missing a terminator");
    };

    const targets = new Map<bigint, string>();
    const parseDescriptorTable = async (
      tableRva: number,
      tableSize: number,
      delayed: boolean,
    ): Promise<void> => {
      if (!tableRva || !tableSize) return;
      const descriptorSize = delayed ? 32 : 20;
      const descriptorLimit = Math.min(
        Math.floor(tableSize / descriptorSize),
        MAX_DIRECTORY_ENTRIES,
      );
      for (let descriptorIndex = 0; descriptorIndex < descriptorLimit; descriptorIndex++) {
        const descriptor = await readRva(
          tableRva + descriptorIndex * descriptorSize,
          descriptorSize,
        );
        if (descriptor.every((byte) => byte === 0)) break;
        const attributesOrLookup = descriptor.readUInt32LE(0);
        const delayUsesRvas = (attributesOrLookup & 1) !== 0;
        const delayField = (value: number): number =>
          delayed && !delayUsesRvas ? Number(BigInt(value) - imageBase) : value;
        const nameRva = delayed
          ? delayField(descriptor.readUInt32LE(4))
          : descriptor.readUInt32LE(12);
        const lookupRva = delayed
          ? delayField(descriptor.readUInt32LE(16))
          : attributesOrLookup || descriptor.readUInt32LE(16);
        const addressTableRva = delayed
          ? delayField(descriptor.readUInt32LE(12))
          : descriptor.readUInt32LE(16);
        if (!nameRva || !addressTableRva) continue;
        const moduleName = await readCString(nameRva);
        if (!lookupRva) continue;
        for (let index = 0; index < MAX_DIRECTORY_ENTRIES; index++) {
          const thunkRva = lookupRva + index * 8;
          const thunk = (await readRva(thunkRva, 8)).readBigUInt64LE(0);
          if (thunk === 0n) break;
          let name: string;
          if ((thunk & ORDINAL_FLAG_64) !== 0n) {
            name = `ordinal_${Number(thunk & 0xffffn)}`;
          } else {
            const hintNameRva = Number(thunk & 0xffffffffn);
            const hintName = await readRva(hintNameRva, 2);
            name = await readCString(hintNameRva + hintName.length);
          }
          const iatAddress = imageBase + BigInt(addressTableRva + index * 8);
          targets.set(iatAddress, `${moduleName}!${name}`);
        }
      }
    };

    await parseDescriptorTable(directories.importRva, directories.importSize, false);
    await parseDescriptorTable(directories.delayImportRva, directories.delayImportSize, true);
    return targets;
  } finally {
    await handle.close();
  }
}
