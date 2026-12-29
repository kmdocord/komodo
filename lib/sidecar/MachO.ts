import { open } from "node:fs/promises";

interface MachOSection {
  address: bigint;
  size: bigint;
  flags: number;
  indirectIndex: number;
  stubSize: number;
}

interface MachOSymbolTable {
  symbolOffset: number;
  symbolCount: number;
  stringOffset: number;
  stringSize: number;
}

interface MachODynamicSymbols {
  indirectOffset: number;
  indirectCount: number;
}

const LC_SYMTAB = 0x2;
const LC_DYSYMTAB = 0xb;
const LC_SEGMENT_64 = 0x19;
const S_NON_LAZY_SYMBOL_POINTERS = 0x6;
const S_LAZY_SYMBOL_POINTERS = 0x7;
const S_SYMBOL_STUBS = 0x8;
const S_LAZY_DYLIB_SYMBOL_POINTERS = 0x10;
const INDIRECT_SYMBOL_LOCAL = 0x80000000;
const INDIRECT_SYMBOL_ABS = 0x40000000;

export async function machOImportedCallTargets(file: string): Promise<Map<bigint, string>> {
  const handle = await open(file, "r");
  const readAt = async (offset: number, length: number): Promise<Buffer> => {
    if (
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      !Number.isSafeInteger(length) ||
      length < 0
    ) {
      throw new Error("Invalid Mach-O symbol table range");
    }
    const data = Buffer.alloc(length);
    const { bytesRead } = await handle.read(data, 0, length, offset);
    if (bytesRead !== length) throw new Error("Truncated Mach-O symbol data");
    return data;
  };

  try {
    const header = await readAt(0, 32);
    if (header.readUInt32LE(0) !== 0xfeedfacf || header.readUInt32LE(4) !== 0x01000007) {
      throw new Error("Expected a little endian Mach-O64 x86_64 image");
    }
    const commandCount = header.readUInt32LE(16);
    const commandBytes = header.readUInt32LE(20);
    if (commandCount > 65535 || commandBytes > 64 * 1024 * 1024) {
      throw new Error("Invalid Mach-O load command table");
    }
    const commands = await readAt(32, commandBytes);
    const sections: MachOSection[] = [];
    let symbols: MachOSymbolTable | undefined;
    let dynamicSymbols: MachODynamicSymbols | undefined;
    let cursor = 0;
    for (let index = 0; index < commandCount; index++) {
      if (cursor + 8 > commands.length) throw new Error("Truncated Mach-O load command");
      const command = commands.readUInt32LE(cursor);
      const size = commands.readUInt32LE(cursor + 4);
      if (size < 8 || cursor + size > commands.length) {
        throw new Error("Invalid Mach-O load command size");
      }
      if (command === LC_SYMTAB) {
        if (size < 24) throw new Error("Truncated Mach-O symbol table command");
        symbols = {
          symbolOffset: commands.readUInt32LE(cursor + 8),
          symbolCount: commands.readUInt32LE(cursor + 12),
          stringOffset: commands.readUInt32LE(cursor + 16),
          stringSize: commands.readUInt32LE(cursor + 20),
        };
      } else if (command === LC_DYSYMTAB) {
        if (size < 80) throw new Error("Truncated Mach-O dynamic symbol command");
        dynamicSymbols = {
          indirectOffset: commands.readUInt32LE(cursor + 56),
          indirectCount: commands.readUInt32LE(cursor + 60),
        };
      } else if (command === LC_SEGMENT_64) {
        if (size < 72) throw new Error("Truncated Mach-O segment command");
        const sectionCount = commands.readUInt32LE(cursor + 64);
        if (72 + sectionCount * 80 > size) throw new Error("Invalid Mach-O section table");
        for (let sectionIndex = 0; sectionIndex < sectionCount; sectionIndex++) {
          const base = cursor + 72 + sectionIndex * 80;
          sections.push({
            address: commands.readBigUInt64LE(base + 32),
            size: commands.readBigUInt64LE(base + 40),
            flags: commands.readUInt32LE(base + 64),
            indirectIndex: commands.readUInt32LE(base + 68),
            stubSize: commands.readUInt32LE(base + 72),
          });
        }
      }
      cursor += size;
    }
    if (cursor !== commands.length) throw new Error("Mach-O load command size mismatch");
    if (!symbols || !dynamicSymbols) return new Map();
    if (symbols.symbolCount > 20_000_000 || dynamicSymbols.indirectCount > 20_000_000) {
      throw new Error("Mach-O symbol table exceeds scan limits");
    }

    const symbolBytes = await readAt(symbols.symbolOffset, symbols.symbolCount * 16);
    const stringBytes = await readAt(symbols.stringOffset, symbols.stringSize);
    const indirectBytes = await readAt(
      dynamicSymbols.indirectOffset,
      dynamicSymbols.indirectCount * 4,
    );
    const symbolNames = new Array<string>(symbols.symbolCount).fill("");
    for (let index = 0; index < symbols.symbolCount; index++) {
      const stringIndex = symbolBytes.readUInt32LE(index * 16);
      if (stringIndex >= stringBytes.length) continue;
      const end = stringBytes.indexOf(0, stringIndex);
      const rawName = stringBytes.toString("utf8", stringIndex, end < 0 ? undefined : end);
      symbolNames[index] = rawName.startsWith("_") ? rawName.slice(1) : rawName;
    }

    const targets = new Map<bigint, string>();
    for (const section of sections) {
      const sectionType = section.flags & 0xff;
      const isStub = sectionType === S_SYMBOL_STUBS;
      const isPointer =
        sectionType === S_NON_LAZY_SYMBOL_POINTERS ||
        sectionType === S_LAZY_SYMBOL_POINTERS ||
        sectionType === S_LAZY_DYLIB_SYMBOL_POINTERS;
      if (!isStub && !isPointer) continue;
      const slotSize = isStub ? section.stubSize : 8;
      if (slotSize <= 0 || section.size % BigInt(slotSize) !== 0n) continue;
      const slotCount = Number(section.size / BigInt(slotSize));
      for (let slot = 0; slot < slotCount; slot++) {
        const indirectIndex = section.indirectIndex + slot;
        if (indirectIndex >= dynamicSymbols.indirectCount) break;
        const symbolIndex = indirectBytes.readUInt32LE(indirectIndex * 4);
        if (symbolIndex & (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
        const name = symbolNames[symbolIndex];
        if (name) targets.set(section.address + BigInt(slot * slotSize), name);
      }
    }
    return targets;
  } finally {
    await handle.close();
  }
}
