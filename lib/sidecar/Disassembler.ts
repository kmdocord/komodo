import MCapstone from "@alexaltea/capstone-js";
import { open } from "node:fs/promises";

interface ElfSection {
  nameOffset: number;
  type: number;
  address: bigint;
  offset: bigint;
  size: bigint;
  link: number;
  entrySize: bigint;
  name?: string;
}

export interface PhoenixBinaryReport {
  binary: string;
  format: "ELF64 x86_64" | "ELF64 aarch64";
  textAddress: string;
  textBytes: number;
  instructionCount: number;
  controlFlow: Array<{
    address: string;
    instruction: string;
    operands: string;
    symbol?: string;
  }>;
  callsByImport: Array<{ symbol: string; count: number }>;
  imports: string[];
  binaryExports: Array<{
    name: string;
    address: string;
    type: number;
    binding: "global" | "weak" | "gnu-unique";
  }>;
  stringReferences?: Array<{
    address: string;
    target: string;
    instruction: string;
    operands: string;
    bytes: string;
    context: Array<{
      address: string;
      bytes: string;
      instruction: string;
      operands: string;
    }>;
  }>;
}

export interface DisassemblyProgress {
  fraction: number;
  detail: string;
}

function uniqueBinaryExports(
  symbols: PhoenixBinaryReport["binaryExports"],
): PhoenixBinaryReport["binaryExports"] {
  const unique = new Map<
    string,
    PhoenixBinaryReport["binaryExports"][number]
  >();
  for (const symbol of symbols) {
    const key = `${symbol.name}\0${symbol.address}`;
    if (!unique.has(key)) unique.set(key, symbol);
  }
  return [...unique.values()].sort(
    (left, right) =>
      left.name.localeCompare(right.name) ||
      left.address.localeCompare(right.address),
  );
}

export async function inspectPhoenixBinary(
  filePath: string,
  options: {
    chunkBytes?: number;
    maxControlFlow?: number;
    importsOnly?: boolean;
    stringNeedles?: string[];
    maxStringReferences?: number;
    onProgress?: (progress: DisassemblyProgress) => void;
  } = {},
): Promise<PhoenixBinaryReport> {
  const handle = await open(filePath, "r");
  try {
    const readAt = async (position: bigint, size: number): Promise<Buffer> => {
      if (position < 0n || position > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new RangeError("ELF file offset is not addressable");
      }
      const data = Buffer.alloc(size);
      const { bytesRead } = await handle.read(data, 0, size, Number(position));
      if (bytesRead !== size) throw new Error("Truncated ELF file");
      return data;
    };
    const header = Buffer.alloc(64);
    const { bytesRead: headerBytes } = await handle.read(
      header,
      0,
      header.length,
      0,
    );
    if (header.subarray(0, 2).toString("ascii") === "#!") {
      throw new Error(
        "Phoenix path is a launcher script. Inspect the bin/discord-phoenix ELF file instead.",
      );
    }
    if (headerBytes !== header.length) throw new Error("Truncated ELF file");
    if (
      header.subarray(0, 4).toString("hex") !== "7f454c46" ||
      header[4] !== 2 ||
      header[5] !== 1
    ) {
      throw new Error("Expected a little endian ELF64 Phoenix executable");
    }
    const machine = header.readUInt16LE(18);
    if (machine !== 62 && machine !== 183) {
      throw new Error("Phoenix executable is not x86_64 or AArch64");
    }
    const architecture = machine === 183 ? "aarch64" : "x86_64";

    const sectionOffset = header.readBigUInt64LE(40);
    const sectionEntrySize = header.readUInt16LE(58);
    const sectionCount = header.readUInt16LE(60);
    const namesIndex = header.readUInt16LE(62);
    if (sectionEntrySize < 64 || namesIndex >= sectionCount)
      throw new Error("Invalid ELF section table");

    const sections: ElfSection[] = [];
    for (let index = 0; index < sectionCount; index++) {
      const raw = await readAt(
        sectionOffset + BigInt(index * sectionEntrySize),
        sectionEntrySize,
      );
      sections.push({
        nameOffset: raw.readUInt32LE(0),
        type: raw.readUInt32LE(4),
        address: raw.readBigUInt64LE(16),
        offset: raw.readBigUInt64LE(24),
        size: raw.readBigUInt64LE(32),
        link: raw.readUInt32LE(40),
        entrySize: raw.readBigUInt64LE(56),
      });
    }
    const namesSection = sections[namesIndex]!;
    const names = await readAt(namesSection.offset, Number(namesSection.size));
    for (const section of sections) {
      const end = names.indexOf(0, section.nameOffset);
      section.name = names.toString(
        "utf8",
        section.nameOffset,
        end < 0 ? undefined : end,
      );
    }

    const text = sections.find((section) => section.name === ".text");
    if (!text) throw new Error("ELF file has no .text section");
    const rodata = sections.find((section) => section.name === ".rodata");
    const stringTargets = new Map<bigint, string>();
    if (rodata && options.stringNeedles?.length) {
      const data = await readAt(rodata.offset, Number(rodata.size));
      for (const needle of new Set(options.stringNeedles)) {
        if (!needle) continue;
        const bytes = Buffer.from(needle);
        let cursor = 0;
        while ((cursor = data.indexOf(bytes, cursor)) >= 0) {
          stringTargets.set(rodata.address + BigInt(cursor), needle);
          cursor += bytes.length;
        }
      }
    }
    const imports: string[] = [];
    const binaryExports: PhoenixBinaryReport["binaryExports"] = [];
    const dynamicSymbolTables = new Map<number, string[]>();
    for (const symbols of sections.filter(
      (section) => section.type === 11 && section.entrySize >= 24n,
    )) {
      const strings = sections[symbols.link];
      if (!strings) continue;
      const stringTable = await readAt(strings.offset, Number(strings.size));
      const count = Number(symbols.size / symbols.entrySize);
      const symbolTable = await readAt(symbols.offset, Number(symbols.size));
      const symbolNames = new Array<string>(count).fill("");
      for (let index = 0; index < count; index++) {
        const raw = symbolTable.subarray(
          index * Number(symbols.entrySize),
          index * Number(symbols.entrySize) + 24,
        );
        const nameOffset = raw.readUInt32LE(0);
        const end = stringTable.indexOf(0, nameOffset);
        const name =
          nameOffset === 0
            ? ""
            : stringTable.toString(
                "utf8",
                nameOffset,
                end < 0 ? undefined : end,
              );
        symbolNames[index] = name;
        const kind = raw[4]! & 0x0f;
        const binding = raw[4]! >> 4;
        const sectionIndex = raw.readUInt16LE(6);
        if (nameOffset === 0 || !name) continue;
        if (sectionIndex === 0 && kind === 2) {
          if (!name.startsWith("_")) imports.push(name);
          continue;
        }
        if (
          sectionIndex !== 0 &&
          (binding === 1 || binding === 2 || binding === 10)
        ) {
          binaryExports.push({
            name,
            address: `0x${raw.readBigUInt64LE(8).toString(16)}`,
            type: kind,
            binding:
              binding === 1 ? "global" : binding === 2 ? "weak" : "gnu-unique",
          });
        }
      }
      dynamicSymbolTables.set(sections.indexOf(symbols), symbolNames);
    }

    const plt =
      sections.find((section) => section.name === ".plt.sec") ??
      sections.find((section) => section.name === ".plt");
    const pltTargets = new Map<bigint, string>();
    const gotTargets = new Map<bigint, string>();
    for (const relocations of sections.filter(
      (section) =>
        (section.name?.startsWith(".rela.plt") ||
          section.name?.startsWith(".rel.plt")) &&
        section.entrySize >= 16n,
    )) {
      const symbols = dynamicSymbolTables.get(relocations.link) ?? [];
      const count = Number(relocations.size / relocations.entrySize);
      const table = await readAt(relocations.offset, Number(relocations.size));
      for (let index = 0; index < count; index++) {
        const base = index * Number(relocations.entrySize);
        const gotAddress = table.readBigUInt64LE(base);
        const info = table.readBigUInt64LE(base + 8);
        const symbol = symbols[Number(info >> 32n)];
        if (!symbol) continue;
        gotTargets.set(gotAddress, symbol);
        if (plt) {
          const slot = plt.name === ".plt.sec" ? index : index + 1;
          pltTargets.set(plt.address + BigInt(slot * 16), symbol);
        }
      }
    }

    if (options.importsOnly) {
      return {
        binary: filePath,
        format: `ELF64 ${architecture}` as PhoenixBinaryReport["format"],
        textAddress: `0x${text.address.toString(16)}`,
        textBytes: Number(text.size),
        instructionCount: 0,
        controlFlow: [],
        callsByImport: [],
        imports: [...new Set(imports)].sort(),
        binaryExports: uniqueBinaryExports(binaryExports),
      };
    }

    const capstone = await MCapstone();
    const armConstants = capstone as unknown as {
      ARCH_ARM64: number;
      MODE_ARM: number;
    };
    if (
      architecture === "aarch64" &&
      (!Number.isInteger(armConstants.ARCH_ARM64) ||
        !Number.isInteger(armConstants.MODE_ARM))
    ) {
      throw new Error("The installed Capstone build has no AArch64 decoder");
    }
    const decoder = new capstone.Capstone(
      architecture === "aarch64" ? armConstants.ARCH_ARM64 : capstone.ARCH_X86,
      architecture === "aarch64" ? armConstants.MODE_ARM : capstone.MODE_64,
    );
    const controlFlow: PhoenixBinaryReport["controlFlow"] = [];
    const callsByImport = new Map<string, number>();
    const stringReferences: NonNullable<
      PhoenixBinaryReport["stringReferences"]
    > = [];
    let instructionCount = 0;
    let readThrough = 0n;
    let pending: Buffer<ArrayBufferLike> = Buffer.alloc(0);
    const chunkBytes = options.chunkBytes ?? 1024 * 1024;
    const maxControlFlow = options.maxControlFlow ?? 20_000;
    try {
      while (readThrough < text.size) {
        const count = Number(
          text.size - readThrough > BigInt(chunkBytes)
            ? BigInt(chunkBytes)
            : text.size - readThrough,
        );
        const next = await readAt(text.offset + readThrough, count);
        readThrough += BigInt(count);
        options.onProgress?.({
          fraction: Number(readThrough) / Number(text.size),
          detail: "disassembling Phoenix text",
        });
        const input = pending.length ? Buffer.concat([pending, next]) : next;
        const baseAddress = text.address + readThrough - BigInt(input.length);
        const instructions = decoder.disasm(input, baseAddress);
        let consumed = 0;
        for (
          let instructionIndex = 0;
          instructionIndex < instructions.length;
          instructionIndex++
        ) {
          const instruction = instructions[instructionIndex]!;
          const relative = Number(instruction.address - baseAddress);
          consumed = Math.max(consumed, relative + instruction.size);
          instructionCount++;
          if (
            stringReferences.length < (options.maxStringReferences ?? 20_000)
          ) {
            const rip = instruction.op_str.match(
              /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
            );
            if (rip) {
              const offset = BigInt(rip[2]!);
              const target =
                instruction.address +
                BigInt(instruction.size) +
                (rip[1] === "+" ? offset : -offset);
              const needle = stringTargets.get(target);
              if (needle)
                stringReferences.push({
                  address: `0x${instruction.address.toString(16)}`,
                  target: needle,
                  instruction: instruction.mnemonic,
                  operands: instruction.op_str,
                  bytes: Buffer.from(instruction.bytes).toString("hex"),
                  context: instructions
                    .slice(
                      Math.max(0, instructionIndex - 4),
                      instructionIndex + 6,
                    )
                    .map((neighbor) => ({
                      address: `0x${neighbor.address.toString(16)}`,
                      bytes: Buffer.from(neighbor.bytes).toString("hex"),
                      instruction: neighbor.mnemonic,
                      operands: neighbor.op_str,
                    })),
                });
            }
          }
          if (/^(call|j[a-z]+)$/i.test(instruction.mnemonic)) {
            const direct = instruction.op_str.match(/^0x([\da-f]+)$/i);
            const ripRelative = instruction.op_str.match(
              /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
            );
            const directTarget = direct ? BigInt(`0x${direct[1]}`) : undefined;
            const gotTarget = ripRelative
              ? instruction.address +
                BigInt(instruction.size) +
                (ripRelative[1] === "+" ? 1n : -1n) * BigInt(ripRelative[2]!)
              : undefined;
            const symbol =
              (directTarget === undefined
                ? undefined
                : pltTargets.get(directTarget)) ??
              (gotTarget === undefined ? undefined : gotTargets.get(gotTarget));
            if (symbol)
              callsByImport.set(symbol, (callsByImport.get(symbol) ?? 0) + 1);
            if (controlFlow.length < maxControlFlow) {
              controlFlow.push({
                address: `0x${instruction.address.toString(16)}`,
                instruction: instruction.mnemonic,
                operands: instruction.op_str,
                ...(symbol ? { symbol } : {}),
              });
            }
          }
        }
        if (input.length - consumed > 15) consumed = input.length - 15;
        pending = input.subarray(consumed);
      }
    } finally {
      decoder.close();
    }

    return {
      binary: filePath,
      format: `ELF64 ${architecture}` as PhoenixBinaryReport["format"],
      textAddress: `0x${text.address.toString(16)}`,
      textBytes: Number(text.size),
      instructionCount,
      controlFlow,
      callsByImport: [...callsByImport.entries()]
        .map(([symbol, count]) => ({ symbol, count }))
        .sort(
          (left, right) =>
            right.count - left.count || left.symbol.localeCompare(right.symbol),
        ),
      imports: [...new Set(imports)].sort(),
      binaryExports: uniqueBinaryExports(binaryExports),
      ...(options.stringNeedles?.length ? { stringReferences } : {}),
    };
  } finally {
    await handle.close();
  }
}
