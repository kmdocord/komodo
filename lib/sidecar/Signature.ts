import MCapstone from "@alexaltea/capstone-js";
import { open } from "node:fs/promises";
import { readElfImage, sha256File, type ElfImage } from "./Elf";
import { findPattern } from "./BinaryPatcher";
import { planTrampoline, type HookAbi, type TrampolinePlan } from "./Trampoline";

export interface GeneratedSignature {
  value: string;
  binarySha256: string;
  valueAddresses: string[];
  referenceAddress: string;
  patternAddress: string;
  hookAddress: string;
  pattern: string;
  mask: string;
  addend: number;
  instructions: Array<{ address: string; bytes: string; mnemonic: string; operands: string }>;
  abi: HookAbi;
  trampoline: {
    stolenLength: number;
    relocations: number;
    detourSize: number;
    trampolineSize: number;
  };
}

interface Reference {
  address: bigint;
  target: bigint;
  bytes: Buffer;
}

function parseHexValue(value: string): Buffer | null {
  if (!/^0x[\da-f]+$/i.test(value) || value.length % 2 !== 0) return null;
  return Buffer.from(value.slice(2), "hex");
}

async function findValueAddresses(image: ElfImage, value: string): Promise<bigint[]> {
  const rodata = image.section(".rodata");
  if (!rodata) throw new Error("Phoenix image has no .rodata section");
  const needle = parseHexValue(value) ?? Buffer.from(value, "utf8");
  if (!needle.length) throw new Error("Value must not be empty");
  const handle = await open(image.file, "r");
  try {
    const data = Buffer.alloc(Number(rodata.size));
    const { bytesRead } = await handle.read(data, 0, data.length, Number(rodata.offset));
    if (bytesRead !== data.length) throw new Error("Truncated .rodata section");
    const found: bigint[] = [];
    let position = 0;
    while ((position = data.indexOf(needle, position)) >= 0) {
      found.push(rodata.address + BigInt(position));
      position += 1;
    }
    return found;
  } finally {
    await handle.close();
  }
}

async function findReferences(image: ElfImage, targets: Set<bigint>): Promise<Reference[]> {
  const text = image.section(".text");
  if (!text) throw new Error("Phoenix image has no .text section");
  const handle = await open(image.file, "r");
  try {
    const buffer = Buffer.alloc(Number(text.size));
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, Number(text.offset));
    if (bytesRead !== buffer.length) throw new Error("Truncated .text section");
    const prefixes = [
      { bytes: Buffer.from("488d", "hex"), length: 7 },
      { bytes: Buffer.from("4c8d", "hex"), length: 7 },
      { bytes: Buffer.from("660f74", "hex"), length: 8 },
      { bytes: Buffer.from("f30f6f", "hex"), length: 8 },
    ];
    const hits: Reference[] = [];
    for (const prefix of prefixes) {
      let position = 0;
      while ((position = buffer.indexOf(prefix.bytes, position)) >= 0) {
        if (position + prefix.length <= buffer.length) {
          const modrm = buffer[position + prefix.bytes.length]!;
          if ((modrm & 0xc7) === 0x05) {
            const disp = buffer.readInt32LE(position + prefix.bytes.length + 1);
            const target = text.address + BigInt(position + prefix.length) + BigInt(disp);
            if (targets.has(target)) {
              hits.push({
                address: text.address + BigInt(position),
                target,
                bytes: buffer.subarray(position, position + prefix.length),
              });
            }
          }
        }
        position += 1;
      }
    }
    hits.sort((left, right) =>
      left.address < right.address ? -1 : left.address > right.address ? 1 : 0,
    );
    return hits;
  } finally {
    await handle.close();
  }
}

function maskInstruction(
  ins: { mnemonic: string; op_str: string; size: number; bytes: number[]; address: bigint },
  mask: Buffer,
  offset: number,
): void {
  const bytes = Buffer.from(ins.bytes);
  for (let i = 0; i < bytes.length; i++) mask[offset + i] = 0xff;
  const text = `${ins.mnemonic} ${ins.op_str}`;
  if (/^(call|jmp)\s+qword ptr \[rip\s*[+-]\s*0x/i.test(text)) {
    for (let i = bytes.length - 4; i < bytes.length; i++) mask[offset + i] = 0x00;
  } else if (
    /^(call|j[a-z]+)\s+0x/i.test(text) &&
    (bytes[0] === 0xe8 || bytes[0] === 0xe9 || bytes[0] === 0x0f)
  ) {
    for (let i = bytes.length - 4; i < bytes.length; i++) mask[offset + i] = 0x00;
  }
}

async function buildSignatureAt(
  image: ElfImage,
  reference: Reference,
  windowBytes: number,
): Promise<Omit<GeneratedSignature, "value" | "binarySha256" | "valueAddresses"> | null> {
  const capstone = await MCapstone();
  const decoder = new capstone.Capstone(capstone.ARCH_X86, capstone.MODE_64);
  try {
    const start = reference.address;
    const raw = await image.readAddress(start, Math.max(windowBytes, 64));
    const instructions = decoder.disasm(raw, start);
    let length = 0;
    const selected: typeof instructions = [];
    for (const instruction of instructions) {
      if (length + instruction.size > windowBytes) break;
      selected.push(instruction);
      length += instruction.size;
    }
    if (length < 32) return null;
    const pattern = Buffer.from(raw.subarray(0, length));
    const mask = Buffer.alloc(length, 0xff);
    let cursor = 0;
    for (const instruction of selected) {
      maskInstruction(instruction, mask, cursor);
      cursor += instruction.size;
    }
    const text = image.section(".text")!;
    const hits = await findPattern(image.file, text, pattern, mask);
    if (hits.length !== 1 || hits[0] !== start) return null;
    const trampoline: TrampolinePlan = await planTrampoline(image, start, {
      kind: "detour",
      convention: "sysv64",
    });
    return {
      referenceAddress: `0x${reference.address.toString(16)}`,
      patternAddress: `0x${start.toString(16)}`,
      hookAddress: `0x${start.toString(16)}`,
      pattern: pattern.toString("hex"),
      mask: mask.toString("hex"),
      addend: 0,
      instructions: selected.map((instruction) => ({
        address: `0x${BigInt(instruction.address).toString(16)}`,
        bytes: Buffer.from(instruction.bytes).toString("hex"),
        mnemonic: instruction.mnemonic,
        operands: instruction.op_str,
      })),
      abi: trampoline.abi,
      trampoline: {
        stolenLength: trampoline.stolenLength,
        relocations: trampoline.relocations.length,
        detourSize: trampoline.detourSize,
        trampolineSize: trampoline.trampolineSize,
      },
    };
  } finally {
    decoder.close();
  }
}

export async function generateSignature(
  binary: string,
  value: string,
  options: { windowBytes?: number } = {},
): Promise<GeneratedSignature> {
  const image = await readElfImage(binary);
  const sha256 = await sha256File(binary);
  const valueAddresses = await findValueAddresses(image, value);
  if (!valueAddresses.length) throw new Error(`Value not found in Phoenix .rodata: ${value}`);
  const references = await findReferences(image, new Set(valueAddresses));
  if (!references.length) throw new Error(`No code reference found for value: ${value}`);
  const windowBytes = options.windowBytes ?? 80;
  for (const reference of references) {
    const signature = await buildSignatureAt(image, reference, windowBytes);
    if (signature) {
      return {
        value,
        binarySha256: sha256,
        valueAddresses: valueAddresses.map((address) => `0x${address.toString(16)}`),
        ...signature,
      };
    }
  }
  throw new Error(`No unique relocatable signature found for value: ${value}`);
}

export async function valueFromMatcher(
  binary: string,
  matcher: { pattern: string; mask: string; addend?: number; section?: string },
): Promise<string | null> {
  const image = await readElfImage(binary);
  const text = image.section(matcher.section ?? ".text");
  if (!text) return null;
  const pattern = Buffer.from(matcher.pattern.replace(/\s+/g, ""), "hex");
  const mask = Buffer.from(matcher.mask.replace(/\s+/g, ""), "hex");
  if (pattern.length !== mask.length) return null;
  const hits = await findPattern(image.file, text, pattern, mask);
  if (hits.length !== 1) return null;
  const start = hits[0]! + BigInt(matcher.addend ?? 0);
  const bytes = await image.readAddress(start, 64);
  const capstone = await MCapstone();
  const decoder = new capstone.Capstone(capstone.ARCH_X86, capstone.MODE_64);
  try {
    for (const ins of decoder.disasm(bytes, start)) {
      const rip = ins.op_str.match(/\[rip\s*([+-])\s*(0x[\da-f]+)\]/i);
      if (!rip) continue;
      const target = ins.address + BigInt(ins.size) + (rip[1] === "+" ? 1n : -1n) * BigInt(rip[2]!);
      const rodata = image.section(".rodata");
      if (!rodata || target < rodata.address || target >= rodata.address + rodata.size) continue;
      const offset = Number(target - rodata.address);
      const tail = Buffer.alloc(Math.min(128, Number(rodata.size) - offset));
      const handle = await open(image.file, "r");
      try {
        await handle.read(tail, 0, tail.length, Number(rodata.offset) + offset);
      } finally {
        await handle.close();
      }
      const end = tail.findIndex((byte) => byte < 0x20 || byte > 0x7e);
      const literal = tail.toString("utf8", 0, end < 0 ? tail.length : end);
      if (literal.length >= 4) return literal;
    }
  } finally {
    decoder.close();
  }
  return null;
}
