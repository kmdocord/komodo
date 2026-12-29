import MCapstone from "@alexaltea/capstone-js";
import type { CodeImage } from "./Elf";
import type { HookAbi } from "../../kmd/abi";
export type { HookAbi } from "../../kmd/abi";

export function targetTripleForImage(
  image: Pick<CodeImage, "format" | "architecture">,
): string {
  if (image.architecture === "x86_64") {
    if (image.format === "PE32+") return "x86_64-pc-windows-msvc";
    if (image.format === "Mach-O64") return "x86_64-apple-darwin";
    return "x86_64-unknown-linux-gnu";
  }
  if (image.architecture === "x86") {
    if (image.format === "PE32+") return "i686-pc-windows-msvc";
    if (image.format === "Mach-O64") return "i386-apple-darwin";
    return "i686-unknown-linux-gnu";
  }
  if (image.architecture === "aarch64") {
    if (image.format === "PE32+") return "aarch64-pc-windows-msvc";
    if (image.format === "Mach-O64") return "arm64-apple-darwin";
    return "aarch64-unknown-linux-gnu";
  }
  throw new Error(
    `No target triple mapping for ${image.format}/${image.architecture}`,
  );
}

export function resolveCallingConvention(
  image: Pick<CodeImage, "format" | "architecture">,
  requested: string | undefined,
): string {
  let detected: string;
  if (image.architecture === "x86_64") {
    detected = image.format === "PE32+" ? "win64" : "sysv64";
  } else if (image.architecture === "x86") {
    detected = image.format === "PE32+" ? "win32" : "cdecl32";
  } else if (image.architecture === "aarch64") {
    detected = image.format === "PE32+" ? "winarm64" : "aapcs64";
  } else {
    throw new Error(
      `Automatic ABI discovery does not support ${image.architecture}`,
    );
  }

  const normalized =
    requested === "darwin64" && image.format === "Mach-O64"
      ? detected
      : requested;
  if (!normalized || normalized === "auto") return detected;
  if (normalized !== detected) {
    throw new Error(
      `Calling convention ${normalized} does not match ${targetTripleForImage(image)} which uses ${detected}`,
    );
  }
  return detected;
}

export interface TrampolineRelocation {
  offset: number;
  width: 4;
  kind:
    | "rip-relative"
    | "rel32"
    | "internal-rel32"
    | "aarch64-adr21"
    | "aarch64-adrp21"
    | "aarch64-branch26"
    | "aarch64-conditional-expand"
    | "aarch64-test-expand"
    | "aarch64-literal19";
  target: bigint;
}

export interface TrampolineInstruction {
  address: string;
  bytes: string;
  mnemonic: string;
  operands: string;
}

export interface TrampolinePlan {
  architecture: "x86_64" | "aarch64";
  hookAddress: bigint;
  stolenLength: number;
  originalBytes: Buffer;
  relocatedBytes: Buffer;
  instructions: TrampolineInstruction[];
  relocations: TrampolineRelocation[];
  abi: HookAbi;
  detourSize: number;
  trampolineSize: number;
}

export const ABSOLUTE_DETOUR_SIZE = 14;
export const AARCH64_DETOUR_SIZE = 4;
export const RELATIVE_JMP_SIZE = 5;
export const MAX_STOLEN_BYTES = 96;
export const MAX_RELOCATED_BYTES = 384;

function instructionBytes(instruction: { bytes: number[] }): Buffer {
  return Buffer.from(instruction.bytes);
}

function ripDisplacementOffset(bytes: Buffer): number | undefined {
  let cursor = 0;
  while (cursor < bytes.length) {
    const value = bytes[cursor]!;
    if (
      value === 0x66 ||
      value === 0x67 ||
      value === 0xf0 ||
      value === 0xf2 ||
      value === 0xf3 ||
      value === 0x2e ||
      value === 0x36 ||
      value === 0x3e ||
      value === 0x26 ||
      value === 0x64 ||
      value === 0x65 ||
      (value >= 0x40 && value <= 0x4f)
    ) {
      cursor++;
      continue;
    }
    if (value === 0xc5) cursor += 2;
    else if (value === 0xc4) cursor += 3;
    else if (value === 0x62) cursor += 4;
    break;
  }
  if (cursor >= bytes.length) return undefined;
  let opcode = bytes[cursor++]!;
  if (opcode === 0x0f) {
    if (cursor >= bytes.length) return undefined;
    opcode = bytes[cursor++]!;
    if (opcode === 0x38 || opcode === 0x3a) cursor++;
  }
  if (cursor >= bytes.length) return undefined;
  const modrm = bytes[cursor]!;
  if ((modrm & 0xc7) !== 0x05) return undefined;
  const displacementOffset = cursor + 1;
  return displacementOffset + 4 <= bytes.length
    ? displacementOffset
    : undefined;
}

function branchEncoding(
  bytes: Buffer,
):
  | { kind: "rel32"; displacementOffset: number }
  | { kind: "short-jmp"; condition?: number }
  | { kind: "unsupported-short" }
  | undefined {
  let cursor = 0;
  while (cursor < bytes.length) {
    const value = bytes[cursor]!;
    if (
      value === 0x66 ||
      value === 0x2e ||
      value === 0x3e ||
      value === 0xf2 ||
      value === 0xf3 ||
      (value >= 0x40 && value <= 0x4f)
    )
      cursor++;
    else break;
  }
  const opcode = bytes[cursor];
  if (opcode === 0xe8 || opcode === 0xe9) {
    return bytes.length >= cursor + 5
      ? { kind: "rel32", displacementOffset: cursor + 1 }
      : undefined;
  }
  if (
    opcode === 0x0f &&
    bytes.length >= cursor + 6 &&
    bytes[cursor + 1]! >= 0x80 &&
    bytes[cursor + 1]! <= 0x8f
  ) {
    return { kind: "rel32", displacementOffset: cursor + 2 };
  }
  if (opcode === 0xeb)
    return bytes.length === cursor + 2 ? { kind: "short-jmp" } : undefined;
  if (
    opcode !== undefined &&
    opcode >= 0x70 &&
    opcode <= 0x7f &&
    bytes.length === cursor + 2
  ) {
    return { kind: "short-jmp", condition: opcode & 0x0f };
  }
  if (opcode !== undefined && opcode >= 0xe0 && opcode <= 0xe3) {
    return { kind: "unsupported-short" };
  }
  return undefined;
}

function branchTarget(operand: string, address: bigint): bigint {
  const match = operand.match(/^0x[\da-f]+$/i);
  if (!match)
    throw new Error(
      `Cannot resolve branch target for ${operand} at 0x${address.toString(16)}`,
    );
  return BigInt(match[0]);
}

function signed32(value: bigint): number {
  const masked = BigInt.asIntN(32, value);
  if (masked < -0x80000000n || masked > 0x7fffffffn) {
    throw new RangeError(
      `Displacement ${value} does not fit in signed 32 bits`,
    );
  }
  return Number(masked);
}

export function absoluteJump(target: bigint): Buffer {
  const bytes = Buffer.alloc(ABSOLUTE_DETOUR_SIZE);
  bytes.set([0xff, 0x25, 0x00, 0x00, 0x00, 0x00], 0);
  bytes.writeBigUInt64LE(BigInt.asUintN(64, target), 6);
  return bytes;
}

export function relativeAarch64Branch(from: bigint, to: bigint): Buffer | null {
  const delta = to - from;
  if ((delta & 3n) !== 0n || delta < -(1n << 27n) || delta >= 1n << 27n)
    return null;
  const bytes = Buffer.alloc(AARCH64_DETOUR_SIZE);
  bytes.writeUInt32LE(0x14000000 | Number((delta >> 2n) & 0x03ffffffn), 0);
  return bytes;
}

function signExtend(value: bigint, width: number): bigint {
  return BigInt.asIntN(width, value);
}

function aarch64PcRelativeTarget(word: number, pc: bigint): bigint | undefined {
  const unsigned = word >>> 0;
  if ((unsigned & 0x9f000000) === 0x10000000) {
    const immediate =
      (BigInt((unsigned >>> 5) & 0x7ffff) << 2n) |
      BigInt((unsigned >>> 29) & 3);
    return pc + signExtend(immediate, 21);
  }
  if ((unsigned & 0x9f000000) === 0x90000000) {
    const immediate =
      (BigInt((unsigned >>> 5) & 0x7ffff) << 2n) |
      BigInt((unsigned >>> 29) & 3);
    return (pc & ~0xfffn) + (signExtend(immediate, 21) << 12n);
  }
  if ((unsigned & 0x7c000000) === 0x14000000)
    return pc + (signExtend(BigInt(unsigned & 0x03ffffff), 26) << 2n);
  if ((unsigned & 0xff000010) === 0x54000000)
    return pc + (signExtend(BigInt((unsigned >>> 5) & 0x7ffff), 19) << 2n);
  if ((unsigned & 0x7e000000) === 0x34000000)
    return pc + (signExtend(BigInt((unsigned >>> 5) & 0x7ffff), 19) << 2n);
  if ((unsigned & 0x7e000000) === 0x36000000)
    return pc + (signExtend(BigInt((unsigned >>> 5) & 0x3fff), 14) << 2n);
  if ((unsigned & 0x3b000000) === 0x18000000)
    return pc + (signExtend(BigInt((unsigned >>> 5) & 0x7ffff), 19) << 2n);
  return undefined;
}

function encodeAarch64Immediate(
  word: number,
  target: bigint,
  pc: bigint,
  kind: TrampolineRelocation["kind"],
): Buffer {
  const original = word >>> 0;
  let encoded = original;
  if (kind === "aarch64-adr21" || kind === "aarch64-adrp21") {
    const delta =
      kind === "aarch64-adrp21"
        ? ((target & ~0xfffn) - (pc & ~0xfffn)) >> 12n
        : target - pc;
    if (delta < -(1n << 20n) || delta >= 1n << 20n)
      throw new RangeError(
        "AArch64 address literal is out of relocation range",
      );
    const immediate = BigInt.asUintN(21, delta);
    encoded =
      (original & ~((3 << 29) | (0x7ffff << 5))) |
      (Number(immediate & 3n) << 29) |
      (Number((immediate >> 2n) & 0x7ffffn) << 5);
  } else if (kind === "aarch64-branch26") {
    const delta = target - pc;
    if ((delta & 3n) !== 0n || delta < -(1n << 27n) || delta >= 1n << 27n)
      throw new RangeError("AArch64 branch target is out of relocation range");
    encoded = (original & ~0x03ffffff) | Number((delta >> 2n) & 0x03ffffffn);
  } else if (kind === "aarch64-literal19") {
    const delta = target - pc;
    if ((delta & 3n) !== 0n || delta < -(1n << 20n) || delta >= 1n << 20n)
      throw new RangeError("AArch64 literal load is out of relocation range");
    encoded =
      (original & ~(0x7ffff << 5)) | (Number((delta >> 2n) & 0x7ffffn) << 5);
  } else {
    throw new Error(`Invalid single-instruction AArch64 relocation ${kind}`);
  }
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(encoded >>> 0);
  return bytes;
}

function expandAarch64Conditional(
  word: number,
  target: bigint,
  pc: bigint,
  kind: "aarch64-conditional-expand" | "aarch64-test-expand",
): Buffer {
  let skip: number;
  const original = word >>> 0;
  if (kind === "aarch64-conditional-expand") {
    if ((original & 0xff000010) === 0x54000000) {
      skip =
        ((original & ~((0x7ffff << 5) | 0xf)) |
          (2 << 5) |
          ((original & 0xf) ^ 1)) >>>
        0;
    } else if ((original & 0x7e000000) === 0x34000000) {
      skip = ((original ^ (1 << 24)) & ~(0x7ffff << 5)) | (2 << 5);
    } else {
      throw new Error("Expected an AArch64 conditional branch");
    }
  } else {
    if ((original & 0x7e000000) !== 0x36000000)
      throw new Error("Expected an AArch64 test-bit branch");
    skip = ((original ^ (1 << 24)) & ~(0x3fff << 5)) | (2 << 5);
  }
  const branch = relativeAarch64Branch(pc + 4n, target);
  if (!branch)
    throw new RangeError("Expanded AArch64 branch cannot reach its target");
  const result = Buffer.alloc(8);
  result.writeUInt32LE(skip >>> 0, 0);
  branch.copy(result, 4);
  return result;
}

export function relativeJump(from: bigint, to: bigint): Buffer | null {
  const delta = to - (from + 5n);
  if (delta < -0x80000000n || delta > 0x7fffffffn) return null;
  const bytes = Buffer.alloc(5);
  bytes[0] = 0xe9;
  bytes.writeInt32LE(Number(delta), 1);
  return bytes;
}

export async function planTrampoline(
  image: CodeImage,
  hookAddress: bigint,
  abi: HookAbi = {
    kind: "detour",
    convention: image.architecture === "aarch64" ? "aapcs64" : "sysv64",
  },
  minimumStolen = image.architecture === "aarch64"
    ? AARCH64_DETOUR_SIZE
    : ABSOLUTE_DETOUR_SIZE,
): Promise<TrampolinePlan> {
  const raw = await image.readAddress(hookAddress, MAX_STOLEN_BYTES);
  const capstone = await MCapstone();
  if (image.architecture === "aarch64") {
    const arm = capstone as unknown as { ARCH_ARM64: number; MODE_ARM: number };
    if (!Number.isInteger(arm.ARCH_ARM64) || !Number.isInteger(arm.MODE_ARM))
      throw new Error("The installed Capstone build has no AArch64 decoder");
    const decoder = new capstone.Capstone(arm.ARCH_ARM64, arm.MODE_ARM);
    try {
      const instructions = decoder.disasm(raw, hookAddress);
      const selected: typeof instructions = [];
      let stolenLength = 0;
      for (const instruction of instructions) {
        if (instruction.size !== 4)
          throw new Error(
            "AArch64 hook decoding returned a non-word instruction",
          );
        selected.push(instruction);
        stolenLength += instruction.size;
        if (stolenLength >= minimumStolen) break;
      }
      if (stolenLength < minimumStolen)
        throw new Error(
          `AArch64 hook at 0x${hookAddress.toString(16)} has too few whole instructions`,
        );
      const relocations: TrampolineRelocation[] = [];
      let expansionBytes = 0;
      for (const instruction of selected) {
        const bytes = instructionBytes(instruction);
        const word = bytes.readUInt32LE(0);
        const target = aarch64PcRelativeTarget(
          word,
          BigInt(instruction.address),
        );
        if (target === undefined) continue;
        let kind: TrampolineRelocation["kind"] | undefined;
        if ((word & 0x9f000000) === 0x10000000) kind = "aarch64-adr21";
        else if ((word & 0x9f000000) === 0x90000000) kind = "aarch64-adrp21";
        else if ((word & 0x7c000000) === 0x14000000) kind = "aarch64-branch26";
        else if (
          (word & 0xff000010) === 0x54000000 ||
          (word & 0x7e000000) === 0x34000000
        ) {
          kind = "aarch64-conditional-expand";
          expansionBytes += 4;
        } else if ((word & 0x7e000000) === 0x36000000) {
          kind = "aarch64-test-expand";
          expansionBytes += 4;
        } else if ((word & 0x3b000000) === 0x18000000) {
          kind = "aarch64-literal19";
        }
        if (kind) {
          relocations.push({
            offset: Number(BigInt(instruction.address) - hookAddress),
            width: 4,
            kind,
            target,
          });
        }
      }
      const relocatedBytes = Buffer.from(raw.subarray(0, stolenLength));
      return {
        architecture: "aarch64",
        hookAddress,
        stolenLength,
        originalBytes: Buffer.from(relocatedBytes),
        relocatedBytes,
        instructions: selected.map((instruction) => ({
          address: `0x${BigInt(instruction.address).toString(16)}`,
          bytes: Buffer.from(instruction.bytes).toString("hex"),
          mnemonic: instruction.mnemonic,
          operands: instruction.op_str,
        })),
        relocations,
        abi,
        detourSize: AARCH64_DETOUR_SIZE,
        trampolineSize:
          relocatedBytes.length + expansionBytes + AARCH64_DETOUR_SIZE,
      };
    } finally {
      decoder.close();
    }
  }
  const decoder = new capstone.Capstone(capstone.ARCH_X86, capstone.MODE_64);
  try {
    const instructions = decoder.disasm(raw, hookAddress);
    if (!instructions.length)
      throw new Error(
        `Cannot disassemble hook at 0x${hookAddress.toString(16)}`,
      );
    const selected: typeof instructions = [];
    let stolenLength = 0;
    for (const instruction of instructions) {
      if (instruction.size <= 0)
        throw new Error("Invalid instruction size in trampoline decode");
      if (
        stolenLength + instruction.size + RELATIVE_JMP_SIZE >
        MAX_STOLEN_BYTES
      ) {
        throw new Error(
          `Hook at 0x${hookAddress.toString(16)} has no relocatable instruction boundary`,
        );
      }
      selected.push(instruction);
      stolenLength += instruction.size;
      if (
        stolenLength >= minimumStolen &&
        (selected.length >= 2 || stolenLength >= 8)
      )
        break;
    }
    if (stolenLength < minimumStolen) {
      throw new Error(
        `Hook at 0x${hookAddress.toString(16)} has fewer than ${minimumStolen} stolen bytes`,
      );
    }
    const relocatedLengths = selected.map((instruction) => {
      const bytes = instructionBytes(instruction);
      const branch = branchEncoding(bytes);
      if (!branch || branch.kind !== "short-jmp") return bytes.length;
      return branch.condition === undefined ? 5 : 6;
    });
    const originalOffsets = new Map<bigint, number>();
    let relocatedCursor = 0;
    for (let index = 0; index < selected.length; index++) {
      originalOffsets.set(BigInt(selected[index]!.address), relocatedCursor);
      relocatedCursor += relocatedLengths[index]!;
    }
    const relocatedBytes = Buffer.alloc(relocatedCursor);
    const relocations: TrampolineRelocation[] = [];
    relocatedCursor = 0;
    for (let index = 0; index < selected.length; index++) {
      const instruction = selected[index]!;
      const bytes = instructionBytes(instruction);
      const sourceAddress = BigInt(instruction.address);
      const nextAddress = sourceAddress + BigInt(instruction.size);
      const branch = branchEncoding(bytes);
      const rip = instruction.op_str.match(/\[rip\s*([+-])\s*(0x[\da-f]+)\]/i);
      let target: bigint | undefined;
      let relocationKind: TrampolineRelocation["kind"] | undefined;
      let displacementOffset: number | undefined;
      let output = bytes;

      if (/^(?:loop(?:e|ne)?|jrcxz|jecxz)$/i.test(instruction.mnemonic))
        throw new Error(
          `Unsupported short loop branch at 0x${sourceAddress.toString(16)}`,
        );
      if (branch?.kind === "unsupported-short") {
        throw new Error(
          `Unsupported short loop branch at 0x${sourceAddress.toString(16)}`,
        );
      }
      if (branch?.kind === "short-jmp") {
        target = branchTarget(instruction.op_str, sourceAddress);
        if (branch.condition === undefined) {
          output = Buffer.from([0xe9, 0, 0, 0, 0]);
          displacementOffset = 1;
        } else {
          output = Buffer.from([0x0f, 0x80 | branch.condition, 0, 0, 0, 0]);
          displacementOffset = 2;
        }
        relocationKind = "rel32";
      } else if (
        /^(?:call|j[a-z]+)$/i.test(instruction.mnemonic) &&
        branch?.kind === "rel32"
      ) {
        target = branchTarget(instruction.op_str, sourceAddress);
        displacementOffset = branch.displacementOffset;
        relocationKind = "rel32";
      } else if (/^(?:call|j[a-z]+)$/i.test(instruction.mnemonic)) {
        throw new Error(
          `Unsupported relative branch encoding at 0x${sourceAddress.toString(16)}`,
        );
      } else if (rip) {
        const disp = BigInt(rip[2]!);
        target = nextAddress + (rip[1] === "+" ? disp : -disp);
        displacementOffset = ripDisplacementOffset(bytes);
        if (displacementOffset === undefined) {
          throw new Error(
            `Cannot locate RIP displacement at 0x${sourceAddress.toString(16)}`,
          );
        }
        relocationKind = "rip-relative";
      }

      output.copy(relocatedBytes, relocatedCursor);
      if (
        target !== undefined &&
        relocationKind &&
        displacementOffset !== undefined
      ) {
        if (
          relocationKind === "rel32" &&
          target >= hookAddress &&
          target < hookAddress + BigInt(stolenLength)
        ) {
          const targetOffset = originalOffsets.get(target);
          if (targetOffset === undefined) {
            throw new Error(
              `Branch target 0x${target.toString(16)} enters the middle of a stolen instruction`,
            );
          }
          relocationKind = "internal-rel32";
          target = BigInt(targetOffset);
        }
        relocations.push({
          offset: relocatedCursor + displacementOffset,
          width: 4,
          kind: relocationKind,
          target,
        });
      }
      relocatedCursor += output.length;
    }
    if (relocatedBytes.length > MAX_RELOCATED_BYTES) {
      throw new Error(
        `Relocated trampoline exceeds ${MAX_RELOCATED_BYTES} bytes`,
      );
    }
    return {
      architecture: "x86_64",
      hookAddress,
      stolenLength,
      originalBytes: Buffer.from(raw.subarray(0, stolenLength)),
      relocatedBytes,
      instructions: selected.map((instruction) => ({
        address: `0x${BigInt(instruction.address).toString(16)}`,
        bytes: Buffer.from(instruction.bytes).toString("hex"),
        mnemonic: instruction.mnemonic,
        operands: instruction.op_str,
      })),
      relocations,
      abi,
      detourSize: ABSOLUTE_DETOUR_SIZE,
      trampolineSize: relocatedBytes.length + RELATIVE_JMP_SIZE,
    };
  } finally {
    decoder.close();
  }
}

export function biasTrampolinePlan(
  plan: TrampolinePlan,
  bias: bigint,
): TrampolinePlan {
  return {
    ...plan,
    hookAddress: plan.hookAddress + bias,
    relocations: plan.relocations.map((relocation) => ({
      ...relocation,
      target:
        relocation.kind === "internal-rel32"
          ? relocation.target
          : relocation.target + bias,
    })),
  };
}

export function renderTrampoline(
  plan: TrampolinePlan,
  trampolineAddress: bigint,
): Buffer {
  if (plan.architecture === "aarch64") {
    const relocationByOffset = new Map(
      plan.relocations.map((relocation) => [relocation.offset, relocation]),
    );
    const parts: Buffer<ArrayBufferLike>[] = [];
    let sourceOffset = 0;
    let outputOffset = 0n;
    for (const instruction of plan.instructions) {
      const bytes = Buffer.from(instruction.bytes, "hex");
      const relocation = relocationByOffset.get(sourceOffset);
      let output: Buffer<ArrayBufferLike> = bytes;
      if (relocation) {
        const word = bytes.readUInt32LE(0);
        const pc = trampolineAddress + outputOffset;
        if (
          relocation.kind === "aarch64-conditional-expand" ||
          relocation.kind === "aarch64-test-expand"
        ) {
          output = expandAarch64Conditional(
            word,
            relocation.target,
            pc,
            relocation.kind,
          );
        } else {
          output = encodeAarch64Immediate(
            word,
            relocation.target,
            pc,
            relocation.kind,
          );
        }
      }
      parts.push(output);
      sourceOffset += bytes.length;
      outputOffset += BigInt(output.length);
    }
    const output = Buffer.concat(parts);
    const jumpBack = relativeAarch64Branch(
      trampolineAddress + BigInt(output.length),
      plan.hookAddress + BigInt(plan.stolenLength),
    );
    if (!jumpBack)
      throw new RangeError(
        "AArch64 trampoline cannot reach its original continuation",
      );
    return Buffer.concat([output, jumpBack]);
  }
  const output = Buffer.from(plan.relocatedBytes);
  for (const relocation of plan.relocations) {
    const next =
      trampolineAddress + BigInt(relocation.offset + relocation.width);
    const target =
      relocation.kind === "internal-rel32"
        ? trampolineAddress + relocation.target
        : relocation.target;
    const displacement = signed32(target - next);
    output.writeInt32LE(displacement, relocation.offset);
  }
  const jumpBack = relativeJump(
    trampolineAddress + BigInt(output.length),
    plan.hookAddress + BigInt(plan.stolenLength),
  );
  if (!jumpBack) {
    throw new RangeError(
      `Trampoline at 0x${trampolineAddress.toString(16)} cannot reach hook continuation`,
    );
  }
  return Buffer.concat([output, jumpBack]);
}

export function renderDetour(
  plan: TrampolinePlan,
  trampolineAddress: bigint,
): Buffer {
  if (plan.architecture === "aarch64") {
    const jump = relativeAarch64Branch(plan.hookAddress, trampolineAddress);
    if (!jump)
      throw new RangeError(
        "AArch64 trampoline is outside the direct branch range",
      );
    return jump;
  }
  const jump = relativeJump(plan.hookAddress, trampolineAddress);
  if (!jump) {
    throw new RangeError(
      `Hook at 0x${plan.hookAddress.toString(16)} cannot reach trampoline at 0x${trampolineAddress.toString(16)}`,
    );
  }
  const output = Buffer.alloc(plan.detourSize, 0x90);
  jump.copy(output);
  return output;
}
