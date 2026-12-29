import { createHash, randomUUID } from "node:crypto";
import { chmod, readFile, readdir, realpath, rename, rm, stat, writeFile } from "node:fs/promises";
import {
  createPatchPlan,
  discoverPhoenixHooks,
  type DiscoveryResult,
  type PatchDescriptor,
  type PatchPlan,
  type PatchProgress,
} from "./BinaryPatcher";
import {
  PT_LOAD,
  PF_R,
  PF_X,
  readElfImage,
  sha256File,
  type CodeImage,
  type ElfImage,
} from "./Elf";
import { readExecutableImage } from "./Executable";
import {
  biasTrampolinePlan,
  renderDetour,
  renderTrampoline,
  type HookAbi,
  type TrampolinePlan,
} from "./Trampoline";

export interface PhoenixPatchPlan {
  discovery: DiscoveryResult;
  plan: PatchPlan;
}

export interface AppliedPatch {
  id: string;
  hookId: number;
  address: string;
  fileOffset: number;
  trampolineAddress: string;
  detourBytes: string;
  trampolineBytes: string;
}

export interface PatchedBinaryResult {
  source: string;
  output: string;
  sourceSha256: string;
  outputSha256: string;
  trampolineBase: string;
  programHeaders?: number;
  format: CodeImage["format"];
  requiresResign: boolean;
  applied: AppliedPatch[];
}

export interface PatchVerification {
  ok: boolean;
  issues: string[];
  applied: number;
}

export interface PatchOptions {
  onProgress?: (progress: PatchProgress) => void;
  trampolineBase?: bigint;
}

function toTrampolinePlan(patch: PatchDescriptor, image: CodeImage): TrampolinePlan {
  return {
    architecture: image.architecture === "aarch64" ? "aarch64" : "x86_64",
    hookAddress: BigInt(patch.address),
    stolenLength: patch.stolenLength,
    originalBytes: Buffer.from(patch.originalBytes, "hex"),
    relocatedBytes: Buffer.from(patch.relocatedBytes, "hex"),
    instructions: patch.instructions,
    relocations: patch.relocations.map((relocation) => ({
      offset: relocation.offset,
      width: relocation.width,
      kind: relocation.kind,
      target: BigInt(relocation.target),
    })),
    abi: patch.abi as HookAbi,
    detourSize: patch.detourSize,
    trampolineSize: patch.trampolineSize,
  };
}

function alignUp(value: number, alignment: number): number {
  return Math.ceil(value / alignment) * alignment;
}

function alignUpBigInt(value: bigint, alignment: bigint): bigint {
  return ((value + alignment - 1n) / alignment) * alignment;
}

async function writePatchedFile(path: string, bytes: Buffer, sourcePath: string): Promise<void> {
  const sourceStat = await stat(sourcePath);
  const temporary = `${path}.kmdo-${process.pid}-${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, bytes, { mode: sourceStat.mode & 0o777 });
    await chmod(temporary, sourceStat.mode & 0o777);
    await rename(temporary, path);
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => undefined);
    throw error;
  }
}

function programHeaderTable(
  image: ElfImage,
  out: Buffer,
  tableOffset: number,
  tableAddress: bigint,
  tableSize: bigint,
  loadFileOffset: bigint,
  loadAddress: bigint,
  loadSize: bigint,
): void {
  const entrySize = image.programEntrySize;
  for (let index = 0; index < image.programHeaders.length; index++) {
    const header = image.programHeaders[index]!;
    const base = tableOffset + index * entrySize;
    out.writeUInt32LE(header.type, base);
    out.writeUInt32LE(header.flags, base + 4);
    const programHeader = header.type === 6;
    out.writeBigUInt64LE(programHeader ? BigInt(tableOffset) : header.offset, base + 8);
    out.writeBigUInt64LE(programHeader ? tableAddress : header.virtualAddress, base + 16);
    out.writeBigUInt64LE(programHeader ? tableAddress : header.physicalAddress, base + 24);
    out.writeBigUInt64LE(programHeader ? tableSize : header.fileSize, base + 32);
    out.writeBigUInt64LE(programHeader ? tableSize : header.memorySize, base + 40);
    out.writeBigUInt64LE(programHeader ? 8n : header.alignment, base + 48);
  }
  const extra = tableOffset + image.programHeaders.length * entrySize;
  out.writeUInt32LE(PT_LOAD, extra);
  out.writeUInt32LE(PF_R | PF_X, extra + 4);
  out.writeBigUInt64LE(loadFileOffset, extra + 8);
  out.writeBigUInt64LE(loadAddress, extra + 16);
  out.writeBigUInt64LE(loadAddress, extra + 24);
  out.writeBigUInt64LE(loadSize, extra + 32);
  out.writeBigUInt64LE(loadSize, extra + 40);
  out.writeBigUInt64LE(0x1000n, extra + 48);
}

interface RenderedPatchSet {
  bytes: Buffer;
  applied: AppliedPatch[];
  detours: Array<{ offset: number; bytes: Buffer }>;
}

function renderPatchSet(
  source: Buffer,
  plan: PatchPlan,
  image: CodeImage,
  base: bigint,
): RenderedPatchSet {
  const chunks: Buffer[] = [];
  const detours: Array<{ offset: number; bytes: Buffer }> = [];
  const applied: AppliedPatch[] = [];
  let cursor = base;
  for (const patch of plan.patches) {
    const original = Buffer.from(patch.originalBytes, "hex");
    const current = source.subarray(patch.fileOffset, patch.fileOffset + original.length);
    if (!current.equals(original)) {
      throw new Error(`Original bytes mismatch for ${patch.id} at file offset ${patch.fileOffset}`);
    }
    const trampolinePlan = toTrampolinePlan(patch, image);
    const trampoline = renderTrampoline(trampolinePlan, cursor);
    const detour = renderDetour(trampolinePlan, cursor);
    chunks.push(trampoline);
    detours.push({ offset: patch.fileOffset, bytes: detour });
    applied.push({
      id: patch.id,
      hookId: patch.hookId,
      address: patch.address,
      fileOffset: patch.fileOffset,
      trampolineAddress: `0x${cursor.toString(16)}`,
      detourBytes: detour.toString("hex"),
      trampolineBytes: trampoline.toString("hex"),
    });
    cursor += BigInt(trampoline.length);
  }
  return { bytes: Buffer.concat(chunks), applied, detours };
}

async function writePePatchedBinary(
  source: Buffer,
  image: CodeImage,
  plan: PatchPlan,
  outputPath: string,
  sourcePath: string,
): Promise<PatchedBinaryResult> {
  const peOffset = source.readUInt32LE(0x3c);
  const coff = peOffset + 4;
  const sectionCount = source.readUInt16LE(coff + 2);
  const optionalSize = source.readUInt16LE(coff + 16);
  const optional = coff + 20;
  if (source.readUInt16LE(optional) !== 0x20b || optionalSize < 112) {
    throw new Error("PE patching requires a complete PE32+ optional header");
  }
  const sectionAlignment = source.readUInt32LE(optional + 32);
  const fileAlignment = source.readUInt32LE(optional + 36);
  if (
    !sectionAlignment ||
    !fileAlignment ||
    sectionAlignment & (sectionAlignment - 1) ||
    fileAlignment & (fileAlignment - 1) ||
    sectionCount === 0xffff
  ) {
    throw new Error("PE section alignment is invalid");
  }
  const imageBase = source.readBigUInt64LE(optional + 24);
  const sectionTable = optional + optionalSize;
  const firstRaw = image.sections.reduce(
    (minimum, section) =>
      section.offset > 0n && section.offset < minimum ? section.offset : minimum,
    BigInt(source.length),
  );
  if (BigInt(sectionTable + (sectionCount + 1) * 40) > firstRaw) {
    throw new Error("PE section table has no room for Komodo's trampoline section");
  }
  let virtualEnd = 0;
  for (let index = 0; index < sectionCount; index++) {
    const header = sectionTable + index * 40;
    const virtualSize = source.readUInt32LE(header + 8);
    const virtualAddress = source.readUInt32LE(header + 12);
    const rawSize = source.readUInt32LE(header + 16);
    virtualEnd = Math.max(virtualEnd, virtualAddress + Math.max(virtualSize, rawSize));
  }
  const sectionRva = alignUp(virtualEnd, sectionAlignment);
  const rawOffset = alignUp(source.length, fileAlignment);
  const rawSize = alignUp(
    plan.patches.reduce((sum, patch) => sum + patch.trampolineSize, 0),
    fileAlignment,
  );
  const base = imageBase + BigInt(sectionRva);
  const rendered = renderPatchSet(source, plan, image, base);
  const output = Buffer.alloc(rawOffset + rawSize);
  source.copy(output);
  for (const detour of rendered.detours) detour.bytes.copy(output, detour.offset);
  rendered.bytes.copy(output, rawOffset);
  const sectionHeader = sectionTable + sectionCount * 40;
  output.write(".kmdo", sectionHeader, 8, "ascii");
  output.writeUInt32LE(rendered.bytes.length, sectionHeader + 8);
  output.writeUInt32LE(sectionRva, sectionHeader + 12);
  output.writeUInt32LE(rawSize, sectionHeader + 16);
  output.writeUInt32LE(rawOffset, sectionHeader + 20);
  output.writeUInt32LE(0, sectionHeader + 24);
  output.writeUInt32LE(0, sectionHeader + 28);
  output.writeUInt16LE(0, sectionHeader + 32);
  output.writeUInt16LE(0, sectionHeader + 34);
  output.writeUInt32LE(0x60000020, sectionHeader + 36);
  output.writeUInt16LE(sectionCount + 1, coff + 2);
  output.writeUInt32LE(source.readUInt32LE(optional + 4) + rawSize, optional + 4);
  output.writeUInt32LE(
    alignUp(sectionRva + rendered.bytes.length, sectionAlignment),
    optional + 56,
  );
  const certificateDirectory = optional + 112 + 4 * 8;
  const requiresResign =
    optionalSize >= 112 + 5 * 8 &&
    (source.readUInt32LE(certificateDirectory) !== 0 ||
      source.readUInt32LE(certificateDirectory + 4) !== 0);
  await writePatchedFile(outputPath, output, sourcePath);
  return {
    source: sourcePath,
    output: outputPath,
    sourceSha256: createHash("sha256").update(source).digest("hex"),
    outputSha256: createHash("sha256").update(output).digest("hex"),
    trampolineBase: `0x${base.toString(16)}`,
    format: image.format,
    requiresResign,
    applied: rendered.applied,
  };
}

async function writeMachOPatchedBinary(
  source: Buffer,
  image: CodeImage,
  plan: PatchPlan,
  outputPath: string,
  sourcePath: string,
): Promise<PatchedBinaryResult> {
  const commandCount = source.readUInt32LE(16);
  const commandBytes = source.readUInt32LE(20);
  const commandEnd = 32 + commandBytes;
  const firstSectionOffset = image.sections.reduce(
    (minimum, section) =>
      section.offset > 0n && section.offset < minimum ? section.offset : minimum,
    BigInt(source.length),
  );
  if (BigInt(commandEnd + 72) > firstSectionOffset) {
    throw new Error("Mach-O load commands have no room for Komodo's trampoline segment");
  }
  let virtualEnd = 0n;
  let requiresResign = false;
  let commandOffset = 32;
  for (let index = 0; index < commandCount; index++) {
    if (commandOffset + 8 > commandEnd) throw new Error("Truncated Mach-O load command table");
    const command = source.readUInt32LE(commandOffset);
    const size = source.readUInt32LE(commandOffset + 4);
    if (size < 8 || commandOffset + size > commandEnd) {
      throw new Error("Invalid Mach-O load command while preparing patch");
    }
    if (command === 0x19 && size >= 72) {
      const end =
        source.readBigUInt64LE(commandOffset + 24) + source.readBigUInt64LE(commandOffset + 32);
      if (end > virtualEnd) virtualEnd = end;
    }
    if (command === 0x1d) requiresResign = true;
    commandOffset += size;
  }
  const base = (virtualEnd + 0xfffn) & ~0xfffn;
  const rawOffset = alignUp(source.length, 0x1000);
  const trampolineSize = alignUp(
    plan.patches.reduce((sum, patch) => sum + patch.trampolineSize, 0),
    0x1000,
  );
  const rendered = renderPatchSet(source, plan, image, base);
  const output = Buffer.alloc(rawOffset + trampolineSize);
  source.copy(output);
  for (const detour of rendered.detours) detour.bytes.copy(output, detour.offset);
  rendered.bytes.copy(output, rawOffset);
  const segment = commandEnd;
  output.writeUInt32LE(0x19, segment);
  output.writeUInt32LE(72, segment + 4);
  output.write("__KOMODO", segment + 8, 16, "ascii");
  output.writeBigUInt64LE(base, segment + 24);
  output.writeBigUInt64LE(BigInt(trampolineSize), segment + 32);
  output.writeBigUInt64LE(BigInt(rawOffset), segment + 40);
  output.writeBigUInt64LE(BigInt(trampolineSize), segment + 48);
  output.writeUInt32LE(7, segment + 56);
  output.writeUInt32LE(5, segment + 60);
  output.writeUInt32LE(0, segment + 64);
  output.writeUInt32LE(0, segment + 68);
  output.writeUInt32LE(commandCount + 1, 16);
  output.writeUInt32LE(commandBytes + 72, 20);
  await writePatchedFile(outputPath, output, sourcePath);
  return {
    source: sourcePath,
    output: outputPath,
    sourceSha256: createHash("sha256").update(source).digest("hex"),
    outputSha256: createHash("sha256").update(output).digest("hex"),
    trampolineBase: `0x${base.toString(16)}`,
    format: image.format,
    requiresResign,
    applied: rendered.applied,
  };
}

export async function patchPhoenixBinary(
  binaryPath: string,
  matcherProfiles: string | string[],
  options: PatchOptions = {},
): Promise<PhoenixPatchPlan> {
  const discovery = await discoverPhoenixHooks(binaryPath, matcherProfiles, options.onProgress);
  const plan = await createPatchPlan(discovery, { binary: binaryPath });
  return { discovery, plan };
}

export async function writePatchedBinary(
  sourcePath: string,
  plan: PatchPlan,
  outputPath: string,
  options: { trampolineBase?: bigint } = {},
): Promise<PatchedBinaryResult> {
  if (!plan.ready)
    throw new Error(`Patch plan is not ready: ${plan.blockedBy ?? "unknown reason"}`);
  const source = await readFile(sourcePath);
  const sourceSha256 = createHash("sha256").update(source).digest("hex");
  if (sourceSha256 !== plan.targetSha256) {
    throw new Error(`Phoenix image does not match patch plan target sha256 ${plan.targetSha256}`);
  }
  const executable = await readExecutableImage(sourcePath);
  if (executable.format === "PE32+") {
    if (options.trampolineBase !== undefined) {
      throw new Error("PE trampoline placement is selected from the image section layout");
    }
    return writePePatchedBinary(source, executable, plan, outputPath, sourcePath);
  }
  if (executable.format === "Mach-O64") {
    if (options.trampolineBase !== undefined) {
      throw new Error("Mach-O trampoline placement is selected from the image segment layout");
    }
    return writeMachOPatchedBinary(source, executable, plan, outputPath, sourcePath);
  }
  const image = await readElfImage(sourcePath);
  const pageSize = 0x1000n;
  const loadFileOffset = BigInt(alignUp(source.length, Number(pageSize)));
  const lastLoadAddress = image.programHeaders
    .filter((header) => header.type === PT_LOAD)
    .reduce(
      (last, header) =>
        header.virtualAddress + header.memorySize > last
          ? header.virtualAddress + header.memorySize
          : last,
      0n,
    );
  const minimumLoadAddress = alignUpBigInt(lastLoadAddress, pageSize);
  const base = options.trampolineBase ?? minimumLoadAddress;
  if (base < minimumLoadAddress || base % pageSize !== loadFileOffset % pageSize) {
    throw new Error("ELF trampoline address must be page aligned after the last load segment");
  }
  const rendered = renderPatchSet(source, plan, image, base);
  const trampolines = rendered.bytes;
  const paddedTrampolines = Buffer.alloc(alignUp(trampolines.length, 0x1000));
  trampolines.copy(paddedTrampolines);
  const phdrOffset = Number(loadFileOffset) + paddedTrampolines.length;
  const phdrSize = (image.programHeaders.length + 1) * image.programEntrySize;
  const output = Buffer.alloc(phdrOffset + phdrSize);
  source.copy(output);
  for (const detour of rendered.detours) detour.bytes.copy(output, detour.offset);
  paddedTrampolines.copy(output, Number(loadFileOffset));
  const tableAddress = base + BigInt(phdrOffset) - loadFileOffset;
  const loadSize = BigInt(output.length) - loadFileOffset;
  programHeaderTable(
    image,
    output,
    phdrOffset,
    tableAddress,
    BigInt(phdrSize),
    loadFileOffset,
    base,
    loadSize,
  );
  output.writeBigUInt64LE(BigInt(phdrOffset), 32);
  output.writeUInt16LE(image.programHeaders.length + 1, 56);
  await writePatchedFile(outputPath, output, sourcePath);
  return {
    source: sourcePath,
    output: outputPath,
    sourceSha256,
    outputSha256: createHash("sha256").update(output).digest("hex"),
    trampolineBase: `0x${base.toString(16)}`,
    programHeaders: image.programHeaders.length + 1,
    format: image.format,
    requiresResign: false,
    applied: rendered.applied,
  };
}

export async function verifyPatchedBinary(
  patchedPath: string,
  plan: PatchPlan,
  result: PatchedBinaryResult,
): Promise<PatchVerification> {
  const issues: string[] = [];
  const data = await readFile(patchedPath);
  if (createHash("sha256").update(data).digest("hex") !== result.outputSha256) {
    issues.push("patched file hash differs from the write report");
  }
  const image = await readExecutableImage(patchedPath);
  if (image.format !== result.format)
    issues.push(`patched format ${image.format} differs from ${result.format}`);
  let elfTrampolineSegment: ElfImage["programHeaders"][number] | undefined;
  if (result.format === "ELF64") {
    const elf = await readElfImage(patchedPath);
    if (
      result.programHeaders !== undefined &&
      elf.programHeaders.length !== result.programHeaders
    ) {
      issues.push(
        `program header count is ${elf.programHeaders.length}, expected ${result.programHeaders}`,
      );
    }
    elfTrampolineSegment = elf.programHeaders.find(
      (header) =>
        header.type === PT_LOAD && header.virtualAddress === BigInt(result.trampolineBase),
    );
    if (!elfTrampolineSegment) issues.push("trampoline PT_LOAD segment is missing");
  }
  for (const patch of result.applied) {
    const detour = Buffer.from(patch.detourBytes, "hex");
    const actualDetour = data.subarray(patch.fileOffset, patch.fileOffset + detour.length);
    if (!actualDetour.equals(detour)) issues.push(`detour mismatch for ${patch.id}`);
    const trampoline = Buffer.from(patch.trampolineBytes, "hex");
    try {
      const offset = elfTrampolineSegment
        ? Number(
            elfTrampolineSegment.offset +
              (BigInt(patch.trampolineAddress) - elfTrampolineSegment.virtualAddress),
          )
        : image.addressToOffset(BigInt(patch.trampolineAddress), trampoline.length);
      const actualTrampoline = data.subarray(offset, offset + trampoline.length);
      if (!actualTrampoline.equals(trampoline)) issues.push(`trampoline mismatch for ${patch.id}`);
    } catch {
      issues.push(`trampoline address is not mapped for ${patch.id}`);
    }
  }
  const descriptor = plan.patches.find((patch) => patch.id === result.applied[0]?.id);
  if (descriptor) {
    const original = Buffer.from(descriptor.originalBytes, "hex");
    const stillOriginal = data.subarray(
      descriptor.fileOffset,
      descriptor.fileOffset + original.length,
    );
    if (stillOriginal.equals(original)) issues.push("first detour was not applied");
  }
  return { ok: issues.length === 0, issues, applied: result.applied.length };
}

const PTRACE_PEEKDATA = 2;
const PTRACE_POKEDATA = 5;
const PTRACE_CONT = 7;
const PTRACE_GETREGS = 12;
const PTRACE_SETREGS = 13;
const PTRACE_ATTACH = 16;
const PTRACE_DETACH = 17;
const __WALL = 0x40000000;
const LINUX_X64_REGS = {
  r10: 7,
  r9: 8,
  r8: 9,
  rax: 10,
  rdx: 12,
  rsi: 13,
  rdi: 14,
  rip: 16,
} as const;

export interface LivePatchResult {
  pid: number;
  loadBias: string;
  trampolineBase: string;
  applied: AppliedPatch[];
}

async function findLoadBias(pid: number, image: ElfImage, sourcePath: string): Promise<bigint> {
  const maps = await readFile(`/proc/${pid}/maps`, "utf8");
  const firstLoad = image.programHeaders.find((header) => header.type === PT_LOAD);
  if (!firstLoad) throw new Error("Phoenix image has no PT_LOAD segment");
  const resolvedSource = await realpath(sourcePath);
  const pageSize = 0x1000n;
  const mappedOffset = (firstLoad.offset / pageSize) * pageSize;
  const mappedVirtualAddress = (firstLoad.virtualAddress / pageSize) * pageSize;
  for (const line of maps.split("\n")) {
    const match = line.match(/^([0-9a-f]+)-[0-9a-f]+\s+\S+\s+([0-9a-f]+)\s+\S+\s+\d+\s+(.+)$/i);
    if (!match) continue;
    const mappedPath = match[3]!.replace(/\s+\(deleted\)$/, "").trim();
    if (mappedPath === resolvedSource && BigInt(`0x${match[2]!}`) === mappedOffset) {
      const start = BigInt(`0x${match[1]!}`);
      return start - mappedVirtualAddress;
    }
  }
  throw new Error(`Could not locate ${resolvedSource} in /proc/${pid}/maps`);
}

interface PtraceSymbols {
  __errno_location(): bigint;
  ptrace(request: number, pid: number, address: bigint, data: bigint): bigint;
  waitpid(pid: number, status: bigint, options: number): number;
}

interface BunFfiModule {
  FFIType: { i32: unknown; i64: unknown; ptr: unknown };
  dlopen(
    library: string,
    definitions: Record<string, { args: unknown[]; returns: unknown }>,
  ): { symbols: PtraceSymbols };
  ptr(value: Buffer): bigint;
  read: { i32(value: bigint): number };
}

async function ptraceLibc() {
  let loaded: unknown;
  try {
    const ffiModule = "bun:ffi";
    loaded = await import(ffiModule);
  } catch {
    throw new Error("Linux live patching needs a runtime with native FFI support");
  }
  const ffi = loaded as BunFfiModule;
  const libc = ffi.dlopen("libc.so.6", {
    __errno_location: { args: [], returns: ffi.FFIType.ptr },
    ptrace: {
      args: [ffi.FFIType.i32, ffi.FFIType.i32, ffi.FFIType.ptr, ffi.FFIType.ptr],
      returns: ffi.FFIType.i64,
    },
    waitpid: {
      args: [ffi.FFIType.i32, ffi.FFIType.ptr, ffi.FFIType.i32],
      returns: ffi.FFIType.i32,
    },
  });
  const errno = () => ffi.read.i32(libc.symbols.__errno_location());
  return {
    ...libc.symbols,
    ptr: ffi.ptr,
    errno,
  };
}

type PtraceHost = Awaited<ReturnType<typeof ptraceLibc>>;

function ptraceReadBytes(host: PtraceHost, pid: number, address: bigint, length: number): Buffer {
  const start = address & ~7n;
  const end = address + BigInt(length);
  const output = Buffer.alloc(length);
  for (let wordAddress = start; wordAddress < end; wordAddress += 8n) {
    const word = host.ptrace(PTRACE_PEEKDATA, pid, wordAddress, 0n);
    if (word === -1n && host.errno() !== 0) {
      throw new Error(`PTRACE_PEEKDATA failed at 0x${wordAddress.toString(16)}`);
    }
    const bytes = Buffer.alloc(8);
    bytes.writeBigUInt64LE(BigInt.asUintN(64, word));
    for (let index = 0; index < 8; index++) {
      const current = wordAddress + BigInt(index);
      if (current >= address && current < end) output[Number(current - address)] = bytes[index]!;
    }
  }
  return output;
}

function ptraceWriteBytes(host: PtraceHost, pid: number, address: bigint, bytes: Buffer): void {
  const start = address & ~7n;
  const end = address + BigInt(bytes.length);
  for (let wordAddress = start; wordAddress < end; wordAddress += 8n) {
    const current = host.ptrace(PTRACE_PEEKDATA, pid, wordAddress, 0n);
    if (current === -1n && host.errno() !== 0) {
      throw new Error(`PTRACE_PEEKDATA failed at 0x${wordAddress.toString(16)}`);
    }
    const word = Buffer.alloc(8);
    word.writeBigUInt64LE(BigInt.asUintN(64, current));
    for (let index = 0; index < 8; index++) {
      const target = wordAddress + BigInt(index);
      if (target < address || target >= end) continue;
      word[index] = bytes[Number(target - address)]!;
    }
    const result = host.ptrace(PTRACE_POKEDATA, pid, wordAddress, word.readBigUInt64LE());
    if (result !== 0n) throw new Error(`PTRACE_POKEDATA failed at 0x${wordAddress.toString(16)}`);
  }
}

function registerValue(registers: Buffer, name: keyof typeof LINUX_X64_REGS): bigint {
  return registers.readBigUInt64LE(LINUX_X64_REGS[name] * 8);
}

function setRegister(registers: Buffer, name: keyof typeof LINUX_X64_REGS, value: bigint): void {
  registers.writeBigUInt64LE(BigInt.asUintN(64, value), LINUX_X64_REGS[name] * 8);
}

function remoteSyscall(
  host: PtraceHost,
  pid: number,
  number: bigint,
  args: readonly [bigint, bigint, bigint, bigint, bigint, bigint],
): bigint {
  const originalRegisters = Buffer.alloc(27 * 8);
  if (host.ptrace(PTRACE_GETREGS, pid, 0n, host.ptr(originalRegisters)) !== 0n) {
    throw new Error(`PTRACE_GETREGS failed (${errnoName(host.errno())})`);
  }
  const rip = registerValue(originalRegisters, "rip");
  const originalCode = ptraceReadBytes(host, pid, rip, 3);
  let codePatched = false;
  let registersChanged = false;
  try {
    ptraceWriteBytes(host, pid, rip, Buffer.from([0x0f, 0x05, 0xcc]));
    codePatched = true;
    const syscallRegisters = Buffer.from(originalRegisters);
    setRegister(syscallRegisters, "rax", number);
    setRegister(syscallRegisters, "rdi", args[0]);
    setRegister(syscallRegisters, "rsi", args[1]);
    setRegister(syscallRegisters, "rdx", args[2]);
    setRegister(syscallRegisters, "r10", args[3]);
    setRegister(syscallRegisters, "r8", args[4]);
    setRegister(syscallRegisters, "r9", args[5]);
    setRegister(syscallRegisters, "rip", rip);
    if (host.ptrace(PTRACE_SETREGS, pid, 0n, host.ptr(syscallRegisters)) !== 0n) {
      throw new Error(`PTRACE_SETREGS failed (${errnoName(host.errno())})`);
    }
    registersChanged = true;
    if (host.ptrace(PTRACE_CONT, pid, 0n, 0n) !== 0n) {
      throw new Error(`PTRACE_CONT failed (${errnoName(host.errno())})`);
    }
    const status = Buffer.alloc(4);
    if (
      host.waitpid(pid, host.ptr(status), __WALL) !== pid ||
      (status.readUInt32LE(0) & 0xff) !== 0x7f ||
      ((status.readUInt32LE(0) >>> 8) & 0xff) !== 5
    ) {
      throw new Error("Remote Phoenix syscall did not stop at its trap");
    }
    const resultRegisters = Buffer.alloc(27 * 8);
    if (host.ptrace(PTRACE_GETREGS, pid, 0n, host.ptr(resultRegisters)) !== 0n) {
      throw new Error(`PTRACE_GETREGS failed (${errnoName(host.errno())})`);
    }
    const result = BigInt.asIntN(64, registerValue(resultRegisters, "rax"));
    if (result < 0n && result >= -4095n) {
      throw new Error(`Remote syscall ${number} failed (${errnoName(Number(-result))})`);
    }
    return result;
  } finally {
    if (codePatched) ptraceWriteBytes(host, pid, rip, originalCode);
    if (
      registersChanged &&
      host.ptrace(PTRACE_SETREGS, pid, 0n, host.ptr(originalRegisters)) !== 0n
    ) {
      throw new Error(`Could not restore Phoenix registers (${errnoName(host.errno())})`);
    }
  }
}

function errnoName(code: number): string {
  return code < 0 ? `errno ${-code}` : `returned ${code}`;
}

export async function applyLivePatch(
  pid: number,
  sourcePath: string,
  plan: PatchPlan,
  options: { trampolineBase?: bigint; loadBias?: bigint } = {},
): Promise<LivePatchResult> {
  if (!plan.ready)
    throw new Error(`Patch plan is not ready: ${plan.blockedBy ?? "unknown reason"}`);
  if (process.platform !== "linux") throw new Error("Live patching requires Linux ptrace");
  if (process.arch !== "x64") throw new Error("Live patching requires an x86_64 Komodo process");
  if (!plan.patches.length) throw new Error("Patch plan contains no Phoenix hooks");
  if ((await sha256File(sourcePath)) !== plan.targetSha256) {
    throw new Error(`Phoenix image does not match patch plan target sha256 ${plan.targetSha256}`);
  }
  const image = await readElfImage(sourcePath);
  const loadBias = options.loadBias ?? (await findLoadBias(pid, image, sourcePath));
  const host = await ptraceLibc();
  const threads = (await readdir(`/proc/${pid}/task`))
    .map((value) => Number(value))
    .filter((value) => Number.isSafeInteger(value) && value > 0)
    .sort((left, right) => left - right);
  if (!threads.includes(pid)) throw new Error(`Phoenix process ${pid} has no leader thread`);
  const attached: number[] = [];
  const waitForStop = (thread: number) => {
    const status = Buffer.alloc(4);
    if (host.waitpid(thread, host.ptr(status), __WALL) !== thread) {
      throw new Error(`waitpid failed for thread ${thread} (${errnoName(host.errno())})`);
    }
    if ((status.readInt32LE(0) & 0xff) !== 0x7f) {
      throw new Error(`Phoenix thread ${thread} exited while attaching`);
    }
  };
  try {
    for (const thread of threads) {
      if (host.ptrace(PTRACE_ATTACH, thread, 0n, 0n) !== 0n) {
        throw new Error(`PTRACE_ATTACH failed for thread ${thread} (${errnoName(host.errno())})`);
      }
      attached.push(thread);
      waitForStop(thread);
    }

    for (const patch of plan.patches) {
      const expected = Buffer.from(patch.originalBytes, "hex");
      const address = loadBias + BigInt(patch.address);
      if (!ptraceReadBytes(host, pid, address, expected.length).equals(expected)) {
        throw new Error(`Live Phoenix bytes differ from the inspected image at ${patch.id}`);
      }
    }

    const trampolineSize = alignUp(
      plan.patches.reduce((total, patch) => total + patch.trampolineSize, 0),
      0x1000,
    );
    const fitsRelocations = (candidate: bigint) => {
      let cursor = 0n;
      for (const patch of plan.patches) {
        for (const relocation of patch.relocations) {
          const next = candidate + cursor + BigInt(relocation.offset + relocation.width);
          const target =
            relocation.kind === "internal-rel32"
              ? candidate + cursor + BigInt(relocation.target)
              : loadBias + BigInt(relocation.target);
          const displacement = target - next;
          if (displacement < -0x80000000n || displacement > 0x7fffffffn) return false;
        }
        cursor += BigInt(patch.trampolineSize);
      }
      return true;
    };
    const unmap = (address: bigint) =>
      remoteSyscall(host, pid, 11n, [address, BigInt(trampolineSize), 0n, 0n, 0n, 0n]);
    let base = 0n;
    if (options.trampolineBase) {
      base = remoteSyscall(host, pid, 9n, [
        options.trampolineBase,
        BigInt(trampolineSize),
        3n,
        0x100022n,
        -1n,
        0n,
      ]);
      if (base !== options.trampolineBase) {
        unmap(base);
        throw new Error("Phoenix did not allocate the requested remote trampoline address");
      }
      if (!fitsRelocations(base)) {
        unmap(base);
        throw new Error("Requested trampoline address is outside rel32 relocation range");
      }
    } else {
      const imageEnd = image.programHeaders.reduce(
        (end, header) =>
          header.type === PT_LOAD && header.virtualAddress + header.memorySize > end
            ? header.virtualAddress + header.memorySize
            : end,
        0n,
      );
      const hints = [loadBias + imageEnd + 0x10000n];
      for (const patch of plan.patches) {
        const address = loadBias + BigInt(patch.address);
        hints.push(address + 0x1000000n, address - 0x1000000n);
      }
      for (const hint of hints) {
        if (hint <= 0n) continue;
        const candidate = remoteSyscall(host, pid, 9n, [
          hint,
          BigInt(trampolineSize),
          3n,
          0x22n,
          -1n,
          0n,
        ]);
        if (fitsRelocations(candidate)) {
          base = candidate;
          break;
        }
        unmap(candidate);
      }
      if (!base) throw new Error("Could not allocate trampoline memory within rel32 range");
    }
    const applied: AppliedPatch[] = [];
    let cursor = 0n;
    const pendingDetours: Array<{
      patch: PatchDescriptor;
      address: bigint;
      detour: Buffer;
    }> = [];
    try {
      for (const patch of plan.patches) {
        const trampolinePlan = biasTrampolinePlan(toTrampolinePlan(patch, image), loadBias);
        const destination = base + cursor;
        const trampoline = renderTrampoline(trampolinePlan, destination);
        const detour = renderDetour(trampolinePlan, destination);
        ptraceWriteBytes(host, pid, destination, trampoline);
        pendingDetours.push({
          patch,
          address: loadBias + BigInt(patch.address),
          detour,
        });
        applied.push({
          id: patch.id,
          hookId: patch.hookId,
          address: patch.address,
          fileOffset: patch.fileOffset,
          trampolineAddress: `0x${destination.toString(16)}`,
          detourBytes: detour.toString("hex"),
          trampolineBytes: trampoline.toString("hex"),
        });
        cursor += BigInt(patch.trampolineSize);
      }
      remoteSyscall(host, pid, 10n, [base, BigInt(trampolineSize), 5n, 0n, 0n, 0n]);
    } catch (error) {
      try {
        unmap(base);
      } catch {
        // preserve the failure
      }
      throw error;
    }
    const writtenDetours: Array<{ address: bigint; original: Buffer }> = [];
    try {
      for (const item of pendingDetours) {
        const original = Buffer.from(item.patch.originalBytes, "hex");
        writtenDetours.push({ address: item.address, original });
        ptraceWriteBytes(host, pid, item.address, item.detour);
      }
    } catch (error) {
      let rollbackFailed = false;
      for (const item of writtenDetours.reverse()) {
        try {
          ptraceWriteBytes(host, pid, item.address, item.original);
        } catch {
          rollbackFailed = true;
        }
      }
      if (!rollbackFailed) unmap(base);
      if (rollbackFailed) {
        throw new Error(
          `Live patch failed and rollback could not restore every detour: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      throw error;
    }
    return {
      pid,
      loadBias: `0x${loadBias.toString(16)}`,
      trampolineBase: `0x${base.toString(16)}`,
      applied,
    };
  } finally {
    for (const thread of attached.reverse()) {
      const detached = host.ptrace(PTRACE_DETACH, thread, 0n, 0n);
      if (detached !== 0n) {
        console.warn(`kmdo: PTRACE_DETACH failed for ${thread} (${errnoName(host.errno())})`);
      }
    }
  }
}

export { discoverPhoenixHooks, createPatchPlan } from "./BinaryPatcher";
export type {
  DiscoveryResult,
  Matcher,
  MatcherProfile,
  MatcherVariant,
  PatchProgress,
} from "./BinaryPatcher";
