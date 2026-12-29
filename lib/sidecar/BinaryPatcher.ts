import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { open, readFile } from "node:fs/promises";
import { basename } from "node:path";
import path from "node:path";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import {
  readElfImage,
  sha256File,
  type CodeImage,
  type ElfImage,
  type ElfSection,
} from "./Elf";
import { readExecutableImage } from "./Executable";
import { machOImportedCallTargets } from "./MachO";
import { peImportedCallTargets } from "./PE";
import {
  ABSOLUTE_DETOUR_SIZE,
  AARCH64_DETOUR_SIZE,
  MAX_STOLEN_BYTES,
  planTrampoline,
  resolveCallingConvention,
  targetTripleForImage,
  type HookAbi,
  type TrampolineRelocation,
} from "./Trampoline";
import { type MatcherHook, type MatcherPredicate } from "./MatcherLanguage";
import { containingFunctionStart } from "./FunctionBounds";
import { loadMatcherModule } from "./KmdModules";
import MCapstone from "@alexaltea/capstone-js";
import { arm64AddressReferenceSites, arm64ReferencesAddress } from "./Arm64";
import { discoverPhoenixHostPatches } from "../android/src/native/host.js";

export interface Matcher {
  id: string;
  api: string;
  label: string;
  section: string;
  pattern?: string;
  mask?: string;
  addend?: number;
  minimumBytes?: number;
  status: "ready" | "unresolved";
  select?: "unique" | "all";
  abi?: HookAbi;
  uses?: MatcherPredicate[];
  hook?: MatcherHook;
  symbol?: string;
  variants?: Partial<Record<"ELF64" | "PE32+" | "Mach-O64", MatcherVariant>>;
}

export interface MatcherVariant {
  section?: string;
  pattern: string;
  mask: string;
  addend?: number;
  minimumBytes?: number;
  abi?: HookAbi;
}

export interface MatcherProfile {
  format: "komodo-phoenix-matchers";
  version: number;
  architecture: "x86_64" | "aarch64";
  target: "discord-phoenix-rust-gpui";
  api: string;
  image?: string;
  contextApis?: string[];
  matchers: Matcher[];
}

export interface DiscoveredHook {
  id: string;
  api: string;
  label: string;
  binarySymbol?: string;
  patternAddress: string;
  address: string;
  hookId: number;
  bytes: number;
  minimumBytes?: number;
  abi?: HookAbi;
  uses?: MatcherPredicate[];
  hook?: MatcherHook;
  queryOnly?: boolean;
}

export interface DiscoveryResult {
  binary: string;
  sha256: string;
  matcherSetSha256: string;
  format: string;
  architecture: string;
  targetTriple: string;
  textAddress: string;
  matches: DiscoveredHook[];
  unresolved: string[];
  errors: string[];
}

export interface PatchRelocation {
  offset: number;
  width: 4;
  kind: TrampolineRelocation["kind"];
  target: string;
}

export interface PatchDescriptor {
  id: string;
  api: string;
  label: string;
  binarySymbol?: string;
  hookId: number;
  address: string;
  fileOffset: number;
  originalBytes: string;
  relocatedBytes: string;
  stolenLength: number;
  detourSize: number;
  trampolineSize: number;
  relocations: PatchRelocation[];
  instructions: Array<{
    address: string;
    bytes: string;
    mnemonic: string;
    operands: string;
  }>;
  abi: HookAbi;
  uses?: MatcherPredicate[];
  hook?: MatcherHook;
  verified: boolean;
}

export interface PatchPlan {
  format: "komodo-phoenix-patch-plan";
  version: 3;
  targetSha256: string;
  matcherSetSha256: string;
  architecture: string;
  targetTriple: string;
  ready: boolean;
  matches: DiscoveredHook[];
  patches: PatchDescriptor[];
  unresolved: string[];
  errors: string[];
  blockedBy: string | null;
  requiresNativeTrampolines: boolean;
  trampolineBytesTotal: number;
}

export interface PatchProgress {
  fraction: number;
  detail: string;
  elapsedSeconds?: number;
  etaSeconds?: number;
}

export function stableHookId(id: string): number {
  return createHash("sha256").update(id).digest().readUInt32LE(0) || 1;
}

function bytesOf(pattern: string): Buffer {
  const compact = pattern.replace(/\s+/g, "");
  if (!compact || compact.length % 2 || !/^(?:[\da-fA-F]{2})+$/.test(compact))
    throw new Error("Matcher pattern must contain complete hex bytes");
  return Buffer.from(compact, "hex");
}

function longestFixedRun(
  pattern: Buffer,
  mask: Buffer,
): { bytes: Buffer; offset: number; length: number } {
  let bestOffset = 0;
  let bestLength = 0;
  let currentOffset = 0;
  let currentLength = 0;
  for (let index = 0; index < mask.length; index++) {
    if (mask[index] === 0xff) {
      if (currentLength === 0) currentOffset = index;
      currentLength++;
      if (currentLength > bestLength) {
        bestLength = currentLength;
        bestOffset = currentOffset;
      }
    } else currentLength = 0;
  }
  if (bestLength < 4)
    throw new Error("Matcher mask needs at least 4 fixed consecutive bytes");
  return {
    bytes: pattern.subarray(bestOffset, bestOffset + bestLength),
    offset: bestOffset,
    length: bestLength,
  };
}

export async function findPattern(
  file: string,
  section: { name: string; address: bigint; offset: bigint; size: bigint },
  pattern: Buffer,
  mask: Buffer,
  onProgress?: (fraction: number) => void,
): Promise<bigint[]> {
  if (pattern.length !== mask.length || pattern.length === 0)
    throw new Error("Matcher pattern and mask lengths differ");
  const fixedRun = longestFixedRun(pattern, mask);
  const handle = await open(file, "r");
  const found: bigint[] = [];
  const chunkSize = 1024 * 1024;
  const overlap = pattern.length - 1;
  let consumed = 0n;
  let tail = Buffer.alloc(0);
  try {
    while (consumed < section.size) {
      const count = Number(
        section.size - consumed > BigInt(chunkSize)
          ? BigInt(chunkSize)
          : section.size - consumed,
      );
      const chunk = Buffer.alloc(count);
      const read = await handle.read(
        chunk,
        0,
        count,
        Number(section.offset + consumed),
      );
      if (read.bytesRead !== count)
        throw new Error(`Truncated section ${section.name}`);
      const bytes = tail.length ? Buffer.concat([tail, chunk]) : chunk;
      const base = consumed - BigInt(tail.length);
      let searchFrom = 0;
      while (searchFrom <= bytes.length - fixedRun.length) {
        const index = bytes.indexOf(fixedRun.bytes, searchFrom);
        if (index < 0) break;
        const candidate = index - fixedRun.offset;
        if (candidate >= 0 && candidate + pattern.length <= bytes.length) {
          let equal = true;
          for (let i = 0; i < pattern.length; i++) {
            if (
              (bytes[candidate + i]! & mask[i]!) !==
              (pattern[i]! & mask[i]!)
            ) {
              equal = false;
              break;
            }
          }
          if (equal) found.push(section.address + base + BigInt(candidate));
        }
        searchFrom = index + 1;
      }
      const keep = Math.min(overlap, bytes.length);
      tail = bytes.subarray(bytes.length - keep);
      consumed += BigInt(count);
      onProgress?.(Number(consumed) / Number(section.size));
    }
    return found;
  } finally {
    await handle.close();
  }
}

const exportedFunctionCache = new Map<string, Promise<Map<string, bigint>>>();

async function exportedFunctionSymbols(
  image: CodeImage,
): Promise<Map<string, bigint>> {
  if (image.format !== "ELF64")
    throw new Error("export symbol matchers currently require an ELF image");
  let cached = exportedFunctionCache.get(image.file);
  if (cached) return cached;
  cached = (async () => {
    const elf = await readElfImage(image.file);
    const table = elf.sections.find((section) => section.name === ".dynsym");
    if (!table) throw new Error("ELF image has no dynamic symbol table");
    const strings = elf.sections[table.link];
    if (!strings)
      throw new Error("ELF dynamic symbol table has no string table");
    const readSection = async (section: ElfSection): Promise<Buffer> => {
      if (section.size > BigInt(Number.MAX_SAFE_INTEGER))
        throw new RangeError(
          `ELF section ${section.name} is too large to scan`,
        );
      const handle = await open(image.file, "r");
      try {
        const data = Buffer.alloc(Number(section.size));
        const { bytesRead } = await handle.read(
          data,
          0,
          data.length,
          Number(section.offset),
        );
        if (bytesRead !== data.length)
          throw new Error(`Truncated ELF section ${section.name}`);
        return data;
      } finally {
        await handle.close();
      }
    };
    const entries = await readSection(table);
    const names = await readSection(strings);
    const entrySize = Number(table.entrySize || 24n);
    if (entrySize < 24)
      throw new Error("ELF dynamic symbol entries are too short");
    const result = new Map<string, bigint>();
    for (let offset = 0; offset + 24 <= entries.length; offset += entrySize) {
      const nameOffset = entries.readUInt32LE(offset);
      const info = entries[offset + 4]!;
      const sectionIndex = entries.readUInt16LE(offset + 6);
      const address = entries.readBigUInt64LE(offset + 8);
      const kind = info & 0x0f;
      const binding = info >>> 4;
      if (
        !nameOffset ||
        !sectionIndex ||
        kind !== 2 ||
        binding < 1 ||
        address === 0n
      ) {
        continue;
      }
      const end = names.indexOf(0, nameOffset);
      const name = names.toString(
        "utf8",
        nameOffset,
        end < 0 ? undefined : end,
      );
      if (name && !result.has(name)) result.set(name, address);
    }
    return result;
  })();
  exportedFunctionCache.set(image.file, cached);
  void cached.catch(() => exportedFunctionCache.delete(image.file));
  return cached;
}

async function fileOffsetToAddress(
  image: CodeImage,
  fileOffset: number,
): Promise<bigint> {
  if (image.format !== "ELF64")
    throw new Error("file offset resolution requires an ELF image");
  const elf = await readElfImage(image.file);
  const offset = BigInt(fileOffset);
  const load = elf.programHeaders.find(
    (header) =>
      header.type === 1 &&
      offset >= header.offset &&
      offset < header.offset + header.fileSize,
  );
  if (!load)
    throw new Error(
      `file offset 0x${offset.toString(16)} is outside loadable ELF segments`,
    );
  return load.virtualAddress + offset - load.offset;
}

interface DecodedQueryInstruction {
  address: bigint;
  size: number;
  mnemonic: string;
  operands: string;
}

function createDecoder(
  image: CodeImage,
  capstone: Awaited<ReturnType<typeof MCapstone>>,
) {
  const backend =
    process.env.KMDO_CAPSTONE_BACKEND ??
    path.resolve(
      ".kmdo",
      "capstone-backend",
      process.platform === "win32" ? "kmdo-capstone.exe" : "kmdo-capstone",
    );
  if (existsSync(backend)) {
    return {
      disasm(bytes: Buffer, address: bigint) {
        const result = spawnSync(
          backend,
          [image.architecture, `0x${address.toString(16)}`],
          {
            input: bytes.toString("hex").replace(/(..)/g, "$1 "),
            encoding: "utf8",
            maxBuffer: 16 * 1024 * 1024,
          },
        );
        if (result.error || result.status !== 0)
          throw (
            result.error ??
            new Error(`Capstone backend exited with ${result.status}`)
          );
        return result.stdout
          .trimEnd()
          .split("\n")
          .filter(Boolean)
          .map((line) => {
            const [rawAddress, rawSize, mnemonic, ...operands] =
              line.split("\t");
            const instructionAddress = BigInt(`0x${rawAddress ?? "0"}`);
            const size = Number(rawSize);
            const offset = Number(instructionAddress - address);
            return {
              address: instructionAddress,
              size,
              mnemonic: mnemonic ?? "",
              op_str: operands.join("\t"),
              bytes: [...bytes.subarray(offset, offset + size)],
            };
          });
      },
      close() {},
    };
  }
  if (image.architecture === "aarch64") {
    const arm = capstone as unknown as { ARCH_ARM64: number; MODE_ARM: number };
    if (!Number.isInteger(arm.ARCH_ARM64) || !Number.isInteger(arm.MODE_ARM))
      throw new Error("The installed Capstone build has no AArch64 decoder");
    return new capstone.Capstone(arm.ARCH_ARM64, arm.MODE_ARM);
  }
  return new capstone.Capstone(capstone.ARCH_X86, capstone.MODE_64);
}

function isCallMnemonic(mnemonic: string): boolean {
  return mnemonic === "bl" || mnemonic === "blr" || mnemonic.startsWith("call");
}

function matcherPredicates(matcher: Matcher): MatcherPredicate[] {
  const predicates = [...(matcher.uses ?? [])];
  const callArgument =
    matcher.hook?.selector === "call_with" ? matcher.hook.args.arg : undefined;
  if (
    typeof callArgument === "string" &&
    !predicates.some(
      (predicate) =>
        predicate.name === "references_string" &&
        predicate.args.value === callArgument,
    )
  ) {
    predicates.push({
      name: "references_string",
      args: { value: callArgument },
    });
  }
  return predicates;
}

function queryWindowMatches(
  instructions: readonly DecodedQueryInstruction[],
  matcher: Matcher,
  stringTargets: ReadonlyMap<string, ReadonlySet<bigint>>,
  architecture: CodeImage["architecture"],
): boolean {
  const uses = matcherPredicates(matcher);
  for (const predicate of uses) {
    if (
      predicate.name === "near_match" ||
      predicate.name === "lea_xref" ||
      predicate.name === "function_start"
    )
      continue;
    if (predicate.name === "constant") {
      const value = predicate.args.value ?? predicate.args.value_hint;
      const numeric = typeof value === "number" ? value : Number(value);
      const token = `0x${Math.trunc(numeric).toString(16)}`;
      if (
        !Number.isFinite(numeric) ||
        !instructions.some((item) =>
          item.operands.toLowerCase().includes(token),
        )
      )
        return false;
      continue;
    }
    if (predicate.name === "buffer_near_stack") {
      const offset = predicate.args.offset_hint;
      const numeric = typeof offset === "number" ? offset : Number(offset);
      if (
        offset === undefined ||
        !instructions.some((item) => {
          const x64 = item.operands.match(
            architecture === "aarch64"
              ? /\[sp,\s*#(0x[\da-f]+|\d+)\]/i
              : /\[rsp(?:\s*\+\s*(0x[\da-f]+|\d+))?\]/i,
          );
          const arm = item.operands.match(/\[sp,\s*#(0x[\da-f]+|\d+)\]/i);
          const match = architecture === "aarch64" ? arm : x64;
          return match !== null && Number(match[1] ?? 0) === numeric;
        })
      )
        return false;
      continue;
    }
    if (predicate.name === "calls_nearby_function") {
      if (!instructions.some((item) => isCallMnemonic(item.mnemonic)))
        return false;
      continue;
    }
    if (predicate.name === "instruction") {
      const mnemonic = String(
        predicate.args.mnemonic ?? predicate.args.value ?? "",
      );
      const operand = String(predicate.args.operands ?? "");
      if (
        !instructions.some(
          (item) =>
            item.mnemonic === mnemonic &&
            (!operand || item.operands.includes(operand)),
        )
      )
        return false;
      continue;
    }
    if (predicate.name === "rip_relative_memory") {
      const found = instructions.some((item) =>
        architecture === "aarch64"
          ? /^(?:adr|adrp|ldr)$/i.test(item.mnemonic)
          : item.operands.includes("[rip"),
      );
      if (!found) return false;
      continue;
    }
    if (
      predicate.name === "contains_string" ||
      predicate.name === "references_string"
    ) {
      const value = String(predicate.args.value ?? "");
      const targets = stringTargets.get(value);
      if (!targets?.size) return false;
      if (predicate.name === "contains_string") continue;
      const references =
        architecture === "aarch64"
          ? [...targets].some((target) =>
              arm64ReferencesAddress(instructions, target),
            )
          : instructions.some((item) => {
              const operand = item.operands.match(
                /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
              );
              if (!operand) return false;
              const displacement = BigInt(operand[2]!);
              const target =
                item.address +
                BigInt(item.size) +
                (operand[1] === "+" ? displacement : -displacement);
              return targets.has(target);
            });
      if (!references) return false;
      continue;
    }
    return false;
  }
  return true;
}

async function findSemanticCandidates(
  image: CodeImage,
  section: CodeImage["sections"][number],
  matcher: Matcher,
  onProgress?: (fraction: number) => void,
): Promise<bigint[]> {
  const capstone = await MCapstone();
  const decoder = createDecoder(image, capstone);
  const candidates = new Set<bigint>();
  const window: DecodedQueryInstruction[] = [];
  const stringTargets = new Map<string, ReadonlySet<bigint>>();
  const chunkSize = 1024 * 1024;
  let offset = 0;
  let emittedThrough = section.address;
  try {
    for (const predicate of matcherPredicates(matcher)) {
      if (
        predicate.name !== "contains_string" &&
        predicate.name !== "references_string"
      )
        continue;
      const value = String(predicate.args.value ?? "");
      if (!value || stringTargets.has(value)) continue;
      const targets = new Set<bigint>();
      const stringSections = image.sections.filter((item) =>
        [".rodata", ".rdata", ".cstring", "__cstring"].includes(item.name),
      );
      const encoded = Buffer.from(value);
      for (const stringSection of stringSections) {
        const size = Number(stringSection.size);
        if (!Number.isSafeInteger(size)) continue;
        const overlap = Math.max(0, encoded.length - 1);
        let stringOffset = 0;
        while (stringOffset < size) {
          const count = Math.min(chunkSize, size - stringOffset);
          const data = await image.readAddress(
            stringSection.address + BigInt(stringOffset),
            count,
          );
          let cursor = -1;
          while ((cursor = data.indexOf(encoded, cursor + 1)) >= 0)
            targets.add(stringSection.address + BigInt(stringOffset + cursor));
          if (stringOffset + count >= size) break;
          stringOffset += Math.max(1, count - overlap);
        }
      }
      stringTargets.set(value, targets);
    }
    const semanticUses = matcherPredicates(matcher);
    if (
      image.architecture === "x86_64" &&
      semanticUses.length > 0 &&
      semanticUses.every(
        (predicate) =>
          predicate.name === "references_string" ||
          predicate.name === "function_start",
      )
    ) {
      const targetAddresses = new Set<bigint>();
      for (const predicate of semanticUses) {
        if (predicate.name !== "references_string") continue;
        for (const target of stringTargets.get(
          String(predicate.args.value ?? ""),
        ) ?? [])
          targetAddresses.add(target);
      }
      const size = Number(section.size);
      if (!Number.isSafeInteger(size))
        throw new Error("Code section is too large to scan safely");
      const bytes = await image.readAddress(section.address, size);
      const targetNumbers = new Map(
        [...targetAddresses].map((target) => [Number(target), target]),
      );
      const sectionAddress = Number(section.address);
      for (
        let displacementOffset = 0;
        displacementOffset + 4 <= bytes.length;
        displacementOffset++
      ) {
        const referenced =
          sectionAddress +
          displacementOffset +
          4 +
          bytes.readInt32LE(displacementOffset);
        if (!targetNumbers.has(referenced)) continue;
        for (
          let instructionSize = 6;
          instructionSize <= 15;
          instructionSize++
        ) {
          const candidateOffset = displacementOffset - (instructionSize - 4);
          if (candidateOffset < 0 || candidateOffset + 15 > bytes.length)
            continue;
          const candidate = section.address + BigInt(candidateOffset);
          const decoded = decoder.disasm(
            bytes.subarray(candidateOffset, candidateOffset + 15),
            candidate,
          )[0];
          if (!decoded || BigInt(decoded.address) !== candidate) continue;
          if (decoded.size !== instructionSize) continue;
          const operand = decoded.op_str.match(
            /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
          );
          if (!operand) continue;
          const delta = BigInt(operand[2]!);
          const actualTarget =
            candidate +
            BigInt(decoded.size) +
            (operand[1] === "+" ? delta : -delta);
          if (actualTarget === targetNumbers.get(referenced))
            candidates.add(candidate);
        }
      }
      return [...candidates].sort((left, right) =>
        left < right ? -1 : left > right ? 1 : 0,
      );
    }
    while (offset < Number(section.size)) {
      const count = Math.min(chunkSize, Number(section.size) - offset);
      const startAddress = section.address + BigInt(offset);
      const bytes = await image.readAddress(startAddress, count);
      const decoded = decoder.disasm(bytes, startAddress);
      for (const instruction of decoded) {
        const address = BigInt(instruction.address);
        if (address < emittedThrough || instruction.size <= 0) continue;
        const item: DecodedQueryInstruction = {
          address,
          size: instruction.size,
          mnemonic: instruction.mnemonic,
          operands: instruction.op_str,
        };
        window.push(item);
        if (window.length > 64) window.shift();
        emittedThrough = address + BigInt(instruction.size);
        if (
          !queryWindowMatches(
            window,
            matcher,
            stringTargets,
            image.architecture,
          )
        )
          continue;
        if (
          matcher.hook?.selector === "call_with" &&
          !isCallMnemonic(item.mnemonic)
        )
          continue;
        const expectedFlag = matcher.hook?.args.flag;
        if (expectedFlag !== undefined) {
          const flag =
            typeof expectedFlag === "number"
              ? expectedFlag
              : Number(expectedFlag);
          const token = `0x${Math.trunc(flag).toString(16)}`;
          if (
            !window.some((part) => part.operands.toLowerCase().includes(token))
          )
            continue;
        }
        candidates.add(item.address);
      }
      const last = decoded.at(-1);
      const nextOffset = last
        ? Number(BigInt(last.address) - section.address)
        : offset + count;
      offset = nextOffset > offset ? nextOffset : offset + count;
      onProgress?.(Math.min(1, offset / Number(section.size)));
    }
  } finally {
    decoder.close();
  }
  return [...candidates].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
}

async function filterLeaXrefs(
  image: CodeImage,
  candidates: readonly bigint[],
  target: bigint,
  within: number,
): Promise<bigint[]> {
  const capstone = await MCapstone();
  const decoder = createDecoder(image, capstone);
  const result: bigint[] = [];
  try {
    for (const candidate of candidates) {
      const section = image.sections.find(
        (item) =>
          candidate >= item.address && candidate < item.address + item.size,
      );
      if (!section) continue;
      const remaining = section.address + section.size - candidate;
      const byteCount = Number(
        remaining < BigInt(within + 15) ? remaining : BigInt(within + 15),
      );
      if (byteCount <= 0) continue;
      const instructions = decoder.disasm(
        await image.readAddress(candidate, byteCount),
        candidate,
      );
      if (image.architecture === "aarch64") {
        const found = arm64ReferencesAddress(
          instructions.map((instruction) => ({
            mnemonic: instruction.mnemonic,
            operands: instruction.op_str,
          })),
          target,
        );
        if (found) result.push(candidate);
        continue;
      }
      const found = instructions.some((instruction) => {
        if (instruction.mnemonic.toLowerCase() !== "lea") return false;
        const displacement = instruction.op_str.match(
          /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
        );
        if (!displacement) return false;
        const source = BigInt(instruction.address);
        if (source - candidate > BigInt(within)) return false;
        const delta = BigInt(displacement[2]!);
        const address =
          source +
          BigInt(instruction.size) +
          (displacement[1] === "+" ? delta : -delta);
        return address === target;
      });
      if (found) result.push(candidate);
    }
  } finally {
    decoder.close();
  }
  return result;
}

async function scanLeaXrefs(
  image: CodeImage,
  target: bigint,
): Promise<bigint[]> {
  const section = image.section(".text");
  if (!section)
    throw new Error("LEA cross-reference scan needs a .text section");
  const capstone = await MCapstone();
  const decoder = createDecoder(image, capstone);
  const references = new Set<bigint>();
  const chunkSize = 1024 * 1024;
  let offset = 0;
  let emittedThrough = section.address;
  try {
    while (offset < Number(section.size)) {
      const count = Math.min(chunkSize, Number(section.size) - offset);
      const start = section.address + BigInt(offset);
      const decoded = decoder.disasm(
        await image.readAddress(start, count),
        start,
      );
      for (const instruction of decoded) {
        const address = BigInt(instruction.address);
        if (address < emittedThrough || instruction.size <= 0) continue;
        emittedThrough = address + BigInt(instruction.size);
        if (image.architecture === "aarch64") continue;
        if (instruction.mnemonic.toLowerCase() !== "lea") continue;
        const displacement = instruction.op_str.match(
          /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
        );
        if (!displacement) continue;
        const delta = BigInt(displacement[2]!);
        const destination =
          address +
          BigInt(instruction.size) +
          (displacement[1] === "+" ? delta : -delta);
        if (destination === target) references.add(address);
      }
      if (image.architecture === "aarch64") {
        const sites = arm64AddressReferenceSites(
          decoded.map((instruction) => ({
            mnemonic: instruction.mnemonic,
            operands: instruction.op_str,
          })),
          target,
        );
        for (const site of sites) {
          const instruction = decoded[site];
          if (instruction) references.add(BigInt(instruction.address));
        }
      }
      const last = decoded.at(-1);
      const nextOffset = last
        ? Number(BigInt(last.address) - section.address)
        : offset + count;
      offset = nextOffset > offset ? nextOffset : offset + count;
    }
  } finally {
    decoder.close();
  }
  return [...references].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
}

export async function discoverPhoenixHooks(
  binary: string,
  profilePaths: string | string[],
  onProgress?: (progress: PatchProgress) => void,
): Promise<DiscoveryResult> {
  const reportProgress = onProgress;
  const paths = Array.isArray(profilePaths) ? profilePaths : [profilePaths];
  const loadedProfiles = await Promise.all(
    paths.map(async (profilePath) => {
      const source = await readFile(profilePath);
      return {
        source,
        profile: (profilePath.endsWith(".kmd")
          ? await loadMatcherModule(profilePath)
          : JSON.parse(source.toString("utf8"))) as MatcherProfile,
      };
    }),
  );
  loadedProfiles.sort((left, right) =>
    left.profile.api.localeCompare(right.profile.api),
  );
  const image = await readExecutableImage(binary);
  const selectedProfiles = loadedProfiles.filter(
    (loaded) =>
      loaded.profile.architecture === image.architecture &&
      (!loaded.profile.image || loaded.profile.image === basename(binary)),
  );
  if (!selectedProfiles.length)
    throw new Error(
      `No ${image.architecture} API matcher profiles are installed for ${binary}`,
    );
  const matcherSetHash = createHash("sha256");
  for (const loaded of selectedProfiles) {
    matcherSetHash.update(loaded.profile.api);
    matcherSetHash.update("\0");
    matcherSetHash.update(loaded.source);
    matcherSetHash.update("\0");
  }
  const matcherSetSha256 = matcherSetHash.digest("hex");
  const profiles = selectedProfiles.map((loaded) => loaded.profile);
  for (const profile of profiles) {
    if (
      profile.format !== "komodo-phoenix-matchers" ||
      profile.version !== 1 ||
      profile.target !== "discord-phoenix-rust-gpui" ||
      !profile.api
    ) {
      throw new Error("Unsupported or unscoped Phoenix matcher profile");
    }
    for (const matcher of profile.matchers)
      if (matcher.api !== profile.api)
        throw new Error(
          `Matcher ${matcher.id} escapes API profile ${profile.api}`,
        );
  }
  const text = image.section(".text");
  if (!text) throw new Error("Phoenix image has no .text section");
  const digest = await sha256File(binary, (fraction) =>
    reportProgress?.({
      fraction: 0.25 * fraction,
      detail: "hashing Phoenix image",
    }),
  );
  const result: DiscoveryResult = {
    binary,
    sha256: digest,
    matcherSetSha256,
    format: image.format,
    architecture: image.architecture,
    targetTriple: targetTripleForImage(image),
    textAddress: `0x${text.address.toString(16)}`,
    matches: [],
    unresolved: [],
    errors: [],
  };
  const flatMatchers = profiles
    .flatMap((profile) => profile.matchers)
    .sort((a, b) => a.id.localeCompare(b.id));
  const byApiAndId = new Map(
    flatMatchers.map(
      (matcher) => [`${matcher.api}\0${matcher.id}`, matcher] as const,
    ),
  );
  const pending = [...flatMatchers];
  const ordered: Matcher[] = [];
  const orderedIds = new Set<string>();
  while (pending.length) {
    const readyIndex = pending.findIndex((matcher) =>
      (matcher.uses ?? []).every((predicate) => {
        if (
          predicate.name !== "near_match" &&
          predicate.name !== "lea_xref" &&
          predicate.name !== "function_start"
        )
          return true;
        const api = String(predicate.args.api ?? "");
        const id = String(predicate.args.matcher ?? "");
        return orderedIds.has(`${api}\0${id}`);
      }),
    );
    const [next] = pending.splice(readyIndex < 0 ? 0 : readyIndex, 1);
    if (next) {
      ordered.push(next);
      orderedIds.add(`${next.api}\0${next.id}`);
    }
  }
  const matchers = ordered;
  const ids = new Set<string>();
  const numericIds = new Map<number, string>();
  for (let index = 0; index < matchers.length; index++) {
    const matcher = matchers[index]!;
    if (ids.has(matcher.id))
      throw new Error(`Duplicate Phoenix matcher id ${matcher.id}`);
    ids.add(matcher.id);
    const hookId = stableHookId(matcher.id);
    const conflictingId = numericIds.get(hookId);
    if (conflictingId && conflictingId !== matcher.id)
      throw new Error(
        `Native hook id collision between ${conflictingId} and ${matcher.id}`,
      );
    numericIds.set(hookId, matcher.id);
    if (matcher.status !== "ready") {
      result.unresolved.push(matcher.id);
      reportProgress?.({
        fraction: 0.25 + (0.75 * (index + 1)) / Math.max(1, matchers.length),
        detail: `pending ${matcher.id}`,
      });
      continue;
    }
    try {
      const variant = matcher.variants?.[image.format];
      const section = image.section(variant?.section ?? matcher.section);
      if (!section) throw new Error(`section ${matcher.section} is absent`);
      const patternSource = variant?.pattern ?? matcher.pattern;
      const maskSource = variant?.mask ?? matcher.mask;
      if (image.format !== "ELF64" && !variant && patternSource)
        throw new Error(`no ${image.format} matcher variant is defined`);
      if (Boolean(patternSource) !== Boolean(maskSource))
        throw new Error("pattern and mask must be defined together");
      const pattern = patternSource ? bytesOf(patternSource) : Buffer.alloc(0);
      const mask = maskSource ? bytesOf(maskSource) : Buffer.alloc(0);
      if (pattern.length !== mask.length)
        throw new Error("pattern and mask lengths differ");
      if (!pattern.length && !matcher.uses?.length && !matcher.symbol)
        throw new Error("rule needs a fingerprint or semantic uses predicates");
      const addend = variant?.addend ?? matcher.addend ?? 0;
      if (
        !Number.isSafeInteger(addend) ||
        addend < 0 ||
        (pattern.length > 0 && addend >= pattern.length)
      )
        throw new Error(`addend ${addend} is outside the matcher pattern`);
      const xrefOnly =
        !pattern.length &&
        Boolean(matcher.uses?.length) &&
        matcher.uses?.every((predicate) => predicate.name === "lea_xref");
      let hits: bigint[];
      const experimentGate = matcher.uses?.find(
        (predicate) => predicate.name === "phoenix_experiment_gate",
      );
      if (experimentGate) {
        if (image.architecture !== "aarch64" || image.format !== "ELF64")
          throw new Error(
            "phoenix_experiment_gate requires an Android AArch64 ELF",
          );
        const result = discoverPhoenixHostPatches(
          new Uint8Array(await readFile(binary)),
          "arm64-v8a",
        );
        hits = await Promise.all(
          result.offsets.map((offset) => fileOffsetToAddress(image, offset)),
        );
      } else if (matcher.symbol) {
        const symbols = await exportedFunctionSymbols(image);
        const address = symbols.get(matcher.symbol);
        if (address === undefined)
          throw new Error(`exported function ${matcher.symbol} was not found`);
        hits = [address];
      } else if (pattern.length) {
        hits = await findPattern(
          binary,
          section,
          pattern,
          mask,
          (sectionProgress) =>
            reportProgress?.({
              fraction:
                0.25 +
                (0.75 * (index + sectionProgress)) /
                  Math.max(1, matchers.length),
              detail: `scanning ${matcher.id}`,
            }),
        );
      } else {
        hits = xrefOnly
          ? []
          : await findSemanticCandidates(
              image,
              section,
              matcher,
              (sectionProgress) =>
                reportProgress?.({
                  fraction:
                    0.25 +
                    (0.75 * (index + sectionProgress)) /
                      Math.max(1, matchers.length),
                  detail: `querying ${matcher.id}`,
                }),
            );
      }
      for (const predicate of matcher.uses ?? []) {
        if (predicate.name !== "near_match" && predicate.name !== "lea_xref")
          continue;
        const contextApi = String(predicate.args.api ?? "");
        const contextId = String(predicate.args.matcher ?? "");
        const ownerProfile = profiles.find(
          (profile) => profile.api === matcher.api,
        );
        if (!ownerProfile?.contextApis?.includes(contextApi)) {
          throw new Error(
            `${predicate.name} needs context "${contextApi}" in ${matcher.api}`,
          );
        }
        const contextMatcher = byApiAndId.get(`${contextApi}\0${contextId}`);
        if (!contextMatcher)
          throw new Error(`unknown matcher context ${contextApi}.${contextId}`);
        const contextHit = result.matches.find(
          (item) => item.api === contextApi && item.id === contextId,
        );
        if (!contextHit)
          throw new Error(
            `context matcher is unresolved: ${contextApi}.${contextId}`,
          );
        const radiusValue = predicate.args.within ?? 0x400;
        const radius =
          typeof radiusValue === "number" ? radiusValue : Number(radiusValue);
        if (!Number.isSafeInteger(radius) || radius < 0) {
          throw new Error(
            `${predicate.name} needs a non-negative integer within distance`,
          );
        }
        if (predicate.name === "lea_xref") {
          if (radius > 0x100000)
            throw new Error("lea_xref distance cannot exceed 1 MiB");
          hits = xrefOnly
            ? await scanLeaXrefs(image, BigInt(contextHit.patternAddress))
            : await filterLeaXrefs(
                image,
                hits,
                BigInt(contextHit.patternAddress),
                radius,
              );
          continue;
        }
        const center = BigInt(contextHit.address);
        const distance = BigInt(radius);
        hits = hits.filter((candidate) => {
          const delta =
            candidate >= center ? candidate - center : center - candidate;
          return delta <= distance;
        });
      }
      if (hits.length === 0 || (hits.length !== 1 && matcher.select !== "all"))
        throw new Error(`expected one match, found ${hits.length}`);
      const seenQueryFunctions = new Set<bigint>();
      let findingIndex = 0;
      for (let hitIndex = 0; hitIndex < hits.length; hitIndex++) {
        const patternAddress = hits[hitIndex]!;
        if (pattern.length) {
          const semanticError = await validateRuleSemantics(
            image,
            patternAddress,
            {
              ...matcher,
              section: variant?.section ?? matcher.section,
            },
          );
          if (semanticError) throw new Error(semanticError);
        }
        const address = patternAddress + BigInt(addend);
        const functionStart = matcher.uses?.some(
          (predicate) => predicate.name === "function_start",
        )
          ? await containingFunctionStart(image, address)
          : address;
        if (
          functionStart < section.address ||
          functionStart >= section.address + section.size
        )
          throw new Error("hook address falls outside its section");
        const queryOnly = matcher.select === "all";
        if (queryOnly && seenQueryFunctions.has(functionStart)) continue;
        if (queryOnly) seenQueryFunctions.add(functionStart);
        findingIndex++;
        const matchId = queryOnly
          ? `${matcher.id}#${findingIndex}`
          : matcher.id;
        result.matches.push({
          id: matchId,
          api: matcher.api,
          label: queryOnly
            ? `${matcher.label} (${findingIndex})`
            : matcher.label,
          ...(matcher.symbol ? { binarySymbol: matcher.symbol } : {}),
          patternAddress: `0x${patternAddress.toString(16)}`,
          address: `0x${functionStart.toString(16)}`,
          hookId: queryOnly ? stableHookId(matchId) : hookId,
          bytes: pattern.length,
          ...(queryOnly ? { queryOnly: true } : {}),
          ...((variant?.minimumBytes ?? matcher.minimumBytes) !== undefined
            ? { minimumBytes: variant?.minimumBytes ?? matcher.minimumBytes }
            : {}),
          ...((variant?.abi ?? matcher.abi)
            ? {
                abi: {
                  ...(variant?.abi ?? matcher.abi)!,
                  convention: resolveCallingConvention(
                    image,
                    (variant?.abi ?? matcher.abi)!.convention,
                  ),
                },
              }
            : {}),
          ...(matcher.uses?.length ? { uses: matcher.uses } : {}),
          ...(matcher.hook ? { hook: matcher.hook } : {}),
        });
      }
    } catch (error) {
      result.errors.push(
        `${matcher.id}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  reportProgress?.({ fraction: 1, detail: "hook scan complete" });
  return result;
}

async function validateRuleSemantics(
  image: CodeImage,
  address: bigint,
  matcher: Matcher,
): Promise<string | null> {
  const uses = matcherPredicates(matcher);
  const hook = matcher.hook;
  if (!uses.length && !hook) return null;
  const section = image.section(matcher.section);
  if (!section) return `section ${matcher.section} is absent`;
  const available = section.address + section.size - address;
  const length = Number(available > 512n ? 512n : available);
  const raw = await image.readAddress(address, length);
  const capstone = await MCapstone();
  const decoder = createDecoder(image, capstone);
  let instructions: Array<{
    address: string | number | bigint;
    bytes: number[];
    size: number;
    mnemonic: string;
    op_str: string;
  }>;
  try {
    instructions = decoder.disasm(raw, address);
  } finally {
    decoder.close();
  }
  let callTargets: Map<bigint, string> | undefined;
  const containsConstant = (expected: ScalarQuery): boolean => {
    const numeric = typeof expected === "number" ? expected : Number(expected);
    if (!Number.isFinite(numeric)) return false;
    const hex = `0x${Math.trunc(numeric).toString(16)}`;
    return instructions.some((instruction) =>
      instruction.op_str
        .toLowerCase()
        .split(/[^\da-fx]+/)
        .includes(hex),
    );
  };
  for (const predicate of uses) {
    if (
      predicate.name === "near_match" ||
      predicate.name === "lea_xref" ||
      predicate.name === "function_start" ||
      predicate.name === "phoenix_experiment_gate"
    )
      continue;
    if (predicate.name === "constant") {
      if (
        !containsConstant(
          predicate.args.value ?? predicate.args.value_hint ?? "",
        )
      )
        return `query constant(${String(predicate.args.value ?? predicate.args.value_hint)}) did not match`;
      continue;
    }
    if (predicate.name === "buffer_near_stack") {
      const hint = predicate.args.offset_hint;
      if (hint === undefined) return "buffer_near_stack needs offset_hint";
      const expected = typeof hint === "number" ? hint : Number(hint);
      const found = instructions.some((instruction) => {
        const match = instruction.op_str.match(
          image.architecture === "aarch64"
            ? /\[sp,\s*#(0x[\da-f]+|\d+)\]/i
            : /\[rsp(?:\s*\+\s*(0x[\da-f]+|\d+))?\]/i,
        );
        if (!match) return false;
        const actual = match[1] ? Number(match[1]) : 0;
        return actual === expected;
      });
      if (!found)
        return `query buffer_near_stack(${String(hint)}) did not match`;
      continue;
    }
    if (predicate.name === "calls_nearby_function") {
      if (
        !instructions.some((instruction) =>
          isCallMnemonic(instruction.mnemonic),
        )
      )
        return "query calls_nearby_function did not match";
      continue;
    }
    if (predicate.name === "calls_import") {
      const expected = String(
        predicate.args.symbol ?? predicate.args.name ?? "",
      ).trim();
      if (!expected) return "calls_import needs symbol or name";
      callTargets ??= await importedCallTargets(image);
      const found = instructions.some((instruction) => {
        if (!isCallMnemonic(instruction.mnemonic)) return false;
        const direct = instruction.op_str.match(/^#?0x([\da-f]+)$/i);
        const rip = instruction.op_str.match(
          /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
        );
        const directTarget = direct ? BigInt(`0x${direct[1]}`) : undefined;
        const gotTarget = rip
          ? BigInt(instruction.address) +
            BigInt(instruction.size) +
            (rip[1] === "+" ? 1n : -1n) * BigInt(rip[2]!)
          : undefined;
        const name =
          (directTarget === undefined
            ? undefined
            : callTargets?.get(directTarget)) ??
          (gotTarget === undefined ? undefined : callTargets?.get(gotTarget));
        return (
          name === expected ||
          name?.split("@")[0] === expected ||
          name?.endsWith(`!${expected}`) === true
        );
      });
      if (!found)
        return `query calls_import(${JSON.stringify(expected)}) did not match`;
      continue;
    }
    if (predicate.name === "instruction") {
      const mnemonic = String(
        predicate.args.mnemonic ?? predicate.args.value ?? "",
      );
      const operandContains = String(predicate.args.operands ?? "");
      if (
        !instructions.some(
          (instruction) =>
            instruction.mnemonic === mnemonic &&
            (!operandContains || instruction.op_str.includes(operandContains)),
        )
      ) {
        return `query instruction(${mnemonic}) did not match`;
      }
      continue;
    }
    if (predicate.name === "rip_relative_memory") {
      if (
        !instructions.some((instruction) =>
          image.architecture === "aarch64"
            ? /^(?:adr|adrp|ldr)$/i.test(instruction.mnemonic)
            : instruction.op_str.includes("[rip"),
        )
      )
        return "query rip_relative_memory did not match";
      continue;
    }
    if (
      predicate.name === "contains_string" ||
      predicate.name === "references_string"
    ) {
      const value = String(predicate.args.value ?? "");
      if (!value) return `${predicate.name} needs a non-empty value`;
      const stringSections = image.sections.filter((item) =>
        [".rodata", ".rdata", ".cstring", "__cstring"].includes(item.name),
      );
      const encoded = Buffer.from(value);
      const targets: bigint[] = [];
      for (const stringSection of stringSections) {
        if (stringSection.size > BigInt(Number.MAX_SAFE_INTEGER)) continue;
        const overlap = Math.max(0, encoded.length - 1);
        const chunkSize = 1024 * 1024;
        let offset = 0;
        while (offset < Number(stringSection.size)) {
          const count = Math.min(
            chunkSize,
            Number(stringSection.size) - offset,
          );
          const bytes = await image.readAddress(
            stringSection.address + BigInt(offset),
            count,
          );
          let cursor = -1;
          while ((cursor = bytes.indexOf(encoded, cursor + 1)) >= 0) {
            targets.push(stringSection.address + BigInt(offset + cursor));
          }
          if (offset + count >= Number(stringSection.size)) break;
          offset += Math.max(1, count - overlap);
        }
      }
      if (predicate.name === "contains_string") {
        if (!targets.length)
          return `query contains_string(${JSON.stringify(value)}) did not match`;
        continue;
      }
      const referencesTarget =
        image.architecture === "aarch64"
          ? targets.some((target) =>
              arm64ReferencesAddress(
                instructions.map((item) => ({
                  mnemonic: item.mnemonic,
                  operands: item.op_str,
                })),
                target,
              ),
            )
          : instructions.some((instruction) => {
              const operand = instruction.op_str.match(
                /\[rip\s*([+-])\s*(0x[\da-f]+)\]/i,
              );
              if (!operand) return false;
              const displacement = BigInt(operand[2]!);
              const next =
                BigInt(instruction.address) + BigInt(instruction.size);
              const target =
                next + (operand[1] === "+" ? displacement : -displacement);
              return targets.includes(target);
            });
      if (!referencesTarget)
        return `query references_string(${JSON.stringify(value)}) did not match`;
      continue;
    }
    return `unsupported matcher function ${predicate.name}`;
  }
  if (hook?.selector === "call_with") {
    if (
      !instructions.some((instruction) => isCallMnemonic(instruction.mnemonic))
    )
      return "hook call_with has no nearby call instruction";
    if (hook.args.flag !== undefined && !containsConstant(hook.args.flag))
      return `hook call_with flag ${String(hook.args.flag)} did not match`;
  }
  return null;
}

type ScalarQuery = string | number;

async function importedCallTargets(
  image: CodeImage,
): Promise<Map<bigint, string>> {
  const cacheKey = `${image.format}\0${image.file}`;
  let cached = importedCallTargetCache.get(cacheKey);
  if (!cached) {
    cached = loadImportedCallTargets(image);
    importedCallTargetCache.set(cacheKey, cached);
    void cached.catch(() => importedCallTargetCache.delete(cacheKey));
  }
  return cached;
}

const importedCallTargetCache = new Map<string, Promise<Map<bigint, string>>>();

async function loadImportedCallTargets(
  image: CodeImage,
): Promise<Map<bigint, string>> {
  if (image.format === "Mach-O64") return machOImportedCallTargets(image.file);
  if (image.format === "PE32+") return peImportedCallTargets(image.file);
  if (image.format !== "ELF64")
    throw new Error(`Unsupported calls_import format ${image.format}`);
  const elf = await readElfImage(image.file);
  const symbols = elf.sections.find((section) => section.name === ".dynsym");
  const plt =
    elf.sections.find((section) => section.name === ".plt.sec") ??
    elf.sections.find((section) => section.name === ".plt");
  if (!symbols || !plt)
    throw new Error("ELF image has no dynamic symbols or PLT section");
  const strings = elf.sections[symbols.link];
  if (!strings) throw new Error("ELF dynamic symbol table has no string table");
  const readSection = async (section: ElfSection): Promise<Buffer> => {
    if (section.size > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new RangeError(`ELF section ${section.name} is too large to scan`);
    }
    const handle = await open(image.file, "r");
    try {
      const data = Buffer.alloc(Number(section.size));
      const { bytesRead } = await handle.read(
        data,
        0,
        data.length,
        Number(section.offset),
      );
      if (bytesRead !== data.length)
        throw new Error(`Truncated ELF section ${section.name}`);
      return data;
    } finally {
      await handle.close();
    }
  };
  const symbolBytes = await readSection(symbols);
  const stringBytes = await readSection(strings);
  const symbolNames: string[] = [];
  const symbolEntrySize = Number(symbols.entrySize || 24n);
  if (symbolEntrySize < 24)
    throw new Error("ELF dynamic symbol entries are too short");
  for (
    let offset = 0;
    offset + 24 <= symbolBytes.length;
    offset += symbolEntrySize
  ) {
    const nameOffset = symbolBytes.readUInt32LE(offset);
    const end = stringBytes.indexOf(0, nameOffset);
    symbolNames.push(
      nameOffset === 0
        ? ""
        : stringBytes.toString("utf8", nameOffset, end < 0 ? undefined : end),
    );
  }

  const targets = new Map<bigint, string>();
  const relocationSections = elf.sections.filter(
    (section) =>
      section.name.startsWith(".rela.plt") && section.entrySize >= 24n,
  );
  let pltIndex = 0;
  for (const relocationSection of relocationSections) {
    const relocations = await readSection(relocationSection);
    const relocationEntrySize = Number(relocationSection.entrySize);
    const count = Math.floor(relocations.length / relocationEntrySize);
    for (let index = 0; index < count; index++) {
      const offset = index * relocationEntrySize;
      const gotAddress = relocations.readBigUInt64LE(offset);
      const info = relocations.readBigUInt64LE(offset + 8);
      const name = symbolNames[Number(info >> 32n)];
      if (!name) continue;
      targets.set(gotAddress, name);
      const slot = plt.name === ".plt.sec" ? pltIndex : pltIndex + 1;
      targets.set(plt.address + BigInt(slot * 16), name);
      pltIndex++;
    }
  }
  return targets;
}

function validHookAbi(abi: HookAbi | undefined, id: string): string | null {
  if (!abi) return `${id}: missing ABI descriptor`;
  if (abi.kind !== "detour" && abi.kind !== "call")
    return `${id}: unknown ABI kind ${abi.kind}`;
  if (
    ![
      "sysv64",
      "win64",
      "win32",
      "cdecl32",
      "winarm64",
      "darwin64",
      "aapcs64",
    ].includes(abi.convention ?? "")
  )
    return `${id}: unsupported ABI convention ${abi.convention}`;
  return null;
}

export async function createPatchPlan(
  discovery: DiscoveryResult,
  options: { binary?: string } = {},
): Promise<PatchPlan> {
  const errors = [...discovery.errors];
  let image: CodeImage | undefined;
  if (options.binary && discovery.matches.length) {
    image = await readExecutableImage(options.binary);
    if (image.sections.length) {
      const text = image.section(".text");
      if (image.format !== discovery.format) {
        errors.push(
          `image format mismatch: plan ${discovery.format}, image ${image.format}`,
        );
      }
      if (text && `0x${text.address.toString(16)}` !== discovery.textAddress) {
        errors.push(
          `text address mismatch: plan ${discovery.textAddress}, image 0x${text.address.toString(16)}`,
        );
      }
    }
  }
  const patches: PatchDescriptor[] = [];
  for (const match of discovery.matches) {
    if (match.queryOnly) continue;
    const abiError = validHookAbi(match.abi, match.id);
    if (abiError) {
      errors.push(abiError);
      continue;
    }
    if (!image) continue;
    const address = BigInt(match.address);
    try {
      const detourSize =
        image.architecture === "aarch64"
          ? AARCH64_DETOUR_SIZE
          : ABSOLUTE_DETOUR_SIZE;
      const minimumBytes = match.minimumBytes ?? detourSize;
      if (
        !Number.isSafeInteger(minimumBytes) ||
        minimumBytes < detourSize ||
        minimumBytes + detourSize > MAX_STOLEN_BYTES
      ) {
        throw new Error(
          `minimumBytes must be between ${detourSize} and ${MAX_STOLEN_BYTES - detourSize}`,
        );
      }
      const plan = await planTrampoline(
        image,
        address,
        match.abi!,
        minimumBytes,
      );
      patches.push({
        id: match.id,
        api: match.api,
        label: match.label,
        ...(match.binarySymbol ? { binarySymbol: match.binarySymbol } : {}),
        hookId: match.hookId,
        address: match.address,
        fileOffset: image.addressToOffset(address, plan.stolenLength),
        originalBytes: plan.originalBytes.toString("hex"),
        relocatedBytes: plan.relocatedBytes.toString("hex"),
        stolenLength: plan.stolenLength,
        detourSize: plan.detourSize,
        trampolineSize: plan.trampolineSize,
        relocations: plan.relocations.map((relocation) => ({
          offset: relocation.offset,
          width: relocation.width,
          kind: relocation.kind,
          target: `0x${relocation.target.toString(16)}`,
        })),
        instructions: plan.instructions,
        abi: match.abi!,
        ...(match.uses?.length ? { uses: match.uses } : {}),
        ...(match.hook ? { hook: match.hook } : {}),
        verified: true,
      });
    } catch (error) {
      errors.push(
        `${match.id}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  patches.sort((left, right) =>
    BigInt(left.address) < BigInt(right.address)
      ? -1
      : BigInt(left.address) > BigInt(right.address)
        ? 1
        : 0,
  );
  for (let index = 1; index < patches.length; index++) {
    const previous = patches[index - 1]!;
    const current = patches[index]!;
    const end = BigInt(previous.address) + BigInt(previous.stolenLength);
    if (end > BigInt(current.address)) {
      errors.push(
        `Overlapping patch windows: ${previous.id} and ${current.id}`,
      );
    }
  }

  const expected = discovery.matches.length;
  const ready = !options.binary
    ? errors.length === 0 && discovery.unresolved.length === 0 && expected > 0
    : errors.length === 0 &&
      discovery.unresolved.length === 0 &&
      expected > 0 &&
      patches.length === expected &&
      patches.every((patch) => patch.verified);

  return {
    format: "komodo-phoenix-patch-plan",
    version: 3,
    targetSha256: discovery.sha256,
    matcherSetSha256: discovery.matcherSetSha256,
    architecture: discovery.architecture,
    targetTriple: discovery.targetTriple,
    ready,
    matches: discovery.matches,
    patches,
    unresolved: discovery.unresolved,
    errors,
    blockedBy: ready
      ? null
      : [
          discovery.unresolved.length
            ? `${discovery.unresolved.length} unresolved matcher(s)`
            : "",
          errors.length ? `${errors.length} validation error(s)` : "",
          !expected ? "no ready matchers discovered" : "",
        ]
          .filter(Boolean)
          .join("; "),
    requiresNativeTrampolines: true,
    trampolineBytesTotal: patches.reduce(
      (total, patch) => total + patch.trampolineSize,
      0,
    ),
  };
}
