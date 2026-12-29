import type { CodeImage } from "./Elf";

function readSigned32(bytes: Buffer, offset: number): bigint {
  return BigInt(bytes.readInt32LE(offset));
}

function decodeEhValue(
  encoding: number,
  bytes: Buffer,
  offset: number,
  fieldAddress: bigint,
  dataBase: bigint,
): bigint {
  const format = encoding & 0x0f;
  let value: bigint;
  if (format === 0x03) value = BigInt(bytes.readUInt32LE(offset));
  else if (format === 0x0b) value = readSigned32(bytes, offset);
  else
    throw new Error(
      `unsupported .eh_frame_hdr encoding 0x${encoding.toString(16)}`,
    );

  const application = encoding & 0x70;
  if (application === 0x10) return fieldAddress + value;
  if (application === 0x30) return dataBase + value;
  if (application === 0) return value;
  throw new Error(
    `unsupported .eh_frame_hdr application 0x${application.toString(16)}`,
  );
}

async function elfFunctionStart(
  image: CodeImage,
  address: bigint,
): Promise<bigint> {
  const header = image.section(".eh_frame_hdr");
  if (!header) throw new Error("ELF image has no .eh_frame_hdr function index");
  if (header.size < 4n) throw new Error("Truncated .eh_frame_hdr");
  const prefix = await image.readAddress(header.address, 12);
  if (prefix[0] !== 1) throw new Error("Unsupported .eh_frame_hdr version");
  const frameEncoding = prefix[1]!;
  const countEncoding = prefix[2]!;
  const tableEncoding = prefix[3]!;
  if ((countEncoding & 0x0f) !== 0x03 || (countEncoding & 0x70) !== 0)
    throw new Error("Unsupported .eh_frame_hdr FDE count encoding");
  let cursor = 4;
  const framePointerWidth = frameEncoding & 0x0f;
  if (framePointerWidth === 0x03 || framePointerWidth === 0x0b) cursor += 4;
  else throw new Error("Unsupported .eh_frame pointer encoding");
  const countBytes = await image.readAddress(
    header.address + BigInt(cursor),
    4,
  );
  const count = countBytes.readUInt32LE(0);
  cursor += 4;
  if (count === 0 || BigInt(cursor) + BigInt(count) * 8n > header.size)
    throw new Error("Invalid .eh_frame_hdr FDE table size");

  let low = 0;
  let high = count;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    const offset = cursor + middle * 8;
    const pair = await image.readAddress(header.address + BigInt(offset), 8);
    const start = decodeEhValue(
      tableEncoding,
      pair,
      0,
      header.address + BigInt(offset),
      header.address,
    );
    if (start <= address) low = middle + 1;
    else high = middle;
  }
  if (low === 0) throw new Error("Address precedes the first indexed function");
  const entryOffset = cursor + (low - 1) * 8;
  const entry = await image.readAddress(
    header.address + BigInt(entryOffset),
    8,
  );
  const start = decodeEhValue(
    tableEncoding,
    entry,
    0,
    header.address + BigInt(entryOffset),
    header.address,
  );
  if (start > address) throw new Error("No containing function was indexed");
  return start;
}

async function peFunctionStart(
  image: CodeImage,
  address: bigint,
): Promise<bigint> {
  const pdata = image.section(".pdata");
  if (!pdata || image.imageBase === undefined)
    throw new Error("PE image has no x64 runtime function table");
  const count = Number(pdata.size / 12n);
  if (!Number.isSafeInteger(count) || count === 0)
    throw new Error("Invalid PE runtime function table");
  const targetRva = address - image.imageBase;
  let low = 0;
  let high = count;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    const entry = await image.readAddress(
      pdata.address + BigInt(middle * 12),
      12,
    );
    const begin = BigInt(entry.readUInt32LE(0));
    if (begin <= targetRva) low = middle + 1;
    else high = middle;
  }
  if (low === 0)
    throw new Error("Address precedes the first PE runtime function");
  const entry = await image.readAddress(
    pdata.address + BigInt((low - 1) * 12),
    12,
  );
  const begin = BigInt(entry.readUInt32LE(0));
  const end = BigInt(entry.readUInt32LE(4));
  if (targetRva < begin || targetRva >= end)
    throw new Error("Address is outside the indexed PE runtime function");
  return image.imageBase + begin;
}

async function machOFunctionStart(
  image: CodeImage,
  address: bigint,
): Promise<bigint> {
  const unwind = image.section("__unwind_info");
  if (!unwind || image.imageBase === undefined)
    throw new Error("Mach-O image has no compact unwind index");
  if (unwind.size > BigInt(Number.MAX_SAFE_INTEGER))
    throw new Error("Mach-O compact unwind section is too large");
  const data = await image.readAddress(unwind.address, Number(unwind.size));
  if (data.length < 28 || data.readUInt32LE(0) !== 1)
    throw new Error("Unsupported Mach-O compact unwind header");
  const indexOffset = data.readUInt32LE(20);
  const indexCount = data.readUInt32LE(24);
  if (indexCount < 2 || indexOffset + indexCount * 12 > data.length)
    throw new Error("Invalid Mach-O compact unwind first-level index");
  const target = address - image.imageBase;
  let low = 0;
  let high = indexCount - 1;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    const functionOffset = BigInt(data.readUInt32LE(indexOffset + middle * 12));
    if (functionOffset <= target) low = middle + 1;
    else high = middle;
  }
  const firstLevel = low - 1;
  if (firstLevel < 0)
    throw new Error("Address precedes the compact unwind index");
  const firstEntry = indexOffset + firstLevel * 12;
  const firstFunction = data.readUInt32LE(firstEntry);
  const pageOffset = data.readUInt32LE(firstEntry + 4);
  if (!pageOffset || pageOffset + 4 > data.length)
    throw new Error("Invalid Mach-O compact unwind second-level page");
  const kind = data.readUInt32LE(pageOffset);
  let functionOffsets: number[];
  if (kind === 2) {
    const entriesOffset = data.readUInt16LE(pageOffset + 4);
    const entriesCount = data.readUInt16LE(pageOffset + 6);
    if (pageOffset + entriesOffset + entriesCount * 8 > data.length)
      throw new Error("Truncated Mach-O regular unwind page");
    functionOffsets = Array.from({ length: entriesCount }, (_, index) =>
      data.readUInt32LE(pageOffset + entriesOffset + index * 8),
    );
  } else if (kind === 3) {
    if (pageOffset + 12 > data.length)
      throw new Error("Truncated Mach-O compressed unwind page");
    const entriesOffset = data.readUInt16LE(pageOffset + 4);
    const entriesCount = data.readUInt16LE(pageOffset + 6);
    if (pageOffset + entriesOffset + entriesCount * 4 > data.length)
      throw new Error("Truncated Mach-O compressed unwind entries");
    functionOffsets = Array.from({ length: entriesCount }, (_, index) => {
      const packed = data.readUInt32LE(pageOffset + entriesOffset + index * 4);
      return firstFunction + (packed & 0x00ffffff);
    });
  } else {
    throw new Error(`Unsupported Mach-O unwind page kind ${kind}`);
  }
  const targetOffset = Number(target);
  let entryLow = 0;
  let entryHigh = functionOffsets.length;
  while (entryLow < entryHigh) {
    const middle = entryLow + Math.floor((entryHigh - entryLow) / 2);
    if (functionOffsets[middle]! <= targetOffset) entryLow = middle + 1;
    else entryHigh = middle;
  }
  if (entryLow === 0)
    throw new Error("Address precedes the compact unwind page");
  const start = functionOffsets[entryLow - 1]!;
  const next =
    functionOffsets[entryLow] ??
    (firstLevel + 1 < indexCount
      ? data.readUInt32LE(firstEntry + 12)
      : undefined);
  if (next !== undefined && target >= BigInt(next))
    throw new Error("Address is outside the indexed Mach-O function");
  return image.imageBase + BigInt(start);
}

export async function containingFunctionStart(
  image: CodeImage,
  address: bigint,
): Promise<bigint> {
  if (image.format === "ELF64") return elfFunctionStart(image, address);
  if (image.format === "PE32+") return peFunctionStart(image, address);
  return machOFunctionStart(image, address);
}
