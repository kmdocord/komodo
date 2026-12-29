export interface Arm64InstructionText {
  mnemonic: string;
  operands: string;
}

function parseImmediate(value: string): bigint | undefined {
  const match = value.match(/#?(0x[\da-f]+|\d+)/i);
  if (!match) return undefined;
  try {
    return BigInt(match[1]!);
  } catch {
    return undefined;
  }
}

function registerNumber(value: string | undefined): string | undefined {
  return value?.match(/^[xw](\d+)$/i)?.[1];
}

export function arm64ReferencesAddress(
  instructions: readonly Arm64InstructionText[],
  address: bigint,
): boolean {
  return arm64AddressReferenceSites(instructions, address).length > 0;
}

export function arm64AddressReferenceSites(
  instructions: readonly Arm64InstructionText[],
  address: bigint,
): number[] {
  const sites: number[] = [];
  for (let index = 0; index < instructions.length; index++) {
    const instruction = instructions[index]!;
    const mnemonic = instruction.mnemonic.toLowerCase();
    const operands = instruction.operands;
    if (mnemonic === "adr") {
      const immediate = parseImmediate(operands);
      if (immediate === address) sites.push(index);
      continue;
    }
    if (mnemonic !== "adrp") continue;

    const page = parseImmediate(operands);
    const register = registerNumber(operands.match(/^\s*([xw]\d+)\s*,/i)?.[1]);
    if (page === undefined || !register) continue;

    for (
      let next = index + 1;
      next < Math.min(index + 5, instructions.length);
      next++
    ) {
      const use = instructions[next]!;
      const useMnemonic = use.mnemonic.toLowerCase();
      const fields = use.operands
        .split(",")
        .map((field) => field.trim().toLowerCase());
      if (useMnemonic === "add" && registerNumber(fields[1]) === register) {
        const immediate = parseImmediate(fields.slice(2).join(","));
        if (immediate === undefined) continue;
        const shift = fields
          .slice(3)
          .join(",")
          .match(/lsl\s*#(\d+)/i)?.[1];
        const target = page + (immediate << BigInt(shift ?? 0));
        if (target === address) {
          sites.push(index);
          break;
        }
      }
      if (/^ldr(?:b|h|sb|sh|sw)?$/i.test(useMnemonic)) {
        const memory = use.operands.match(
          /\[\s*([xw]\d+)\s*(?:,\s*#?(0x[\da-f]+|\d+))?\s*\]/i,
        );
        if (!memory || registerNumber(memory[1]) !== register) continue;
        const immediate = memory[2] ? BigInt(memory[2]) : 0n;
        if (page + immediate === address) {
          sites.push(index);
          break;
        }
      }

      const written = registerNumber(fields[0]?.match(/^([xw]\d+)/i)?.[1]);
      if (written === register) break;
    }
  }
  return sites;
}
