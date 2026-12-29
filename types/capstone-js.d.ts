declare module "@alexaltea/capstone-js" {
  interface Instruction {
    id: number;
    address: bigint;
    size: number;
    bytes: number[];
    mnemonic: string;
    op_str: string;
  }

  interface Disassembler {
    disasm(code: ArrayLike<number>, address: number | bigint): Instruction[];
    close(): void;
  }

  interface CapstoneModule {
    ARCH_X86: number;
    MODE_64: number;
    Capstone: new (arch: number, mode: number) => Disassembler;
  }

  export default function MCapstone(): Promise<CapstoneModule>;
}
