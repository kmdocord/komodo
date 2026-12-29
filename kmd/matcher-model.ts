import type { HookAbi } from "./abi";
import type { KmdDeclaration, KmdRecordLayout } from "./model";

export type KmdScalar = string | number;

export interface KmdPredicate {
  name: string;
  args: Readonly<Record<string, KmdScalar>>;
}

export interface KmdHook {
  selector: string;
  args: Readonly<Record<string, KmdScalar>>;
  mode: "detour" | "call";
  preset: "native_default" | "sysv64_default" | "win64_default";
}

export interface KmdMatcher {
  id: string;
  target: string;
  api: string;
  label: string;
  section: string;
  pattern?: string;
  mask?: string;
  symbol?: string;
  addend?: number;
  minimumBytes?: number;
  status: "ready" | "unresolved";
  select: "unique" | "all";
  abi?: HookAbi;
  variants?: Partial<Record<"ELF64" | "PE32+" | "Mach-O64", KmdVariant>>;
  uses: KmdPredicate[];
  hook?: KmdHook;
}

export interface KmdVariant {
  section?: string;
  pattern: string;
  mask: string;
  addend?: number;
  minimumBytes?: number;
  abi?: HookAbi;
}

export interface KmdProfile {
  format: "komodo-phoenix-matchers";
  version: 1;
  architecture: "x86_64" | "aarch64";
  target: string;
  api: string;
  image?: string;
  imports: string[];
  contextApis: string[];
  matchers: KmdMatcher[];
  declarations?: KmdDeclaration[];
  layouts?: KmdRecordLayout[];
}
