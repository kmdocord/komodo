export interface HookAbi {
  kind: "detour" | "call";
  convention?: string;
  registers?: string[];
  callable?: boolean;
  entry?: boolean;
  arguments?: Array<"bool" | "i32" | "u32" | "i64" | "u64" | "pointer">;
  returns?: "void" | "bool" | "i32" | "u32" | "i64" | "u64" | "pointer";
}
