import type { KmdDeclaration, KmdType } from "./model";

function safeName(value: string): string {
  let output = "";
  for (const char of value) {
    const code = char.codePointAt(0)!;
    output +=
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      char === "_" ||
      char === "$"
        ? char
        : "_";
  }
  return output || "_";
}

function typeScriptType(type: KmdType): string {
  if (type.kind === "primitive") {
    if (type.name === "unit") return "void";
    if (type.name === "bool") return "boolean";
    if (["u64", "i64", "usize", "isize"].includes(type.name)) return "bigint";
    if (
      ["u8", "i8", "u16", "i16", "u32", "i32", "f32", "f64"].includes(type.name)
    )
      return "number";
  }
  if (type.kind === "named") return safeName(type.name);
  if (type.kind === "pointer") return "Uint8Array";
  if (type.kind === "option") return `${typeScriptType(type.inner)} | null`;
  if (type.kind === "result")
    return `{ readonly ok: true; readonly value: ${typeScriptType(type.args[0])} } | { readonly ok: false; readonly error: ${typeScriptType(type.args[1])} }`;
  throw new Error(`Unknown KMD type node ${type.kind}`);
}

export function renderKmdTypeScript(
  declarations: readonly KmdDeclaration[],
): string {
  const lines = ["// Generated from ML-style KMD declarations. Do not edit."];
  for (const declaration of declarations) {
    if (declaration.kind === "opaque") {
      lines.push(
        `declare const __${safeName(declaration.name)}: unique symbol;`,
        `export type ${declaration.name} = { readonly [__${safeName(declaration.name)}]: true };`,
      );
    } else if (declaration.kind === "record") {
      lines.push(`export interface ${declaration.name} {`);
      for (const field of declaration.fields)
        lines.push(
          `  readonly ${field.name}: ${typeScriptType(field.typeAst)};`,
        );
      lines.push("}");
    } else {
      lines.push(
        `export function ${declaration.name}(${declaration.args.map((type, index) => `arg${index}: ${typeScriptType(type)}`).join(", ")}): ${typeScriptType(declaration.resultType)};`,
      );
    }
    lines.push("");
  }
  return `${lines.join("\n")}\n`;
}
