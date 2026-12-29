import type { KmdDeclaration, KmdRecordLayout, KmdType } from "./model";

export interface KmdBindingOutput {
  c: string;
  rust: string;
  layouts: KmdRecordLayout[];
}

const scalars: Record<string, { c: string; rust: string }> = {
  unit: { c: "void", rust: "()" },
  bool: { c: "bool", rust: "bool" },
  u8: { c: "uint8_t", rust: "u8" },
  i8: { c: "int8_t", rust: "i8" },
  u16: { c: "uint16_t", rust: "u16" },
  i16: { c: "int16_t", rust: "i16" },
  u32: { c: "uint32_t", rust: "u32" },
  i32: { c: "int32_t", rust: "i32" },
  u64: { c: "uint64_t", rust: "u64" },
  i64: { c: "int64_t", rust: "i64" },
  usize: { c: "uintptr_t", rust: "usize" },
  isize: { c: "intptr_t", rust: "isize" },
  f32: { c: "float", rust: "f32" },
  f64: { c: "double", rust: "f64" },
};

function safeName(value: string): string {
  let output = "";
  for (const char of value) {
    const code = char.codePointAt(0)!;
    output +=
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      char === "_"
        ? char
        : "_";
  }
  return output || "_";
}

function typeName(type: KmdType): string {
  if (type.kind === "primitive") return safeName(type.name);
  if (type.kind === "named") return safeName(type.name);
  if (type.kind === "pointer")
    return `${type.mutable ? "mut" : "const"}_${typeName(type.inner)}`;
  if (type.kind === "option") return `option_${typeName(type.inner)}`;
  if (type.kind === "result")
    return `result_${typeName(type.args[0])}_${typeName(type.args[1])}`;
  throw new Error("Unknown KMD type node");
}

function cType(type: KmdType): string {
  if (type.kind === "primitive") return scalars[type.name]?.c ?? type.name;
  if (type.kind === "named") return type.name;
  if (type.kind === "pointer")
    return `${type.mutable ? "" : "const "}${cType(type.inner)} *`;
  if (type.kind === "option") return `kmdo_option_${typeName(type.inner)}`;
  if (type.kind === "result")
    return `kmdo_result_${typeName(type.args[0])}_${typeName(type.args[1])}`;
  throw new Error("Unknown KMD type node");
}

function rustType(type: KmdType): string {
  if (type.kind === "primitive") return scalars[type.name]?.rust ?? type.name;
  if (type.kind === "named") return type.name;
  if (type.kind === "pointer")
    return `*${type.mutable ? "mut" : "const"} ${rustType(type.inner)}`;
  if (type.kind === "option") return `KmdoOption_${typeName(type.inner)}`;
  if (type.kind === "result")
    return `KmdoResult_${typeName(type.args[0])}_${typeName(type.args[1])}`;
  throw new Error("Unknown KMD type node");
}

function collectWrappers(types: readonly KmdType[]): KmdType[] {
  const wrappers: KmdType[] = [];
  const seen = new Set<string>();
  const visit = (type: KmdType): void => {
    if (type.kind === "pointer" || type.kind === "option") {
      if (type.kind === "pointer") visit(type.inner);
      else visit(type.inner);
    } else if (type.kind === "result") {
      visit(type.args[0]);
      visit(type.args[1]);
    } else return;
    if (type.kind === "option" || type.kind === "result") {
      const key = typeName(type);
      if (!seen.has(key)) {
        seen.add(key);
        wrappers.push(type);
      }
    }
  };
  for (const type of types) visit(type);
  return wrappers;
}

function wrapperDefinition(type: KmdType): { c: string; rust: string } {
  const nameC = cType(type);
  const nameRust = rustType(type);
  if (type.kind === "option") {
    return {
      c: `typedef struct ${nameC} { bool is_some; ${cType(type.inner)} value; } ${nameC};`,
      rust: `#[repr(C)]\n#[derive(Copy, Clone)]\npub struct ${nameRust} { pub is_some: bool, pub value: ${rustType(type.inner)} }`,
    };
  }
  if (type.kind !== "result")
    throw new Error("Internal KMD wrapper kind mismatch");
  const left = type.args[0];
  const right = type.args[1];
  return {
    c: `typedef struct ${nameC} { bool is_ok; union { ${cType(left)} value; ${cType(right)} error; }; } ${nameC};`,
    rust: `#[repr(C)]\n#[derive(Copy, Clone)]\npub union ${nameRust}Payload { pub value: ${rustType(left)}, pub error: ${rustType(right)} }\n#[repr(C)]\n#[derive(Copy, Clone)]\npub struct ${nameRust} { pub is_ok: bool, pub payload: ${nameRust}Payload }`,
  };
}

function containsRustByValue(
  type: KmdType,
  rustRecords: ReadonlySet<string>,
): boolean {
  if (type.kind === "pointer") return false;
  if (type.kind === "named") return rustRecords.has(type.name);
  if (type.kind === "option")
    return containsRustByValue(type.inner, rustRecords);
  if (type.kind === "result")
    return type.args.some((item) => containsRustByValue(item, rustRecords));
  return false;
}

export function generateKmdBindings(
  declarations: readonly KmdDeclaration[],
  layouts: KmdRecordLayout[] = [],
): KmdBindingOutput {
  const externs = declarations.filter(
    (item): item is Extract<KmdDeclaration, { kind: "extern" }> =>
      item.kind === "extern",
  );
  const records = declarations.filter(
    (item): item is Extract<KmdDeclaration, { kind: "record" }> =>
      item.kind === "record",
  );
  const recordMap = new Map(records.map((item) => [item.name, item]));
  const ordered: typeof records = [];
  const visited = new Set<string>();
  const visitRecord = (record: (typeof records)[number]): void => {
    if (visited.has(record.name)) return;
    visited.add(record.name);
    for (const field of record.fields) {
      const dependency =
        field.typeAst.kind === "named"
          ? recordMap.get(field.typeAst.name)
          : undefined;
      if (dependency) visitRecord(dependency);
    }
    ordered.push(record);
  };
  for (const record of records) visitRecord(record);
  const rustRecords = new Set(
    records.filter((item) => item.repr === "rust").map((item) => item.name),
  );
  const hasWrapperType = (type: KmdType): boolean =>
    type.kind === "option" ||
    type.kind === "result" ||
    (type.kind === "pointer" && hasWrapperType(type.inner));
  for (const record of records) {
    if (
      record.repr === "c" &&
      record.fields.some((field) =>
        containsRustByValue(field.typeAst, rustRecords),
      )
    )
      throw new Error(
        `C layout for ${record.name} contains a Rust-layout field`,
      );
    if (record.fields.some((field) => hasWrapperType(field.typeAst)))
      throw new Error(
        `Generated C record ${record.name} cannot contain option or result fields`,
      );
  }
  const allTypes = externs.flatMap((item) => [...item.args, item.resultType]);
  if (allTypes.some((item) => containsRustByValue(item, rustRecords)))
    throw new Error("C bindings cannot pass a repr(rust) record by value");
  const wrappers = collectWrappers(allTypes);
  const c = [
    "#pragma once",
    "#include <stdbool.h>",
    "#include <stddef.h>",
    "#include <stdint.h>",
    "",
  ];
  const rust = ["#![allow(non_camel_case_types)]", ""];
  for (const item of declarations)
    if (item.kind === "opaque") {
      c.push(`typedef uintptr_t ${item.name};`);
      rust.push(
        "#[repr(transparent)]",
        "#[derive(Copy, Clone)]",
        `pub struct ${item.name}(pub usize);`,
      );
    }
  for (const record of records)
    c.push(`typedef struct ${record.name} ${record.name};`);
  for (const record of ordered) {
    if (record.repr === "c") c.push(`struct ${record.name} {`);
    if (record.repr === "c") rust.push("#[repr(C)]");
    rust.push("#[derive(Copy, Clone)]", `pub struct ${record.name} {`);
    for (const field of record.fields) {
      if (record.repr === "c")
        c.push(`  ${cType(field.typeAst)} ${field.name};`);
      rust.push(`  pub ${field.name}: ${rustType(field.typeAst)},`);
    }
    if (record.repr === "c") c.push("};");
    rust.push("}");
  }
  for (const wrapper of wrappers) {
    const generated = wrapperDefinition(wrapper);
    c.push(generated.c);
    rust.push(generated.rust);
  }
  for (const item of externs) {
    const wrapperName = `kmdo_${item.name}`;
    const cArgs =
      item.args.map((type, index) => `${cType(type)} arg${index}`).join(", ") ||
      "void";
    const rustArgs = item.args
      .map((type, index) => `arg${index}: ${rustType(type)}`)
      .join(", ");
    const callArgs = item.args.map((_, index) => `arg${index}`).join(", ");
    c.push(`${cType(item.resultType)} ${wrapperName}(${cArgs});`);
    rust.push(
      `unsafe extern "${item.abi === "c" ? "C" : "Rust"}" {`,
      `  #[link_name = ${JSON.stringify(item.symbol)}]`,
      `  pub fn ${item.name}(${rustArgs}) -> ${rustType(item.resultType)};`,
      "}",
      "#[no_mangle]",
      `pub unsafe extern "C" fn ${wrapperName}(${rustArgs}) -> ${rustType(item.resultType)} {`,
      `  unsafe { ${item.name}(${callArgs}) }`,
      "}",
    );
  }
  return { c: `${c.join("\n")}\n`, rust: `${rust.join("\n")}\n`, layouts };
}
