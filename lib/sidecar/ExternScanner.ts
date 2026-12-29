import { inspectPhoenixBinary } from "./Disassembler";
import { readExecutableImage } from "./Executable";
import { machOImportedCallTargets } from "./MachO";
import { peImportedCallTargets } from "./PE";

export interface ReflectedExtern {
  path: string;
  name: string;
  arity: number;
}

export interface PhoenixExternScan {
  format: "ELF64 x86_64" | "ELF64 aarch64" | "PE32+ x86_64" | "Mach-O64 x86_64";
  symbols: Array<{
    name: string;
    source: "dynamic-import" | "dynamic-export";
    address?: string;
  }>;
}

export async function scanPhoenixExterns(
  binaryPath: string,
): Promise<PhoenixExternScan> {
  const image = await readExecutableImage(binaryPath);
  if (image.format === "PE32+" || image.format === "Mach-O64") {
    const imports =
      image.format === "PE32+"
        ? await peImportedCallTargets(binaryPath)
        : await machOImportedCallTargets(binaryPath);
    return {
      format: image.format === "PE32+" ? "PE32+ x86_64" : "Mach-O64 x86_64",
      symbols: [...imports.entries()]
        .map(([address, name]) => ({
          name,
          source: "dynamic-import" as const,
          address: `0x${address.toString(16)}`,
        }))
        .sort((left, right) => left.name.localeCompare(right.name)),
    };
  }
  const report = await inspectPhoenixBinary(binaryPath, { importsOnly: true });
  return {
    format: report.format,
    symbols: [
      ...report.imports.map((name) => ({
        name,
        source: "dynamic-import" as const,
      })),
      ...report.binaryExports.map((symbol) => ({
        name: symbol.name,
        source: "dynamic-export" as const,
        address: symbol.address,
      })),
    ].sort(
      (left, right) =>
        left.name.localeCompare(right.name) ||
        left.source.localeCompare(right.source),
    ),
  };
}

export interface ExternScan {
  externs: ReflectedExtern[];
  call(path: string, args: unknown[]): unknown;
}

type Binding = { owner: object; fn: (...args: unknown[]) => unknown };

export function scanExterns(
  target: object,
  roots: string[],
  options: { maxDepth?: number; maxProperties?: number } = {},
): ExternScan {
  const maxDepth = options.maxDepth ?? 4;
  const maxProperties = options.maxProperties ?? 10_000;
  const seen = new WeakSet<object>();
  const bindings = new Map<string, Binding>();
  let visited = 0;

  const walk = (value: unknown, path: string, depth: number): void => {
    if (
      (typeof value !== "object" && typeof value !== "function") ||
      value === null
    )
      return;
    const objectValue = value as object;
    if (seen.has(objectValue) || depth > maxDepth) return;
    seen.add(objectValue);

    let keys: string[];
    try {
      keys = Object.getOwnPropertyNames(objectValue);
    } catch {
      return;
    }
    for (const key of keys) {
      if (++visited > maxProperties) return;
      if (key === "constructor" || key === "__proto__" || key.startsWith("__"))
        continue;
      let descriptor: PropertyDescriptor | undefined;
      try {
        descriptor = Object.getOwnPropertyDescriptor(objectValue, key);
      } catch {
        continue;
      }
      if (!descriptor || !("value" in descriptor)) continue;
      const child = descriptor.value as unknown;
      const childPath = path ? `${path}.${key}` : key;
      if (typeof child === "function") {
        bindings.set(childPath, {
          owner: objectValue,
          fn: child as (...args: unknown[]) => unknown,
        });
      } else if (child !== null && typeof child === "object") {
        walk(child, childPath, depth + 1);
      }
    }
  };

  for (const root of roots) {
    const descriptor = Object.getOwnPropertyDescriptor(target, root);
    if (descriptor && "value" in descriptor) walk(descriptor.value, root, 0);
  }

  const externs = [...bindings.entries()]
    .map(([path, binding]) => ({
      path,
      name: binding.fn.name || path.split(".").at(-1) || path,
      arity: binding.fn.length,
    }))
    .sort((left, right) => left.path.localeCompare(right.path));

  return {
    externs,
    call(path, args) {
      const binding = bindings.get(path);
      if (!binding) throw new Error(`Unknown Phoenix API extern: ${path}`);
      return Reflect.apply(binding.fn, binding.owner, args);
    },
  };
}
