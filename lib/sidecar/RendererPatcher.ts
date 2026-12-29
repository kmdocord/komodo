import { scanExterns, type ExternScan } from "./ExternScanner";

export interface PhoenixPatch {
  readonly scan: ExternScan;
  readonly apis: ExternScan["externs"];
  invoke(path: string, args: unknown[]): unknown;
  uninstall(): void;
}

export interface PhoenixEventChannel {
  getSnapshot(): string;
  dispatch(name: string, payload: string): void;
  subscribe(name: string, listener: (payload: string) => void): () => void;
  log(level: number, message: string): void;
}

export function patchPhoenix(
  target: Record<string, unknown>,
  roots: string[],
  globalName = "kmdo",
): PhoenixPatch {
  if (Object.hasOwn(target, globalName)) throw new Error(`${globalName} is already present`);
  const scan = scanExterns(target, roots);
  const bridge = Object.freeze({
    version: 1,
    apis: Object.freeze(scan.externs),
    invoke: (path: string, args: unknown[] = []): unknown => scan.call(path, args),
  });
  Object.defineProperty(target, globalName, {
    configurable: true,
    enumerable: false,
    writable: false,
    value: bridge,
  });
  return {
    scan,
    apis: scan.externs,
    invoke: bridge.invoke,
    uninstall() {
      if (target[globalName] === bridge) delete target[globalName];
    },
  };
}

export function createPhoenixExterns(patch: PhoenixPatch, events: PhoenixEventChannel) {
  return {
    ...events,
    listApis: () => patch.apis,
    callApi: (path: string, args: unknown[]) => patch.invoke(path, args),
  };
}
