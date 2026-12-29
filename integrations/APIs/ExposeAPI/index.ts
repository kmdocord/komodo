export interface HookDescriptor {
  id: string;
  api: string;
  label: string;
  binarySymbol?: string;
  abi?: string;
  address: string;
  confidence: "unique";
}

export interface HostBridge {
  hooks(): readonly HookDescriptor[];
  invoke<T>(hook: string, args: readonly unknown[]): T;
  subscribe(hook: string, listener: (...args: unknown[]) => void): () => void;
}

export class HookUnavailableError extends Error {
  constructor(readonly hook: string) {
    super(`Phoenix hook is not available: ${hook}`);
    this.name = "HookUnavailableError";
  }
}

export interface ExposeAPI {
  hooks(): readonly HookDescriptor[];
  find(query?: { api?: string; text?: string }): readonly HookDescriptor[];
  require(id: string): HookDescriptor;
  has(id: string): boolean;
  invoke<T>(id: string, args?: readonly unknown[]): T;
  subscribe(id: string, listener: (...args: unknown[]) => void): () => void;
}

export function createExposeAPI(bridge: HostBridge): ExposeAPI {
  if (
    !bridge ||
    typeof bridge.hooks !== "function" ||
    typeof bridge.invoke !== "function" ||
    typeof bridge.subscribe !== "function"
  ) {
    throw new TypeError("HostBridge needs hooks(), invoke() and subscribe()");
  }
  const verifiedHooks = (): readonly HookDescriptor[] => {
    const unique = new Map<string, HookDescriptor>();
    for (const hook of bridge.hooks()) {
      if (
        !hook ||
        hook.confidence !== "unique" ||
        !hook.id ||
        !/^0x[\da-f]+$/i.test(hook.address)
      ) {
        continue;
      }
      if (!unique.has(hook.id)) unique.set(hook.id, hook);
    }
    return [...unique.values()];
  };
  const requireHook = (id: string) => {
    const hook = verifiedHooks().find((item) => item.id === id);
    if (typeof id !== "string" || !hook) throw new HookUnavailableError(String(id));
    return hook;
  };
  return {
    hooks: verifiedHooks,
    find(query = {}) {
      if (query.api !== undefined && typeof query.api !== "string") {
        throw new TypeError("hook query api must be a string");
      }
      if (query.text !== undefined && typeof query.text !== "string") {
        throw new TypeError("hook query text must be a string");
      }
      const text = query.text?.trim().toLocaleLowerCase();
      return verifiedHooks().filter((hook) => {
        if (query.api && hook.api !== query.api) return false;
        if (!text) return true;
        return [hook.id, hook.api, hook.label, hook.binarySymbol ?? ""]
          .join(" ")
          .toLocaleLowerCase()
          .includes(text);
      });
    },
    require(id) {
      return requireHook(id);
    },
    has(id) {
      return typeof id === "string" && verifiedHooks().some((hook) => hook.id === id);
    },
    invoke<T>(id: string, args: readonly unknown[] = []) {
      requireHook(id);
      return bridge.invoke<T>(id, args);
    },
    subscribe(id, listener) {
      requireHook(id);
      if (typeof listener !== "function") throw new TypeError("listener must be a function");
      return bridge.subscribe(id, listener);
    },
  };
}
