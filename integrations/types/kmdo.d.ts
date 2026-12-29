declare module "sidecar/kmdo.js" {
  export interface ApiDescriptor {
    readonly path: string;
    readonly name: string;
    readonly arity: number;
  }

  export interface KmdoImports {
    readonly apis: {
      list(): readonly ApiDescriptor[];
      call<T = unknown>(path: string, args?: readonly unknown[]): T;
    };
    readonly ipc: {
      send(name: string, payload?: unknown): unknown;
      on(name: string, callback: (payload: unknown) => void): () => void;
    };
  }

  export const kmdo: KmdoImports;
}
