export interface HookDescriptor {
  id: string;
  api: string;
  label: string;
  binarySymbol?: string;
  abi?: string;
  address: string;
  confidence: "unique";
}
export interface ExposeAPI {
  hooks(): readonly HookDescriptor[];
  find(query?: { api?: string; text?: string }): readonly HookDescriptor[];
  require(id: string): HookDescriptor;
  has(id: string): boolean;
  invoke<T>(id: string, args?: readonly unknown[]): T;
  subscribe(id: string, listener: (...args: unknown[]) => void): () => void;
}
