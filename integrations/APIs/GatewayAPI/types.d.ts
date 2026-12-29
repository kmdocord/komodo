export interface GatewayEvent<T = unknown> {
  name: string;
  sequence?: number;
  payload: T;
}
export interface GatewayAPI {
  on<T = unknown>(name: string, listener: (event: GatewayEvent<T>) => void): () => void;
  onAny(listener: (event: GatewayEvent) => void): () => void;
  once<T = unknown>(name: string): Promise<GatewayEvent<T>>;
  state(): "connected" | "connecting" | "disconnected";
}
