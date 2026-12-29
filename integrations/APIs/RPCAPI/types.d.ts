export interface RPCButton {
  label: string;
  url: string;
}

export interface RPCActivity {
  applicationId?: string;
  name?: string;
  details?: string;
  state?: string;
  largeImageKey?: string;
  largeImageText?: string;
  smallImageKey?: string;
  smallImageText?: string;
  startTimestamp?: number;
  endTimestamp?: number;
  buttons?: readonly RPCButton[];
}

export interface RPCAPI {
  invoke<T = unknown>(method: string, payload?: unknown): Promise<T>;
  on<T = unknown>(method: string, listener: (payload: T) => void): () => void;
  setActivity(activity: RPCActivity): Promise<void>;
  clearActivity(): Promise<void>;
}
