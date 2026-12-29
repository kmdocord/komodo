export interface StreamAPI {
  state(): "idle" | "live" | "paused";
  start(options?: { quality?: string }): Promise<void>;
  stop(): Promise<void>;
}
