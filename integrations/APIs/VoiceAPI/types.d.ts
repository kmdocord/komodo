export interface VoiceState {
  channelId?: string;
  muted: boolean;
  deafened: boolean;
}
export interface VoiceAPI {
  state(): VoiceState;
  join(channelId: string): Promise<void>;
  leave(): Promise<void>;
  setMuted(value: boolean): Promise<void>;
  setDeafened(value: boolean): Promise<void>;
}
