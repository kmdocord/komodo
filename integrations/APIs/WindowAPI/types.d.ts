export interface WindowAPI {
  state(): { focused: boolean; maximized: boolean };
  isFocused(): boolean;
  isMaximized(): boolean;
  minimize(): void;
  maximize(): void;
  restore(): void;
}
