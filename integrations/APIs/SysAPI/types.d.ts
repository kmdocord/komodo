export interface SystemNotification {
  title: string;
  body: string;
  icon?: string;
  silent?: boolean;
}

export interface TrayMenuItem {
  id: string;
  label: string;
  enabled?: boolean;
  checked?: boolean;
  children?: readonly TrayMenuItem[];
}

export interface TrayAction {
  id: string;
}

export interface SysAPI {
  notify(notification: SystemNotification): void;
  setTrayMenu(items: readonly TrayMenuItem[]): void;
  clearTrayMenu(): void;
  onTrayAction(listener: (action: TrayAction) => void): () => void;
}
