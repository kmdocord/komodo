import type { GPUIAPI, GPUIElement, GPUISettingsPage } from "../../../types/gpui";

export interface UIAPI extends GPUIAPI {
  notify(title: string, body: string): void;
  openPanel(id: string, content: readonly GPUIElement[]): () => void;
  updatePanel(id: string, content: readonly GPUIElement[]): void;
  registerSettingsPage(page: GPUISettingsPage): () => void;
  refreshSettingsPage(id: string): void;
  theme(): Readonly<Record<string, string>>;
}
