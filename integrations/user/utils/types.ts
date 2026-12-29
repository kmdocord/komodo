import type { KmdoClientAPI } from "@kmdo/types";
import type { GPUIElement } from "@kmdo/types/gpui";
import type { PluginSettings } from "../api/Settings";

export { OptionType } from "../api/Settings";

export interface PluginAuthor {
  name: string;
  id?: bigint | string;
}

export interface PluginCommandResult {
  content: string;
}

export interface PluginCommand {
  name: string;
  description: string;
  execute(context: unknown, args?: readonly string[]): unknown | Promise<unknown>;
}

export interface ContextMenuItem {
  id: string;
  key?: string;
  label: string;
  action(): void | Promise<void>;
}

export interface UserPlugin<TSettings extends PluginSettings = PluginSettings> {
  name: string;
  description: string;
  authors?: readonly PluginAuthor[];
  settings?: TSettings;
  commands?: readonly PluginCommand[];
  start?(kmdo: KmdoClientAPI): void | (() => void) | Promise<void | (() => void)>;
  stop?(): void | Promise<void>;
  contextMenus?: Readonly<Record<string, (children: ContextMenuItem[], props: unknown) => void>>;
  onBeforeMessageSend?(channelId: string, message: { content: string }): void | Promise<void>;
  renderMessageAccessory?(props: { message: { content: string } }): GPUIElement | null;
}

export function definePlugin<T extends UserPlugin>(plugin: T): T {
  if (!plugin || typeof plugin !== "object" || typeof plugin.name !== "string") {
    throw new TypeError("definePlugin expects a plugin with a name");
  }
  return plugin;
}

export default definePlugin;
