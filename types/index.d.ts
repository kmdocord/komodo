import type { GPUISettingsPage } from "./gpui";
import type { CommandAPI } from "../integrations/APIs/CommandAPI/types";
import type { FSAPI } from "../integrations/APIs/FSAPI/types";
import type { GatewayAPI } from "../integrations/APIs/GatewayAPI/types";
import type { NetAPI } from "../integrations/APIs/NetAPI/types";
import type { ProcessAPI } from "../integrations/APIs/ProcessAPI/types";
import type { RPCAPI } from "../integrations/APIs/RPCAPI/types";
import type { SysAPI } from "../integrations/APIs/SysAPI/types";
import type { StreamAPI } from "../integrations/APIs/StreamAPI/types";
import type { UserAPI } from "../integrations/APIs/UserAPI/types";
import type { VoiceAPI } from "../integrations/APIs/VoiceAPI/types";
import type { WindowAPI } from "../integrations/APIs/WindowAPI/types";
import type { Message, MessagingAPI } from "../integrations/APIs/MessagingAPI/types";
import type { UIAPI } from "../integrations/APIs/UIAPI/types";

export interface KmdoPlugin {
  id: string;
  name: string;
  description?: string;
  version?: string;
  authors?: readonly string[];
}

export type KmdoUIAPI = UIAPI;
export type KmdoCommandAPI = CommandAPI;
export type KmdoMessage = Message;
export type KmdoMessagingAPI = MessagingAPI;

export interface KmdoManagedPlugin {
  id: string;
  name: string;
  description?: string;
  version?: string | number;
  enabled: boolean;
}

export interface KmdoPluginManagerAPI {
  list(): readonly KmdoManagedPlugin[];
  get(id: string): KmdoManagedPlugin | undefined;
  isEnabled(id: string): boolean;
  refresh(): Promise<readonly KmdoManagedPlugin[]>;
  enable(id: string): Promise<void>;
  disable(id: string): Promise<void>;
  reload(id: string): Promise<void>;
  enableAll(): Promise<void>;
  disableAll(): Promise<void>;
}

export interface KmdoClientAPI {
  plugin: KmdoPlugin;
  plugins: KmdoPluginManagerAPI;
  ipc: {
    send(event: string, payload?: unknown): unknown;
    on<T>(event: string, listener: (payload: T) => void): () => void;
  };
  apis: Readonly<{
    list(): readonly { id: string }[];
    get<T extends keyof KmdoPluginAPIRegistry>(id: T): KmdoPluginAPIRegistry[T] | undefined;
    get(id: string): unknown;
  }>;
  commands: CommandAPI;
  messaging: MessagingAPI;
  fs: FSAPI;
  gateway: GatewayAPI;
  net: NetAPI;
  process: ProcessAPI;
  rpc: RPCAPI;
  sys: SysAPI;
  stream: StreamAPI;
  ui: KmdoUIAPI;
  users: UserAPI;
  voice: VoiceAPI;
  window: WindowAPI;
}

export interface KmdoPluginAPIRegistry {}

export type { GPUISettingsPage };
