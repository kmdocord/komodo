import type { ExposeAPI } from "./ExposeAPI/index";
import { createCommandAPI } from "./CommandAPI/index";
import { createExposeAPI, type HostBridge } from "./ExposeAPI/index";
import { createFSAPI } from "./FSAPI/index";
import { createGatewayAPI } from "./GatewayAPI/index";
import { createMessagingAPI } from "./MessagingAPI/index";
import { createNetAPI } from "./NetAPI/index";
import { createProcessAPI } from "./ProcessAPI/index";
import { createRPCAPI } from "./RPCAPI/index";
import { createStreamAPI } from "./StreamAPI/index";
import { createSysAPI } from "./SysAPI/index";
import { createUIAPI } from "./UIAPI/index";
import { createUserAPI } from "./UserAPI/index";
import { createVoiceAPI } from "./VoiceAPI/index";
import { createWindowAPI } from "./WindowAPI/index";

export function createKmdoAPIs(expose: ExposeAPI) {
  return {
    commands: createCommandAPI(expose),
    fs: createFSAPI(expose),
    gateway: createGatewayAPI(expose),
    messaging: createMessagingAPI(expose),
    net: createNetAPI(expose),
    process: createProcessAPI(expose),
    rpc: createRPCAPI(expose),
    stream: createStreamAPI(expose),
    sys: createSysAPI(expose),
    ui: createUIAPI(expose),
    users: createUserAPI(expose),
    voice: createVoiceAPI(expose),
    window: createWindowAPI(expose),
  };
}

export function createRuntimeAPIRegistry(host: HostBridge): ReadonlyMap<string, unknown> {
  const expose = createExposeAPI(host);
  const apis = createKmdoAPIs(expose);
  return new Map<string, unknown>([
    ["@crit/CommandAPI", apis.commands],
    ["@crit/base/FSAPI", apis.fs],
    ["@crit/base/GatewayAPI", apis.gateway],
    ["@crit/MessagingAPI", apis.messaging],
    ["@crit/base/NetAPI", apis.net],
    ["@crit/base/ProcessAPI", apis.process],
    ["@crit/RPCAPI", apis.rpc],
    ["@crit/StreamAPI", apis.stream],
    ["@crit/SysAPI", apis.sys],
    ["@crit/UIAPI", apis.ui],
    ["@crit/UserAPI", apis.users],
    ["@crit/VoiceAPI", apis.voice],
    ["@crit/base/WindowAPI", apis.window],
  ]);
}
