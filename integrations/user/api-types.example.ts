import type { KmdoClientAPI } from "@kmdo/types";

export function readVoiceState(kmdo: KmdoClientAPI) {
  const voice = kmdo.apis.get("@crit/VoiceAPI");
  return voice?.state();
}
