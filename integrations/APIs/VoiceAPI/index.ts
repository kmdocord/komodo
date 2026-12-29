import type { VoiceAPI, VoiceState } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asVoiceState, requireBoolean, requireNonEmptyString } from "../shared";

export function createVoiceAPI(expose: ExposeAPI): VoiceAPI {
  return {
    state() {
      const state = asVoiceState(expose.invoke<unknown>("voice.session", ["state"]));
      if (!state) throw new TypeError("voice.session did not return a valid voice state");
      return state;
    },
    async join(channelId) {
      requireNonEmptyString(channelId, "channelId");
      await expose.invoke<void>("voice.session", ["join", channelId]);
    },
    async leave() {
      await expose.invoke<void>("voice.session", ["leave"]);
    },
    async setMuted(value) {
      requireBoolean(value, "muted");
      await expose.invoke<void>("voice.session", ["mute", value]);
    },
    async setDeafened(value) {
      requireBoolean(value, "deafened");
      await expose.invoke<void>("voice.session", ["deafen", value]);
    },
  };
}
