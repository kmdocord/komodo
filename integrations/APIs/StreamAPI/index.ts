import type { StreamAPI } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { isRecord, requireString } from "../shared";

function validateOptions(
  options: { quality?: string } | undefined,
): { quality?: string } | undefined {
  if (options === undefined) return undefined;
  if (!isRecord(options)) throw new TypeError("options must be an object");
  const result: { quality?: string } = {};
  if (options.quality !== undefined) result.quality = requireString(options.quality, "quality");
  return result;
}

export function createStreamAPI(expose: ExposeAPI): StreamAPI {
  return {
    state() {
      const state = expose.invoke<unknown>("stream.session", ["state"]);
      if (state !== "idle" && state !== "live" && state !== "paused") {
        throw new TypeError("stream.session returned an invalid stream state");
      }
      return state;
    },
    async start(options) {
      await expose.invoke<void>("stream.session", ["start", validateOptions(options)]);
    },
    async stop() {
      await expose.invoke<void>("stream.session", ["stop"]);
    },
  };
}
