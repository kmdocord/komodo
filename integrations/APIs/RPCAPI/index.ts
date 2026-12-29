import type { RPCAPI, RPCActivity } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import {
  createSharedSubscription,
  isRecord,
  requireFiniteNumber,
  requireNonEmptyString,
  requireString,
} from "../shared";

export function createRPCAPI(expose: ExposeAPI): RPCAPI {
  const subscribe = createSharedSubscription((dispatch) =>
    expose.subscribe("rpc.dispatch", (name, payload) => dispatch(name, payload)),
  );
  return {
    async invoke<T>(method: string, payload?: unknown) {
      requireNonEmptyString(method, "method");
      return await expose.invoke<T>("rpc.dispatch", [method, payload]);
    },
    on<T>(method: string, listener: (payload: T) => void) {
      requireNonEmptyString(method, "method");
      if (typeof listener !== "function") throw new TypeError("listener must be a function");
      return subscribe((name, payload) => {
        if (name === method) listener(payload as T);
      });
    },
    async setActivity(activity: RPCActivity) {
      if (!isRecord(activity)) throw new TypeError("RPC activity must be an object");
      const normalized: Record<string, unknown> = {};
      if (activity.applicationId !== undefined) {
        normalized.application_id = requireNonEmptyString(activity.applicationId, "applicationId");
      }
      if (activity.name !== undefined) normalized.name = requireString(activity.name, "name");
      if (activity.details !== undefined)
        normalized.details = requireString(activity.details, "details");
      if (activity.state !== undefined) normalized.state = requireString(activity.state, "state");
      const assets: Record<string, string> = {};
      if (activity.largeImageKey !== undefined) {
        assets.large_image = requireString(activity.largeImageKey, "largeImageKey");
      }
      if (activity.largeImageText !== undefined) {
        assets.large_text = requireString(activity.largeImageText, "largeImageText");
      }
      if (activity.smallImageKey !== undefined) {
        assets.small_image = requireString(activity.smallImageKey, "smallImageKey");
      }
      if (activity.smallImageText !== undefined) {
        assets.small_text = requireString(activity.smallImageText, "smallImageText");
      }
      if (Object.keys(assets).length) normalized.assets = assets;
      const timestamps: Record<string, number> = {};
      if (activity.startTimestamp !== undefined) {
        timestamps.start = requireFiniteNumber(activity.startTimestamp, "startTimestamp");
      }
      if (activity.endTimestamp !== undefined) {
        timestamps.end = requireFiniteNumber(activity.endTimestamp, "endTimestamp");
      }
      if (Object.keys(timestamps).length) normalized.timestamps = timestamps;
      if (activity.buttons !== undefined) {
        if (!Array.isArray(activity.buttons) || activity.buttons.length > 2) {
          throw new TypeError("RPC activity buttons must contain at most two items");
        }
        normalized.buttons = activity.buttons.map((button) => {
          if (!isRecord(button)) throw new TypeError("RPC activity button must be an object");
          return {
            label: requireNonEmptyString(button.label, "button label"),
            url: requireNonEmptyString(button.url, "button url"),
          };
        });
      }
      await expose.invoke<void>("rpc.dispatch", ["SET_ACTIVITY", { activity: normalized }]);
    },
    async clearActivity() {
      await expose.invoke<void>("rpc.dispatch", ["SET_ACTIVITY", { activity: null }]);
    },
  };
}
