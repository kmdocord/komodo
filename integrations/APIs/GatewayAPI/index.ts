import type { GatewayAPI, GatewayEvent } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asGatewayEvent, createSharedSubscription, requireNonEmptyString } from "../shared";

export function createGatewayAPI(expose: ExposeAPI): GatewayAPI {
  const subscribe = createSharedSubscription((dispatch) =>
    expose.subscribe("gateway.dispatch", (event) => {
      const parsed = asGatewayEvent(event);
      if (parsed) dispatch(parsed);
    }),
  );
  const on: GatewayAPI["on"] = <T = unknown>(
    name: string,
    listener: (event: GatewayEvent<T>) => void,
  ) => {
    requireNonEmptyString(name, "event name");
    if (typeof listener !== "function") throw new TypeError("listener must be a function");
    return subscribe((event) => {
      if ((event as GatewayEvent).name === name) listener(event as GatewayEvent<T>);
    });
  };
  const onAny: GatewayAPI["onAny"] = (listener) => {
    if (typeof listener !== "function") throw new TypeError("listener must be a function");
    return subscribe((event) => listener(event as GatewayEvent));
  };
  return {
    on,
    onAny,
    once<T>(name: string) {
      requireNonEmptyString(name, "event name");
      return new Promise<GatewayEvent<T>>((resolve) => {
        let unsubscribe: (() => void) | undefined;
        let delivered = false;
        unsubscribe = on<T>(name, (event) => {
          delivered = true;
          unsubscribe?.();
          resolve(event);
        });
        if (delivered) unsubscribe();
      });
    },
    state() {
      const state = expose.invoke<unknown>("gateway.dispatch", ["state"]);
      if (state !== "connected" && state !== "connecting" && state !== "disconnected") {
        throw new TypeError("gateway.dispatch returned an invalid gateway state");
      }
      return state;
    },
  };
}
