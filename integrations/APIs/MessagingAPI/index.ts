import type { MessagingAPI, Message } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asMessage, createSharedSubscription, requireNonEmptyString } from "../shared";

export function createMessagingAPI(expose: ExposeAPI): MessagingAPI {
  const subscribe = createSharedSubscription((dispatch) =>
    expose.subscribe("messaging.send", (value) => {
      const message = asMessage(value);
      if (message) dispatch(message);
    }),
  );
  return {
    async send(channelId, content) {
      requireNonEmptyString(channelId, "channelId");
      requireNonEmptyString(content, "content");
      const result = await expose.invoke<unknown>("messaging.send", [channelId, content]);
      const message = asMessage(result);
      if (!message) throw new TypeError("messaging.send did not return a message");
      return message;
    },
    async get(messageId) {
      requireNonEmptyString(messageId, "messageId");
      const result = await expose.invoke<unknown>("messaging.send", ["get", messageId]);
      if (result === undefined || result === null) return undefined;
      const message = asMessage(result);
      if (!message) throw new TypeError("messaging.send did not return a valid message");
      return message;
    },
    onMessage(listener) {
      if (typeof listener !== "function") throw new TypeError("listener must be a function");
      return subscribe((message) => listener(message as Message));
    },
    onChannel(channelId, listener) {
      requireNonEmptyString(channelId, "channelId");
      if (typeof listener !== "function") throw new TypeError("listener must be a function");
      return subscribe((message) => {
        if ((message as Message).channelId === channelId) listener(message as Message);
      });
    },
  };
}
