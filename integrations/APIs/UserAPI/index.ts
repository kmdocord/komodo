import type { FriendEvent, UserAPI, User, UserReaction } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import {
  asGatewayEvent,
  asUser,
  createSharedSubscription,
  isRecord,
  requireNonEmptyString,
} from "../shared";

export function createUserAPI(expose: ExposeAPI): UserAPI {
  const messageId = (value: string) => requireNonEmptyString(value, "message id");
  const emoji = (value: string) => requireNonEmptyString(value, "emoji");
  const friendEvent = (value: unknown): FriendEvent | undefined => {
    if (!isRecord(value)) return undefined;
    const userId = typeof value.user_id === "string" ? value.user_id : value.id;
    if (typeof userId !== "string" || !userId) return undefined;
    return {
      userId,
      ...(typeof value.channel_id === "string" ? { channelId: value.channel_id } : {}),
    };
  };
  const subscribeGateway = createSharedSubscription((dispatch) =>
    expose.subscribe("gateway.dispatch", (rawEvent) => {
      const event = asGatewayEvent(rawEvent);
      if (event) dispatch(event.name, event.payload);
    }),
  );
  const subscribeFriendEvent = (
    eventName: string,
    listener: (event: FriendEvent) => void,
    onlyFriends = false,
  ) =>
    subscribeGateway((name, payload) => {
      if (name !== eventName) return;
      const event = friendEvent(payload);
      if (!event) return;
      if (!onlyFriends) {
        listener(event);
        return;
      }
      void Promise.resolve(expose.invoke<unknown>("user.current", ["friends.has", event.userId]))
        .then((result: unknown) => {
          if (result === true) listener(event);
        })
        .catch((error: unknown) => console.log("Friend typing lookup failed", error));
    });
  const asReactions = (value: unknown): readonly UserReaction[] => {
    if (!Array.isArray(value)) throw new TypeError("user.reactions did not return a list");
    return value.map((item): UserReaction => {
      if (typeof item !== "object" || item === null) throw new TypeError("Invalid reaction entry");
      const record = item as Record<string, unknown>;
      if (
        typeof record.emoji !== "string" ||
        typeof record.count !== "number" ||
        typeof record.reacted !== "boolean"
      ) {
        throw new TypeError("Invalid reaction entry");
      }
      const users =
        Array.isArray(record.users) && record.users.every((user) => typeof user === "string")
          ? (record.users as string[])
          : undefined;
      return {
        emoji: record.emoji,
        count: record.count,
        reacted: record.reacted,
        ...(users ? { users } : {}),
      };
    });
  };
  return {
    current() {
      const result = expose.invoke<unknown>("user.current", []);
      if (result === undefined || result === null) return undefined;
      const user = asUser(result);
      if (!user) throw new TypeError("user.current did not return a valid user");
      return user;
    },
    async get(id) {
      requireNonEmptyString(id, "user id");
      const result = await expose.invoke<unknown>("user.current", ["get", id]);
      if (result === undefined || result === null) return undefined;
      const user = asUser(result);
      if (!user) throw new TypeError("user.current did not return a valid user");
      return user;
    },
    async friends() {
      const result = await expose.invoke<unknown>("user.current", ["friends.list"]);
      if (!Array.isArray(result)) throw new TypeError("user.friends.list did not return a list");
      return result.map((value): User => {
        const user = asUser(value);
        if (!user) throw new TypeError("user.friends.list returned an invalid user");
        return user;
      });
    },
    async isFriend(id) {
      requireNonEmptyString(id, "user id");
      const result = await expose.invoke<unknown>("user.current", ["friends.has", id]);
      if (typeof result !== "boolean")
        throw new TypeError("user.friends.has did not return a boolean");
      return result;
    },
    onFriendAdded(listener) {
      if (typeof listener !== "function") throw new TypeError("friend listener must be a function");
      return subscribeFriendEvent("RELATIONSHIP_ADD", listener);
    },
    onFriendRemoved(listener) {
      if (typeof listener !== "function") throw new TypeError("friend listener must be a function");
      return subscribeFriendEvent("RELATIONSHIP_REMOVE", listener);
    },
    onFriendTyping(listener) {
      if (typeof listener !== "function") throw new TypeError("friend listener must be a function");
      return subscribeFriendEvent("TYPING_START", listener, true);
    },
    async reactions(id) {
      messageId(id);
      return asReactions(await expose.invoke<unknown>("user.current", ["reactions", id]));
    },
    async react(id, value) {
      messageId(id);
      emoji(value);
      await expose.invoke<void>("user.current", ["reaction.add", id, value]);
    },
    async unreact(id, value) {
      messageId(id);
      emoji(value);
      await expose.invoke<void>("user.current", ["reaction.remove", id, value]);
    },
    async hasReacted(id, value) {
      messageId(id);
      emoji(value);
      const result = await expose.invoke<unknown>("user.current", ["reaction.has", id, value]);
      if (typeof result !== "boolean")
        throw new TypeError("user.reaction.has did not return a boolean");
      return result;
    },
  };
}
