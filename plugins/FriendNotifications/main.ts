import type { KmdoClientAPI } from "@kmdo/types";
import definePlugin from "@utils/types";

interface FriendNotificationSettings {
  directMessages: boolean;
  friendAdded: boolean;
  friendRemoved: boolean;
  friendTyping: boolean;
}

const DEFAULTS: FriendNotificationSettings = {
  directMessages: true,
  friendAdded: true,
  friendRemoved: true,
  friendTyping: false,
};
const SETTINGS_PATH = "plugins/friend-notifications/settings.json";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function displayName(user: { globalName?: string; username: string }): string {
  return user.globalName || user.username;
}

function encodeSettings(settings: FriendNotificationSettings): Uint8Array {
  const encoded = encodeURIComponent(JSON.stringify(settings));
  const bytes: number[] = [];
  for (let index = 0; index < encoded.length; index++) {
    if (encoded[index] === "%") {
      bytes.push(Number.parseInt(encoded.slice(index + 1, index + 3), 16));
      index += 2;
    } else {
      bytes.push(encoded.charCodeAt(index));
    }
  }
  return new Uint8Array(bytes);
}

function decodeSettings(bytes: Uint8Array): FriendNotificationSettings {
  let encoded = "";
  for (const byte of bytes) encoded += `%${byte.toString(16).padStart(2, "0")}`;
  try {
    const value: unknown = JSON.parse(decodeURIComponent(encoded));
    if (!isRecord(value)) return { ...DEFAULTS };
    return {
      directMessages: value.directMessages !== false,
      friendAdded: value.friendAdded !== false,
      friendRemoved: value.friendRemoved !== false,
      friendTyping: value.friendTyping === true,
    };
  } catch {
    return { ...DEFAULTS };
  }
}

export async function activate(kmdo: KmdoClientAPI): Promise<() => void> {
  const settings = decodeSettings(await kmdo.fs.read(SETTINGS_PATH).catch(() => new Uint8Array()));
  const saveSettings = () => kmdo.fs.write(SETTINGS_PATH, encodeSettings(settings));
  const lastTypingNotice = new Map<string, number>();
  const currentUserId = kmdo.users.current()?.id;

  const disposers = [
    kmdo.gateway.on("MESSAGE_CREATE", (event) => {
      if (!settings.directMessages || !isRecord(event.payload)) return;
      const message = event.payload;
      if (message.guild_id || typeof message.channel_id !== "string") return;
      const author = isRecord(message.author) ? message.author : undefined;
      if (!author) return;
      const authorId = typeof author?.id === "string" ? author.id : undefined;
      if (!authorId || authorId === currentUserId) return;
      const authorName =
        typeof author.global_name === "string"
          ? author.global_name
          : typeof author.username === "string"
            ? author.username
            : "New message";
      const content = typeof message.content === "string" ? message.content.trim() : "";
      kmdo.sys.notify({
        title: `Message from ${authorName}`,
        body: content.slice(0, 180) || "You received a direct message.",
      });
    }),
    kmdo.users.onFriendAdded((event) => {
      if (!settings.friendAdded) return;
      void kmdo.users.get(event.userId).then((user) => {
        kmdo.sys.notify({
          title: "Friend added",
          body: user ? `${displayName(user)} is now your friend.` : "A friend was added.",
        });
      });
    }),
    kmdo.users.onFriendRemoved((event) => {
      if (!settings.friendRemoved) return;
      void kmdo.users.get(event.userId).then((user) => {
        kmdo.sys.notify({
          title: "Friend removed",
          body: user
            ? `${displayName(user)} was removed from your friends.`
            : "A friend was removed.",
        });
      });
    }),
    kmdo.users.onFriendTyping((event) => {
      if (!settings.friendTyping) return;
      const now = Date.now();
      const previous = lastTypingNotice.get(event.userId) ?? 0;
      if (now - previous < 30_000) return;
      lastTypingNotice.set(event.userId, now);
      void kmdo.users.get(event.userId).then((user) => {
        kmdo.sys.notify({
          title: user ? `${displayName(user)} is typing` : "A friend is typing",
          body: "They are active in a conversation.",
          silent: true,
        });
      });
    }),
  ];

  const unregister = kmdo.ui.registerSettingsPage({
    id: "kmdo.friend-notifications",
    title: "Friend Notifications",
    icon: "bell",
    render() {
      return [
        kmdo.ui.section(
          "Notifications",
          kmdo.ui.text("Choose which friend activity should show a desktop notification."),
          kmdo.ui.toggle("Direct messages", settings.directMessages, "notify.dm"),
          kmdo.ui.toggle("Friend added", settings.friendAdded, "notify.added"),
          kmdo.ui.toggle("Friend removed", settings.friendRemoved, "notify.removed"),
          kmdo.ui.toggle("Friend typing", settings.friendTyping, "notify.typing"),
        ),
      ];
    },
    async onAction(action, value) {
      if (typeof value !== "boolean") return;
      if (action === "notify.dm") settings.directMessages = value;
      else if (action === "notify.added") settings.friendAdded = value;
      else if (action === "notify.removed") settings.friendRemoved = value;
      else if (action === "notify.typing") settings.friendTyping = value;
      else return;
      await saveSettings();
    },
  });

  return () => {
    unregister();
    for (const dispose of disposers) dispose();
  };
}

export default definePlugin({
  name: "Friend Notifications",
  description: "Show notifications for direct messages and friend activity.",
  start: activate,
});
