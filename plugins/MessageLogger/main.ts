import type { KmdoClientAPI } from "@kmdo/types";
import definePlugin from "@utils/types";

interface Attachment {
  filename: string;
  url: string;
  contentType?: string;
}

interface LoggedMessage {
  id: string;
  channelId: string;
  guildId?: string;
  guildName?: string;
  channelName?: string;
  authorId: string;
  authorTag: string;
  content: string;
  timestamp: string;
  attachments: Attachment[];
}

const ROOT = "KomodoMessageLogs";

function record(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function text(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function safeName(value: string): string {
  const cleaned = value
    .normalize("NFKC")
    .replace(/[\\/:*?"<>|\u0000-\u001f]/g, "_")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/[. ]+$/g, "")
    .slice(0, 96);
  if (!cleaned) return "unknown";
  return /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i.test(cleaned)
    ? `_${cleaned}`
    : cleaned;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function encodeUtf8(value: string): Uint8Array {
  const encoded = encodeURIComponent(value);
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

function parseMessage(
  value: unknown,
  names: ReadonlyMap<string, string>,
  channels: ReadonlyMap<string, string>,
): LoggedMessage | undefined {
  const source = record(value);
  const author = record(source?.author);
  const id = text(source?.id);
  const channelId = text(source?.channel_id);
  const authorId = text(author?.id);
  if (!id || !channelId || !authorId) return undefined;
  const guildId = text(source?.guild_id) || undefined;
  const attachments: Attachment[] = [];
  if (Array.isArray(source?.attachments)) {
    for (const candidate of source.attachments) {
      const item = record(candidate);
      const url = text(item?.url);
      if (!url) continue;
      attachments.push({
        filename: text(item?.filename, `attachment-${attachments.length + 1}`),
        url,
        ...(typeof item?.content_type === "string" ? { contentType: item.content_type } : {}),
      });
    }
  }
  const username = text(author?.global_name, text(author?.username, authorId));
  return {
    id,
    channelId,
    ...(guildId ? { guildId, guildName: names.get(guildId) } : {}),
    channelName: channels.get(channelId),
    authorId,
    authorTag: text(author?.username, username),
    content: text(source?.content),
    timestamp: text(source?.timestamp, new Date().toISOString()),
    attachments,
  };
}

function parsePatch(
  previous: LoggedMessage | undefined,
  value: unknown,
  names: ReadonlyMap<string, string>,
  channels: ReadonlyMap<string, string>,
): LoggedMessage | undefined {
  const source = record(value);
  if (!source) return undefined;
  const merged: Record<string, unknown> = { ...source };
  if (previous) {
    merged.id ??= previous.id;
    merged.channel_id ??= previous.channelId;
    merged.guild_id ??= previous.guildId;
    merged.author ??= { id: previous.authorId, username: previous.authorTag };
    merged.content ??= previous.content;
    merged.timestamp ??= previous.timestamp;
    merged.attachments ??= previous.attachments.map((item) => ({
      filename: item.filename,
      url: item.url,
      content_type: item.contentType,
    }));
  }
  return parseMessage(merged, names, channels);
}

export function activate(kmdo: KmdoClientAPI): () => void {
  const messages = new Map<string, LoggedMessage>();
  const guildNames = new Map<string, string>();
  const channelNames = new Map<string, string>();
  const unsubscribers: Array<() => void> = [];

  const basePath = (message: LoggedMessage) => {
    const guild = message.guildId
      ? `${safeName(message.guildName ?? `server-${message.guildId}`)}--${safeName(message.guildId)}`
      : "Direct Messages";
    const channel = `${safeName(message.channelName ?? `channel-${message.channelId}`)}--${safeName(message.channelId)}`;
    return `${ROOT}/${guild}/${channel}`;
  };

  const save = async (message: LoggedMessage, reason: "received" | "deleted" | "edited") => {
    const folder = basePath(message);
    const userFolder = `${folder}/${safeName(message.authorTag)}--${safeName(message.authorId)}`;
    const mediaLinks: string[] = [];
    for (const [index, attachment] of message.attachments.entries()) {
      const fileName = `${safeName(message.id)}-${String(index + 1).padStart(2, "0")}-${safeName(attachment.filename)}`;
      const mediaPath = `${userFolder}/${fileName}`;
      try {
        const response = await kmdo.net.get(attachment.url);
        if (response.status < 200 || response.status >= 300) continue;
        await kmdo.fs.write(mediaPath, response.body);
        mediaLinks.push(
          `<li><a href="${escapeHtml(fileName)}">${escapeHtml(attachment.filename)}</a></li>`,
        );
      } catch {
        mediaLinks.push(`<li>${escapeHtml(attachment.filename)} (download failed)</li>`);
      }
    }
    const mediaSection = mediaLinks.length ? `<h2>Files</h2><ul>${mediaLinks.join("")}</ul>` : "";

    const html = `
    <!doctype html>
    <html lang="en">
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width">
      <title>Message ${escapeHtml(message.id)}</title>
      <style>
        body {
          font: 16px system-ui, sans-serif;
          max-width: 48rem;
          margin: 3rem auto;
          padding: 0 1rem;
          color: #d8dee9;
          background: #2e3440
        }
        article {
          padding: 1.25rem;
          border: 1px solid #4c566a;
          border-radius: 1rem;
          background: #3b4252
        }
        small {
          color: #a3b0c2;
        }
        pre {
          white-space: pre-wrap;
          overflow-wrap: anywhere
        }
      </style>
      <article>
        <small>${escapeHtml(reason)} - ${escapeHtml(message.timestamp)} - ${escapeHtml(message.guildName ?? "Direct message")} / ${escapeHtml(message.channelName ?? message.channelId)}</small>
        <h1>${escapeHtml(message.authorTag)}</h1>
        <pre>${escapeHtml(message.content)}</pre>
        ${mediaSection}
        <small>Message ID ${escapeHtml(message.id)}</small>
      </article>
    </html>`;
    await kmdo.fs.write(`${userFolder}/${message.id}-${reason}.html`, encodeUtf8(html));
  };

  const onCreate = (event: { payload: unknown }) => {
    const message = parseMessage(event.payload, guildNames, channelNames);
    if (!message) return;
    messages.set(message.id, message);
    void save(message, "received").catch(() => undefined);
  };
  const onUpdate = (event: { payload: unknown }) => {
    const source = record(event.payload);
    const id = text(source?.id);
    const message = parsePatch(messages.get(id), event.payload, guildNames, channelNames);
    if (message) messages.set(message.id, message);
  };
  const onGuild = (event: { payload: unknown }) => {
    const guild = record(event.payload);
    const id = text(guild?.id);
    const name = text(guild?.name);
    if (id && name) guildNames.set(id, name);
    if (Array.isArray(guild?.channels))
      for (const value of guild.channels) {
        const channel = record(value);
        const channelId = text(channel?.id);
        const channelName = text(channel?.name);
        if (channelId && channelName) channelNames.set(channelId, channelName);
      }
  };
  const onChannel = (event: { payload: unknown }) => {
    const channel = record(event.payload);
    const id = text(channel?.id);
    const name = text(channel?.name);
    if (id && name) channelNames.set(id, name);
  };

  unsubscribers.push(
    kmdo.gateway.on("MESSAGE_CREATE", onCreate),
    kmdo.gateway.on("MESSAGE_UPDATE", onUpdate),
    kmdo.gateway.on("MESSAGE_DELETE", onUpdate),
    kmdo.gateway.on("GUILD_CREATE", onGuild),
    kmdo.gateway.on("CHANNEL_CREATE", onChannel),
  );
  unsubscribers.push(
    kmdo.commands.register({
      name: "kmdo-log-mark-deleted",
      description: "Export a cached message that was deleted",
      async execute(_context, args) {
        const messageId = args[0];
        if (!messageId) return "Add a message ID to mark it as deleted.";
        const message = messages.get(messageId);
        if (!message) return "That message is not in the logger's recent cache.";
        await save(message, "deleted");
        return "Deleted message exported.";
      },
    }),
  );
  unsubscribers.push(
    kmdo.commands.register({
      name: "kmdo-log-record-edit",
      description: "Export the latest cached version of an edited message",
      async execute(_context, args) {
        const messageId = args[0];
        if (!messageId) return "Add a message ID to record its edit.";
        const message = messages.get(messageId);
        if (!message) return "That message is not in the logger's recent cache.";
        await save(message, "edited");
        return "Edited message exported.";
      },
    }),
  );
  unsubscribers.push(
    kmdo.ui.registerSettingsPage({
      id: "kmdo.message-logger",
      title: "Message Logger",
      icon: "archive",
      render: () => [
        kmdo.ui.section(
          "Message exports",
          kmdo.ui.text(`Received messages are saved under ${ROOT}.`),
          kmdo.ui.text(
            "Deleted and edited messages are exported only when marked with the logger commands.",
          ),
          kmdo.ui.text(
            "Use /kmdo-log-mark-deleted <message ID> or /kmdo-log-record-edit <message ID>.",
            { tone: "muted" },
          ),
        ),
      ],
    }),
  );

  return () => {
    for (const unsubscribe of unsubscribers.reverse()) unsubscribe();
    messages.clear();
  };
}

export default definePlugin({
  name: "Message Logger",
  description: "Save selected message history and media to local files.",
  start: activate,
});
