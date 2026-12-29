# Writing user plugins

User plugins are TypeScript modules built for the embedded QuickJS runtime. They use a small Vencord-like descriptor with lifecycle functions, settings, commands, and Komodo APIs. JSX is not included.

```ts
import { definePluginSettings, OptionType } from "@api/Settings";
import definePlugin from "@utils/types";

const settings = definePluginSettings({
  showAccessory: {
    type: OptionType.BOOLEAN,
    description: "Show a note for long messages",
    default: true,
  },
  prefix: {
    type: OptionType.STRING,
    description: "Prefix sent messages",
    default: "",
  },
});

export default definePlugin({
  name: "Example Plugin",
  description: "A small user plugin.",
  settings,
  commands: [
    {
      name: "hello-world",
      description: "Send a greeting",
      execute: () => ({ content: "Hello!" }),
    },
  ],
  start() {
    console.log("Example Plugin started");
  },
  stop() {
    console.log("Example Plugin stopped");
  },
});
```

Settings definitions create a plugin settings page, and command definitions register through `CommandAPI`. UI callbacks use action identifiers and a settings page `onAction` handler. The descriptor types include `contextMenus`, `onBeforeMessageSend`, and `renderMessageAccessory`, but Phoenix's context menu, message send, and accessory paths are not connected to those callbacks yet.

`Paragraph(text, options)` and `Menu.MenuItem({ id, label, action })` are JSX-free helpers for constructing plugin UI values. For available GPUI elements and API types, import `@kmdo/types` and `@kmdo/types/gpui`.
