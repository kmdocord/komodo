import type { KmdoClientAPI } from "@kmdo/types";
import definePlugin from "@utils/types";

export function activate(kmdo: KmdoClientAPI): () => void {
  let unregister: () => void = () => undefined;

  const registerPage = () =>
    kmdo.ui.registerSettingsPage({
      id: "kmdo.plugins",
      title: "Komodo Plugins",
      icon: "komodo",
      render: () => {
        const plugins = kmdo.plugins.list();
        if (!plugins.length) {
          return [kmdo.ui.section("Your plugins", kmdo.ui.text("No plugins are loaded yet."))];
        }
        return [
          kmdo.ui.section(
            "Your plugins",
            kmdo.ui.text("Toggle a plugin to reload it in the sidecar."),
            ...plugins.flatMap((plugin) => [
              kmdo.ui.row(
                kmdo.ui.column(
                  kmdo.ui.text(plugin.name),
                  kmdo.ui.text(plugin.description ?? plugin.id, {
                    tone: "muted",
                  }),
                ),
                kmdo.ui.button(
                  plugin.enabled ? "Turn off" : "Turn on",
                  `plugin.toggle:${encodeURIComponent(plugin.id)}`,
                  { intent: "primary" },
                ),
                kmdo.ui.button("Reload", `plugin.reload:${encodeURIComponent(plugin.id)}`),
              ),
            ]),
            kmdo.ui.button("Refresh plugin list", "plugin.refresh"),
          ),
        ];
      },
      async onAction(action) {
        if (action === "plugin.refresh") {
          await kmdo.plugins.refresh();
        } else if (action.startsWith("plugin.toggle:")) {
          const id = decodeURIComponent(action.slice("plugin.toggle:".length));
          const current = kmdo.plugins.list().find((item) => item.id === id);
          if (current?.enabled) await kmdo.plugins.disable(id);
          else if (current) await kmdo.plugins.enable(id);
        } else if (action.startsWith("plugin.reload:")) {
          await kmdo.plugins.reload(decodeURIComponent(action.slice("plugin.reload:".length)));
        } else {
          return;
        }
        unregister();
        unregister = registerPage();
      },
    });

  unregister = registerPage();
  return () => unregister();
}

export default definePlugin({
  name: "Komodo Plugins",
  description: "Manage user plugins from Discord settings.",
  start: activate,
});
