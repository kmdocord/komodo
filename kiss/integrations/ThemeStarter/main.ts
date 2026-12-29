import type { KmdoClientAPI } from "../../../types/index";
import type { KISSAPI } from "../APIs/KISSAPI/index";

const source = `theme "soft-nord" {
  target "gpui"
  token "surface" "#3b4252"
  token "text" "#eceff4"
  token "accent" "#88c0d0"

  rule "section.kiss-theme" {
    background "$surface"
    color "$text"
    border "$accent"
    radius 12
    padding 12 16
    gap 8
  }

  rule "button.kiss-action" {
    background "$accent"
    color "$surface"
    radius 8
    padding 8 12
  }
}`;

export function activate(kmdo: KmdoClientAPI): () => void {
  const kiss = kmdo.apis.get("@crit/KISSAPI") as KISSAPI;
  if (!kiss) throw new Error("The KISS API plugin is not available");
  const theme = kiss.parse(source);
  return kmdo.ui.registerSettingsPage({
    id: "kiss.theme-starter",
    title: "KISS Theme Starter",
    icon: "palette",
    render: () => {
      return kiss.apply(theme, []);
    },
    onAction(action) {
      if (action === "kiss.sample") kmdo.ui.notify("KISS", "The theme is applied to this page.");
    },
  });
}
