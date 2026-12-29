# KISS

applies styles to gpui trees

```ts
const kiss = kmdo.apis.get("@crit/KISSAPI");
if (!kiss) throw new Error("KISSAPI permission is missing");

const buttons = kiss.query(tree, "section.actions > button.primary, button[disabled]");
const marked = kiss.mutate(tree, "button:not([disabled])", (button) => ({
  ...button,
  className: `${button.className ?? ""} reviewed`.trim(),
}));
const detach = kiss.hook(marked, "button.reviewed", (button) => {
  console.log(`matched ${button.id ?? button.type}`);
});
detach();
```

Theme rules can quote a selector when it contains spaces or punctuation.

```kmd
theme "panels" {
  target "gpui"
  token "surface" "#3b4252"
  rule "section:has(button.primary) > text:first-child" {
    background $surface
    radius 10
  }
}
```

The user integration `@kiss/theme-starter` has a settings page that applies a small theme.
gpui type, `*`, id like `#title`, class like `.card`, or type/class combinations work somehow.

```kiss
theme "soft-nord" {
  target "gpui"
  token "surface" "#3b4252"
  token "text" "#eceff4"

  rule "section.card" {
    background "$surface"
    color "$text"
    radius 12
    padding 12 16
  }
}
```
