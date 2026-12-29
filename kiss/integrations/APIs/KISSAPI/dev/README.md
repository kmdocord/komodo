# KISSAPI development

KISS is the Komodo Integration Styling System. It styles existing GPUI element trees.

```kiss
theme "soft-nord" {
  target "gpui"
  token "surface" "#3b4252"
  token "text" "#eceff4"

  rule "section" {
    background "$surface"
    color "$text"
    radius 12
    padding 12 16
  }
}
```

Load `@crit/KISSAPI` from `kmdo.apis.get`, parse a theme with `kiss.parse(source)`, then apply it with `kiss.apply(theme, elements)`.