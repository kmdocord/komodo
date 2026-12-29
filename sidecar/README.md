# Komodo sidecar and KMD

```kmd
rule "command.registry" {
  target "discord-phoenix-rust-gpui"
  api "CommandAPI"
  finding "command-bar-host-dispatch"
  section ".text"

  fingerprint {
    bytes "48 8b ?? ?? e8 ?? ?? ?? ??"
  }

  uses {
    buffer_near_stack(offset_hint: 0x78)
    constant(0x10)
    calls_nearby_function
  }

  hook call_with(arg: "command-bar-host", flag: 0x10) {
    mode detour
    preset native_default
  }
}
```

```kmd
profile "UIAPI" target "discord-phoenix-rust-gpui"
import "ui-state.kmd"
context "WindowAPI"
```

```kmd
profile "UIAPI" target "discord-phoenix-rust-gpui"
context "WindowAPI"

rule "ui.window-state-reference" {
  target "discord-phoenix-rust-gpui"
  api "UIAPI"
  finding "settings-route-window-state-reference"
  uses {
    lea_xref(api: "WindowAPI", matcher: "window.state", within: 0x400)
  }
  hook detour {
    mode detour
    preset native_default
  }
}
```
