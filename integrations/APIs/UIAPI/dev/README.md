# UIAPI development

`card(title, ...children)` creates a GPUI section with the `card` class for KISS styling. `badge(text, tone)` builds a tone-aware text primitive with a matching `badge-*` class. `updatePanel` replaces an open panel tree, and `refreshSettingsPage` rerenders a registered page. Settings pages refresh automatically after their action handler finishes.

The current `ui.window-state` matcher is not a settings registration entry point. On the downloaded Linux binary it resolves to `0xd4b7a3b`, a large settings view function without a callable ABI. `UIAPI` registration messages have no native consumer yet, which is why registered pages do not appear. `settings-navigation.kmd` records string references that can help find the actual settings menu construction path. These references are discovery points and are not patch sites.

`settings-navigation.kmd` uses `select "all"` to report each distinct containing function instead of requiring one string reference. `function_start` resolves ELF entries through `.eh_frame_hdr` and PE x64 entries through `.pdata`. Duplicate instruction interpretations inside the same containing function are collapsed.

For Phoenix hash `8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`), discovery currently finds these function entries:

| Finding | Reference | Function entry |
| --- | --- | --- |
| `UserSettingsMenu` | `0x10b1466a` | `0x10b13f18` |
| `Settings sidebar` | `0xb024bcb` | `0xb024baf` |
| `Settings sidebar` | `0x11e37cff` | `0x11e35f5e` |

These entries narrow the reverse-engineering search. They do not establish function signatures, safe detour points, or where a Komodo settings page should be inserted.

## Settings dispatch candidate

The `ui.settings-page.plugins.dispatch` query fingerprints the descriptor setup and call at `0x10b146b5`. The observed Linux x86_64 call frame is `rdi` owner/context, `rsi` pointer to a 216-byte payload, `rdx` the value loaded from `[arg2 + 0x20]`, and `rcx` a 0x32-byte metadata record. The caller also has path pointer and length in stack slots at `[rsp + 0x840]` and `[rsp + 0x848]`, plus another stack argument at `[rsp + 0x850]`.

Immediately before dispatch, the metadata record contains a pointer and length for `UserSettingsMenu` at offsets `0x10` and `0x18`, a pointer and length for `account` at `0x20` and `0x28`, and a `u16` value of `2` at `0x30`. These are caller-side observations for this Linux binary. The hook remains query-only until the callback ABI, ownership rules, and a valid way to append a descriptor have been confirmed. Do not apply the observed stack slots directly as a trampoline ABI.

The candidate target uses a RIP-relative indirect call through the GOT. The supplied target is `0x13ffef53` via GOT slot `0x1b6b14f8`. The existing trampoline planner must verify relocation reachability for each target build before this can become a detour.

No Windows, Darwin, or ARM64 signature is inferred from this x86_64 call site. Those targets need independent fingerprints and ABI evidence. The KMD development profile therefore keeps the supplied Linux candidates as discovery queries and does not declare cross-platform variants.

| Hook              | Pattern                                  | Hook address | ABI             |
| ----------------- | ---------------------------------------- | ------------ | --------------- |
| `ui.window-state` | `0xd4b7a3b` (223 bytes, addend 0, 1 hit) | `0xd4b7a3b`  | detour / sysv64 |
