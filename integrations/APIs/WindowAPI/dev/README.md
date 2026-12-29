# WindowAPI development

`isFocused()` and `isMaximized()` are convenience reads from the mapped `window.state` hook.

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook              | Pattern                                   | Hook address | ABI             |
| ----------------- | ----------------------------------------- | ------------ | --------------- |
| `window.state`    | `0x15ab2bf1` (75 bytes, addend 43, 1 hit) | `0x15ab2c1c` | detour / sysv64 |
| `window.controls` | `0x165ed5e0` (121 bytes, addend 0, 1 hit) | `0x165ed5e0` | detour / sysv64 |
