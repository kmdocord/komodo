# VoiceAPI development

`setDeafened(value)` follows the existing session operation pattern used by `setMuted(value)`.

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook            | Pattern                                  | Hook address | ABI             |
| --------------- | ---------------------------------------- | ------------ | --------------- |
| `voice.session` | `0x16aa8bbc` (68 bytes, addend 6, 1 hit) | `0x16aa8bc2` | detour / sysv64 |
