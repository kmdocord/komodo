# StreamAPI development

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook             | Pattern                                   | Hook address | ABI             |
| ---------------- | ----------------------------------------- | ------------ | --------------- |
| `stream.session` | `0x1a5940b1` (118 bytes, addend 0, 1 hit) | `0x1a5940b1` | detour / sysv64 |
