# UserAPI development

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook           | Pattern                                   | Hook address | ABI             |
| -------------- | ----------------------------------------- | ------------ | --------------- |
| `user.current` | `0x17b7d198` (86 bytes, addend 62, 1 hit) | `0x17b7d1d6` | detour / sysv64 |
