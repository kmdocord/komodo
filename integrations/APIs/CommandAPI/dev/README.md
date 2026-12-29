# CommandAPI development

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook               | Pattern                                  | Hook address | ABI             |
| ------------------ | ---------------------------------------- | ------------ | --------------- |
| `command.registry` | `0xea53c71` (80 bytes, addend 46, 1 hit) | `0xea53c9f`  | detour / sysv64 |
