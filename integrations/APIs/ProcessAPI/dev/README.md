# ProcessAPI development

`isLinux`, `isWindows`, and `isMacOS` compare the platform value from the mapped `process.info` hook.

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook           | Pattern                                    | Hook address | ABI             |
| -------------- | ------------------------------------------ | ------------ | --------------- |
| `process.info` | `0x13b41a5b` (144 bytes, addend 72, 1 hit) | `0x13b41aa3` | detour / sysv64 |
