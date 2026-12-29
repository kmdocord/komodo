# FSAPI development

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`).

| Hook       | Pattern                                    | Hook address | ABI             |
| ---------- | ------------------------------------------ | ------------ | --------------- |
| `fs.read`  | `0x17822520` (76 bytes, addend 0, 1 hit)   | `0x17822520` | detour / sysv64 |
| `fs.write` | `0x1782258b` (104 bytes, addend 78, 1 hit) | `0x178225d9` | detour / sysv64 |
