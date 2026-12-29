# NetAPI development

`get`, `post`, `put`, `patch`, and `delete` are convenience methods over the validated `request` entry point. All methods preserve the HTTP and HTTPS URL restrictions.

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook          | Pattern                                    | Hook address | ABI             |
| ------------- | ------------------------------------------ | ------------ | --------------- |
| `net.request` | `0x17771895` (121 bytes, addend 81, 1 hit) | `0x177718e6` | detour / sysv64 |
