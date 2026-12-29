# MessagingAPI development

`onChannel(channelId, listener)` filters the shared message subscription by channel without creating an additional Phoenix hook.

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

| Hook             | Pattern                                 | Hook address | ABI             |
| ---------------- | --------------------------------------- | ------------ | --------------- |
| `messaging.send` | `0xbbe1e2e` (90 bytes, addend 0, 1 hit) | `0xbbe1e2e`  | detour / sysv64 |
