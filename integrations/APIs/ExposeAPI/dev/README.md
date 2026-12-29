# ExposeAPI development.

`8966d498ad134449ec0987225a34f22aee56391028b2d482d335048b0b15fa4f` (ELF64 x86_64 PIE, `.text` @ `0xae54e80`)

# Platform matcher profiles

Keep each architecture profile inside this API folder. The default
`matchers.kmd` profile targets x86_64. A Phoenix Android ARM64 profile belongs
in `android-arm64/matchers.kmd` and starts with `architecture aarch64`. KMD
imports must stay inside this API folder and match the profile architecture.

The ARM64 planner currently accepts instruction-aligned sites that can use a
direct branch to the trampoline and whose stolen instructions do not use
PC-relative addressing. It rejects other instructions during patch planning
instead of copying them with stale addresses.
