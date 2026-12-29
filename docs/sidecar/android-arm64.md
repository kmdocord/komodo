# Android ARM64 sidecar build

Build the ARM64 Android shared library with `just android-agent`. The recipe uses the newest NDK directory under `ANDROID_HOME/ndk`. Set `ANDROID_NDK_HOME` to choose another NDK, or set `ANDROID_API_LEVEL` to choose a different minimum API level. The default is API 28.

The output is `.kmdo/build/android/runtime/libkomodo-agent.so`. It contains the QuickJS runtime, the native bridge, and the AArch64 hook entry trampoline. This confirms that the sidecar sources compile and link for Android ARM64.

The current APK builder still applies pass-through native detours and does not package or start this library. Android startup wiring needs a launcher bridge that supplies the binding and module registry paths before the dispatcher can attach. The generated library is a build artifact, not an active runtime integration.
