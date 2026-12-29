#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
android_home=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
ndk_dir=${ANDROID_NDK_HOME:-}
if [[ -z "$ndk_dir" && -n "$android_home" ]]; then
  ndk_dir=$(find "$android_home/ndk" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | sort -V | tail -n 1)
fi
if [[ -z "$ndk_dir" || ! -d "$ndk_dir/toolchains/llvm/prebuilt/linux-x86_64" ]]; then
  echo "Set ANDROID_NDK_HOME or install the Android NDK in ANDROID_HOME/ndk" >&2
  exit 1
fi

api=${ANDROID_API_LEVEL:-28}
toolchain="$ndk_dir/toolchains/llvm/prebuilt/linux-x86_64/bin"
cc="$toolchain/aarch64-linux-android${api}-clang"
if [[ ! -x "$cc" ]]; then
  echo "Android NDK compiler not found for API $api" >&2
  exit 1
fi

output_dir="$root_dir/.kmdo/build/android/runtime"
rm -rf "$output_dir"
mkdir -p "$output_dir"

common_flags=(-Os -fPIC -D_GNU_SOURCE -D__ANDROID__ -I"$root_dir/vendor/quickjs")
core_objects=()
for source in dtoa.c libregexp.c libunicode.c quickjs.c quickjs-libc.c; do
  object="$output_dir/${source%.c}.o"
  "$cc" "${common_flags[@]}" -c "$root_dir/vendor/quickjs/$source" -o "$object"
  core_objects+=("$object")
done

sidecar_flags=(-std=c11 -Wall -Wextra -Werror -Os -fPIC -D_GNU_SOURCE -D__ANDROID__ \
  -I"$root_dir/vendor/quickjs" -I"$root_dir/quickjs" -I"$root_dir/sidecar")
sidecar_sources=(
  "$root_dir/sidecar/hooks.c"
  "$root_dir/sidecar/sha256.c"
  "$root_dir/sidecar/bridge.c"
  "$root_dir/sidecar/quickjs/adapter.c"
  "$root_dir/sidecar/quickjs/main.c"
  "$root_dir/sidecar/quickjs/embedded.c"
)
sidecar_objects=()
for source in "${sidecar_sources[@]}"; do
  object="$output_dir/$(basename "${source%.c}").o"
  "$cc" "${sidecar_flags[@]}" -Wno-unused-function -DKOMODO_EMBEDDED_RUNTIME \
    -c "$source" -o "$object"
  sidecar_objects+=("$object")
done
"$cc" -fPIC -c "$root_dir/sidecar/hooks_aarch64.S" -o "$output_dir/hooks_aarch64.o"

"$cc" -shared -Wl,-z,relro,-z,now -Wl,-soname,libkomodo-agent.so \
  "${core_objects[@]}" "${sidecar_objects[@]}" "$output_dir/hooks_aarch64.o" \
  -lm -ldl -pthread -o "$output_dir/libkomodo-agent.so"
file "$output_dir/libkomodo-agent.so"
