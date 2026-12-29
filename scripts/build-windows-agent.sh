#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
toolchain_root=${KMDO_TOOLCHAIN_ROOT:-"$root_dir/.kmdo/toolchain"}
compiler=${KMDO_WINDOWS_CC:-"$toolchain_root/llvm-mingw/bin/x86_64-w64-mingw32-clang"}
output_dir="$root_dir/.kmdo/quickjs-build-windows"
mkdir -p "$output_dir"
if [[ ! -x "$compiler" ]]; then
  echo "Windows compiler not found at $compiler. Run just windows-toolchain first." >&2
  exit 1
fi

common_flags=(-Os -D_GNU_SOURCE -I"$root_dir/quickjs")
sidecar_flags=(-std=c11 -Wall -Wextra -Werror -Os -D_GNU_SOURCE
  -I"$root_dir/quickjs" -I"$root_dir/sidecar")
core_objects=()
for source in dtoa.c libregexp.c libunicode.c quickjs.c quickjs-libc.c; do
  object="$output_dir/${source%.c}.o"
  "$compiler" "${common_flags[@]}" -c "$root_dir/quickjs/$source" -o "$object"
  core_objects+=("$object")
done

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
  "$compiler" "${sidecar_flags[@]}" -Wno-unused-function \
    -DKOMODO_EMBEDDED_RUNTIME -c "$source" -o "$object"
  sidecar_objects+=("$object")
done

"$compiler" -shared -static-libgcc -Wl,--export-all-symbols \
  "${core_objects[@]}" "${sidecar_objects[@]}" -lm \
  -o "$output_dir/libkomodo-agent.dll"
"$compiler" -municode -O2 "$root_dir/sidecar/windows/launcher.c" \
  -o "$output_dir/DiscordDevelopment.exe"
printf 'Built Windows x64 embedded sidecar and launcher under %s\n' "$output_dir"
