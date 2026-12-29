#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
toolchain_root=${KMDO_TOOLCHAIN_ROOT:-"$root_dir/.kmdo/toolchain"}
compiler=${KMDO_WINDOWS_CC:-"$toolchain_root/llvm-mingw/bin/x86_64-w64-mingw32-clang"}
output_dir="$toolchain_root/build/windows-x86_64"
output="$output_dir/libkomodo-hooks.dll"

if [[ ! -x "$compiler" ]]; then
  echo "Windows compiler not found at $compiler. Run just windows-toolchain first." >&2
  exit 1
fi

mkdir -p "$output_dir"
"$compiler" -std=c11 -Wall -Wextra -Werror -Os -shared \
  -Wl,--export-all-symbols -I"$root_dir/sidecar" \
  "$root_dir/sidecar/hooks.c" -o "$output"
printf 'Built Windows x64 hook backend at %s\n' "$output"
