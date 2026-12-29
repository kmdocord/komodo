#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
toolchain_root=${KMDO_TOOLCHAIN_ROOT:-"$root_dir/.kmdo/toolchain"}
source_root="$toolchain_root/src/llvm-mingw"
install_root="$toolchain_root/llvm-mingw"
llvm_mingw_ref=${KMDO_LLVM_MINGW_REF:-20261215}
cores=${KMDO_BUILD_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)}

if [[ "$(uname -s)" == "Darwin" ]]; then
  make_command=gmake
  command -v "$make_command" >/dev/null || make_command=make
else
  make_command=make
fi

for command_name in git cmake ninja python3 "$make_command"; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    echo "Missing build prerequisite $command_name" >&2
    exit 1
  fi
done

mkdir -p "$(dirname "$source_root")" "$install_root"
if [[ ! -d "$source_root/.git" ]]; then
  git clone --depth 1 --branch "$llvm_mingw_ref" \
    https://github.com/mstorsjo/llvm-mingw.git "$source_root"
else
  git -C "$source_root" fetch --depth 1 origin "$llvm_mingw_ref"
  git -C "$source_root" checkout --detach FETCH_HEAD
fi

printf 'Building LLVM-MinGW sources at %s for Windows x64 and ARM64\n' \
  "$(git -C "$source_root" rev-parse --short=12 HEAD)"
cd "$source_root"
TOOLCHAIN_ARCHS="x86_64 aarch64" \
DEFAULT_MSVCRT=ucrt \
CORES="$cores" \
  ./build-all.sh "$install_root"

for target in x86_64 aarch64; do
  compiler="$install_root/bin/${target}-w64-mingw32-clang"
  if [[ ! -x "$compiler" ]]; then
    echo "LLVM-MinGW build did not produce $compiler" >&2
    exit 1
  fi
done

printf 'Portable LLVM-MinGW toolchain is at %s\n' "$install_root"
