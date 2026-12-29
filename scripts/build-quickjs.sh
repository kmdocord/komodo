#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "$0")/.." && pwd)
output_dir="$root_dir/.kmdo/quickjs-build"
rm -f "$root_dir/komodo-sidecar"
rm -rf "$output_dir"
mkdir -p "$output_dir"

common_flags=(-Os -D_GNU_SOURCE -I"$root_dir/vendor/quickjs")
core_sources=(dtoa.c libregexp.c libunicode.c quickjs.c quickjs-libc.c)
core_pic_objects=()

for source in "${core_sources[@]}"; do
  pic_object="$output_dir/${source%.c}.pic.o"
  clang "${common_flags[@]}" -fPIC -c "$root_dir/vendor/quickjs/$source" -o "$pic_object"
  core_pic_objects+=("$pic_object")
done

sidecar_flags=(-std=c11 -Wall -Wextra -Werror -Os -D_GNU_SOURCE \
  -fPIC -I"$root_dir/vendor/quickjs" -I"$root_dir/quickjs" -I"$root_dir/sidecar")
clang "${sidecar_flags[@]}" -Wno-unused-function \
  -c "$root_dir/sidecar/hooks.c" -o "$output_dir/hooks.o"
sidecar_sources=(
  "$root_dir/sidecar/sha256.c"
  "$root_dir/sidecar/bridge.c"
  "$root_dir/sidecar/quickjs/adapter.c"
)
sidecar_objects=("$output_dir/hooks.o")
for source in "${sidecar_sources[@]}"; do
  object="$output_dir/$(basename "${source%.c}").o"
  clang "${sidecar_flags[@]}" -c "$source" -o "$object"
  sidecar_objects+=("$object")
done

if [[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]]; then
  agent_name="libkomodo-agent.so"
  agent_link_flags=(-shared -fuse-ld=mold -Wl,-z,relro,-z,now -Wl,-soname,libkomodo-agent.so)
elif [[ "$(uname -s)" == "Darwin" && "$(uname -m)" == "x86_64" ]]; then
  agent_name="libkomodo-agent.dylib"
  agent_link_flags=(-dynamiclib -Wl,-install_name,@rpath/libkomodo-agent.dylib)
else
  echo "Embedded Phoenix hooks currently require an x86_64 Linux or macOS host" >&2
  exit 1
fi

if [[ -n "${agent_name:-}" ]]; then
  clang "${sidecar_flags[@]}" -Wno-unused-function -DKOMODO_EMBEDDED_RUNTIME \
    -c "$root_dir/sidecar/quickjs/main.c" -o "$output_dir/main-embedded.o"
  clang "${sidecar_flags[@]}" -c "$root_dir/sidecar/quickjs/embedded.c" \
    -o "$output_dir/embedded.o"
  agent_objects=(
    "$output_dir/hooks.o"
    "$output_dir/sha256.o"
    "$output_dir/bridge.o"
    "$output_dir/adapter.o"
    "$output_dir/main-embedded.o"
    "$output_dir/embedded.o"
  )
  clang "${agent_link_flags[@]}" -s \
    "${core_pic_objects[@]}" "${agent_objects[@]}" \
    -lm -ldl -pthread -o "$output_dir/$agent_name"
fi

ar rcs "$output_dir/libkomodo_qjs_adapter.a" \
  "$output_dir/adapter.o" "$output_dir/hooks.o" "$output_dir/bridge.o" "$output_dir/sha256.o"
