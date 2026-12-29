set shell := ["bash", "-cu"]

quickjs:
    ./scripts/build-quickjs.sh

windows-toolchain:
    ./scripts/build-windows-toolchain.sh

windows-sdk:
    node scripts/bootstrap-windows-sdk.mjs

windows-target: windows-toolchain
    ./scripts/build-windows-agent.sh

windows-dev: windows-toolchain windows-sdk
    @echo "Windows x64 and ARM64 toolchain and SDK are ready under .kmdo/toolchain"

android-agent:
    ./scripts/build-android-agent.sh

kmdo-devtools:
    cargo build --features gpui-inspector --manifest-path injectables/kmdo-devtools/Cargo.toml

capstone-backend:
    CCACHE_DISABLE=1 CC=clang CXX=clang++ cmake -S sidecar/capstone-backend -B .kmdo/capstone-backend
    cmake --build .kmdo/capstone-backend -j 4

kmd-native:
    node scripts/build-kmd-native.mjs

build: quickjs
    node bin/kmdo.mjs build

format:
    node bin/kmdo.mjs repo fmt

test-hooks:
    mkdir -p .kmdo
    gcc -std=c11 -Wall -Wextra -Werror -O2 -I sidecar sidecar/hooks.c sidecar/test-hooks.c -o .kmdo/test-hooks
    .kmdo/test-hooks

test-bridge: quickjs
    @mkdir -p .kmdo
    clang -std=c11 -Wall -Wextra -Werror -Os -D_GNU_SOURCE -I vendor/quickjs -I sidecar \
      -c sidecar/test-bridge.c -o .kmdo/quickjs-build/test-bridge.o
    clang -fuse-ld=mold .kmdo/quickjs-build/test-bridge.o \
      .kmdo/quickjs-build/dtoa.pic.o .kmdo/quickjs-build/libregexp.pic.o \
      .kmdo/quickjs-build/libunicode.pic.o .kmdo/quickjs-build/quickjs.pic.o \
      .kmdo/quickjs-build/quickjs-libc.pic.o .kmdo/quickjs-build/sha256.o \
      .kmdo/quickjs-build/hooks.o .kmdo/quickjs-build/bridge.o \
      .kmdo/quickjs-build/adapter.o -lm -ldl -pthread -o .kmdo/test-bridge
    .kmdo/test-bridge

clean:
    rm -rf .kmdo/build .kmdo/quickjs-build komodo-sidecar

push:
    npm publish --registry="${CODEBERG_NPM_REGISTRY:-https://codeberg.org/api/packages/Kmdo/npm/}"
