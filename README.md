<img src="assets/komodo-dragon.png" alt="komodo dragon" height="60"> &emsp;&emsp; <img src="assets/komodo-wordmark.png" alt="komodo wordmark" width="300" height="60">

Icon graciously made by Phạm Thanh Lộc from The Noun Project

# kmdo

Komodo builds and patches Discord Phoenix and runs small QuickJS userplugins.

## disambiguation

komodo may refer to...

- Komodo, [the discord phoenix patcher](https://codeberg.org/Kmdo/komodo) (us) **YOU ARE HERE**
- Komodo, [the distributed fleet management tool](https://github.com/moghtech/komodo) (not us)
- Komodo, [the dragon](https://en.wikipedia.org/wiki/Komodo_dragon) (probably not us)

## license

0BSD (public domain equivalent), see [LICENSE](https://codeberg.org/Kmdo/komodo/src/branch/main/LICENSE)

## installation

```bash
curl -fsSL https://codeberg.org/Kmdo/komodo/raw/branch/main/scripts/install-toolchain.mjs | node
```

```bash
KMDO_RUNNER=node kmdo build
KMDO_RUNNER=bun kmdo build
```

## packaging

komodo is published under the codeberg registry at `@kmdo/komodo`.

## using kmdo

use `kmdo repo add <git-url-or-directory>` to register an API and integration repository, run `kmdo build` which downloads and patches Phoenix.

## contributing

avoid ai contributions, see [CONTRIBUTING.md](https://codeberg.org/Kmdo/komodo/src/branch/main/CONTRIBUTING.md)

## donating

[liberapay](https://liberapay.com/shellings/)

## commands/features

[docs](https://codeberg.org/Kmdo/komodo/src/branch/main/docs/)
