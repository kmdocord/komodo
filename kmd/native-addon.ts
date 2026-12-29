import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { KmdProfile } from "./matcher-model";

interface KmdNativeAddon {
  parse(source: string, api: string, target: string): KmdProfile;
  load(entry: string, root: string, api: string, target: string): KmdProfile;
  overlay(profile: KmdProfile, matcherId: string, replacement: KmdProfile["matchers"][number]): KmdProfile;
  replaceMatchers(profile: KmdProfile, matchers: KmdProfile["matchers"]): KmdProfile;
}

type KmdMatcher = KmdProfile["matchers"][number];

const require = createRequire(import.meta.url);
const addonPath =
  process.env.KMDO_KMD_NAPI ??
  path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "../.kmdo/kmd-napi.node",
  );
let addon: KmdNativeAddon | undefined;

function nativeAddon(): KmdNativeAddon {
  if (addon) return addon;
  if (!existsSync(addonPath)) {
    if (process.env.KMDO_KMD_NAPI)
      throw new Error(`KMDO_KMD_NAPI does not point to a file: ${addonPath}`);
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const buildScript = path.join(root, "scripts", "build-kmd-native.mjs");
    const result = spawnSync(process.execPath, [buildScript], {
      cwd: root,
      stdio: "inherit",
      env: { ...process.env, CCACHE_DISABLE: "1" },
    });
    if (result.error) throw result.error;
    if (result.status !== 0)
      throw new Error(`KMD native build failed with exit code ${result.status ?? "unknown"}`);
  }
  if (!existsSync(addonPath)) throw new Error(`KMD native build did not create ${addonPath}`);
  addon = require(addonPath) as KmdNativeAddon;
  return addon;
}

export function parseKmdNative(
  source: string,
  defaults: { api?: string; target?: string } = {},
): KmdProfile {
  return nativeAddon().parse(
    source,
    defaults.api ?? "UIAPI",
    defaults.target ?? "discord-phoenix-rust-gpui",
  );
}

export function loadKmdNativeModule(
  entry: string,
  root: string,
  api = path.basename(root),
  target = "discord-phoenix-rust-gpui",
): KmdProfile {
  return nativeAddon().load(entry, root, api, target);
}

export function overlayKmdNative(
  profile: KmdProfile,
  matcherId: string,
  replacement: KmdMatcher,
): KmdProfile {
  return nativeAddon().overlay(profile, matcherId, replacement);
}

export function replaceKmdMatchersNative(
  profile: KmdProfile,
  matchers: KmdMatcher[],
): KmdProfile {
  return nativeAddon().replaceMatchers(profile, matchers);
}
