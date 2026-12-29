import path from "node:path";
import type { KmdMatcher, KmdProfile } from "./MatcherLanguage";
import {
  loadKmdNativeModule,
  overlayKmdNative,
  replaceKmdMatchersNative,
} from "../../kmd/native-addon";

export type MatcherGenerator = (matcher: KmdMatcher) => Iterable<KmdMatcher>;

export async function loadMatcherModule(
  entryFile: string,
  apiDirectory = path.dirname(path.resolve(entryFile)),
): Promise<KmdProfile> {
  return loadKmdNativeModule(
    path.resolve(entryFile),
    path.resolve(apiDirectory),
    path.basename(apiDirectory),
  );
}

export function overlayMatcher(
  profile: KmdProfile,
  matcherId: string,
  update: (matcher: KmdMatcher) => KmdMatcher,
): KmdProfile {
  const current = profile.matchers.find((matcher) => matcher.id === matcherId);
  if (!current) throw new Error(`Overlay target was not found: ${matcherId}`);
  return overlayKmdNative(profile, matcherId, update({ ...current }));
}

export function generateMatchers(
  profile: KmdProfile,
  generator: MatcherGenerator,
): KmdProfile {
  const matchers = profile.matchers.flatMap((matcher) => [
    ...generator({ ...matcher }),
  ]);
  return replaceKmdMatchersNative(profile, matchers);
}
