import type { FSAPI } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asBytes, requireNonEmptyString, requireUint8Array } from "../shared";

export function createFSAPI(expose: ExposeAPI): FSAPI {
  return {
    async read(path) {
      requireNonEmptyString(path, "path");
      const result = await expose.invoke<unknown>("fs.read", [path]);
      const bytes = asBytes(result);
      if (!bytes) throw new TypeError("fs.read did not return file bytes");
      return bytes;
    },
    async write(path, bytes) {
      requireNonEmptyString(path, "path");
      requireUint8Array(bytes, "bytes");
      await expose.invoke<void>("fs.write", [path, new Uint8Array(bytes)]);
    },
  };
}
