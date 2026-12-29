import type { ProcessAPI } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { requireNonEmptyString } from "../shared";

export function createProcessAPI(expose: ExposeAPI): ProcessAPI {
  const platform = () => {
    const value = expose.invoke<unknown>("process.info", ["platform"]);
    return requireNonEmptyString(value, "platform");
  };
  return {
    pid() {
      const pid = expose.invoke<unknown>("process.info", ["pid"]);
      if (typeof pid !== "number" || !Number.isSafeInteger(pid) || pid <= 0) {
        throw new TypeError("process.info did not return a valid pid");
      }
      return pid;
    },
    platform,
    isLinux() {
      return platform() === "linux";
    },
    isWindows() {
      return platform() === "win32";
    },
    isMacOS() {
      return platform() === "darwin";
    },
  };
}
