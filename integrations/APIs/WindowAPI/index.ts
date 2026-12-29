import type { WindowAPI } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asWindowState } from "../shared";

export function createWindowAPI(expose: ExposeAPI): WindowAPI {
  const state = () => {
    const result = asWindowState(expose.invoke<unknown>("window.state", []));
    if (!result) throw new TypeError("window.state did not return a valid window state");
    return result;
  };
  return {
    state,
    isFocused() {
      return state().focused;
    },
    isMaximized() {
      return state().maximized;
    },
    minimize() {
      expose.invoke<void>("window.controls", ["minimize"]);
    },
    maximize() {
      expose.invoke<void>("window.controls", ["maximize"]);
    },
    restore() {
      expose.invoke<void>("window.controls", ["restore"]);
    },
  };
}
