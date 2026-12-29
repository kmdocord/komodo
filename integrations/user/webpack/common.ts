import type { ContextMenuItem } from "../utils/types";

export const Menu = Object.freeze({
  MenuItem(input: ContextMenuItem): ContextMenuItem {
    if (!input || typeof input.id !== "string" || typeof input.label !== "string" ||
        typeof input.action !== "function") {
      throw new TypeError("MenuItem needs an id, label, and action callback");
    }
    return input;
  },
});
