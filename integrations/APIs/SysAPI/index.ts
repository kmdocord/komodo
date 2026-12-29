import type { ExposeAPI } from "../ExposeAPI/index";
import type { SysAPI, SystemNotification, TrayAction, TrayMenuItem } from "./types";
import { isRecord, requireNonEmptyString, requireString } from "../shared";

function validateMenu(items: readonly TrayMenuItem[], depth = 0): void {
  if (!Array.isArray(items)) throw new TypeError("tray menu must be an array");
  if (depth > 8) throw new RangeError("tray menu is nested too deeply");
  const ids = new Set<string>();
  for (const item of items) {
    if (!isRecord(item)) throw new TypeError("tray menu contains an invalid item");
    const record = item as Record<string, unknown>;
    const id = requireNonEmptyString(record.id, "tray item id");
    requireString(record.label, "tray item label");
    if (ids.has(id)) throw new TypeError(`tray menu repeats item id ${id}`);
    ids.add(id);
    if (record.enabled !== undefined && typeof record.enabled !== "boolean") {
      throw new TypeError("tray item enabled must be a boolean");
    }
    if (record.checked !== undefined && typeof record.checked !== "boolean") {
      throw new TypeError("tray item checked must be a boolean");
    }
    if (record.children !== undefined) {
      if (!Array.isArray(record.children))
        throw new TypeError("tray item children must be an array");
      validateMenu(record.children as TrayMenuItem[], depth + 1);
    }
  }
}

export function createSysAPI(expose: ExposeAPI): SysAPI {
  return {
    notify(notification: SystemNotification) {
      if (!isRecord(notification)) throw new TypeError("notification must be an object");
      requireString(notification.title, "notification.title");
      requireString(notification.body, "notification.body");
      if (notification.icon !== undefined) requireString(notification.icon, "notification.icon");
      if (notification.silent !== undefined && typeof notification.silent !== "boolean") {
        throw new TypeError("notification.silent must be a boolean");
      }
      expose.invoke<void>("ui.window-state", [
        "notify",
        notification.title,
        notification.body,
        notification.icon,
        notification.silent ?? false,
      ]);
    },
    setTrayMenu(items) {
      validateMenu(items);
      expose.invoke<void>("ui.window-state", ["tray.set", items]);
    },
    clearTrayMenu() {
      expose.invoke<void>("ui.window-state", ["tray.clear"]);
    },
    onTrayAction(listener) {
      if (typeof listener !== "function") throw new TypeError("tray listener must be a function");
      return expose.subscribe("ui.window-state", (event) => {
        if (!isRecord(event) || event.type !== "tray.action" || !isRecord(event.action)) return;
        if (typeof event.action.id === "string") listener({ id: event.action.id });
      });
    },
  };
}
