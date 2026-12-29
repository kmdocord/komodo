import type { UIAPI } from "./types";
import type { GPUIElement, GPUISettingsPage } from "../../../types/gpui";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asStringMap, requireNonEmptyString, requireString } from "../shared";

function validateElements(value: unknown, depth = 0): void {
  if (!Array.isArray(value)) throw new TypeError("UI children must be an array");
  if (depth > 32) throw new RangeError("UI tree is nested too deeply");
  for (const child of value) {
    if (!child || typeof child !== "object" || Array.isArray(child)) {
      throw new TypeError("UI tree contains an invalid element");
    }
    const element = child as Record<string, unknown>;
    if (element.type === "text") {
      requireString(element.text, "text element");
    } else if (element.type === "icon") {
      requireNonEmptyString(element.name, "icon element name");
    } else if (element.type === "button") {
      requireString(element.label, "button label");
      requireNonEmptyString(element.action, "button action");
    } else if (element.type === "toggle") {
      requireString(element.label, "toggle label");
      if (typeof element.value !== "boolean") throw new TypeError("toggle value must be boolean");
      requireNonEmptyString(element.action, "toggle action");
    } else if (element.type === "text-input") {
      requireString(element.label, "input label");
      requireNonEmptyString(element.action, "input action");
      if (element.value !== undefined) requireString(element.value, "input value");
      if (element.placeholder !== undefined)
        requireString(element.placeholder, "input placeholder");
    } else if (element.type === "select") {
      requireString(element.label, "select label");
      requireNonEmptyString(element.action, "select action");
      requireString(element.value, "select value");
      if (!Array.isArray(element.options) || element.options.length === 0) {
        throw new TypeError("select needs at least one option");
      }
      for (const option of element.options) {
        if (!option || typeof option !== "object") throw new TypeError("select option is invalid");
        const record = option as Record<string, unknown>;
        requireString(record.label, "select option label");
        requireString(record.value, "select option value");
      }
      if (
        !(element.options as Array<{ value: string }>).some(
          (option) => option.value === element.value,
        )
      ) {
        throw new TypeError("select value must match one of its options");
      }
    } else if (element.type === "row" || element.type === "column" || element.type === "section") {
      if (element.type === "section") requireNonEmptyString(element.title, "section title");
      validateElements(element.children, depth + 1);
    } else if (element.type !== "divider") {
      throw new TypeError(`Unsupported UI element type ${String(element.type)}`);
    }
  }
}

export function createUIAPI(expose: ExposeAPI): UIAPI {
  const openPanels = new Map<string, readonly GPUIElement[]>();
  const settingsPages = new Map<string, GPUISettingsPage>();
  const renderPage = (page: GPUISettingsPage) => {
    const children = page.render();
    validateElements(children);
    return { id: page.id, title: page.title, icon: page.icon, children };
  };
  return {
    text(text, options = {}) {
      requireString(text, "text");
      return { type: "text", text, ...options };
    },
    icon(name, options = {}) {
      requireNonEmptyString(name, "icon name");
      return { type: "icon", name, ...options };
    },
    button(label, action, options = {}) {
      requireString(label, "button label");
      requireNonEmptyString(action, "button action");
      return { type: "button", label, action, ...options };
    },
    toggle(label, value, action) {
      requireString(label, "toggle label");
      requireNonEmptyString(action, "toggle action");
      return { type: "toggle", label, value, action };
    },
    input(label, action, options = {}) {
      requireString(label, "input label");
      requireNonEmptyString(action, "input action");
      return { type: "text-input", label, action, ...options };
    },
    select(label, value, options, action) {
      requireString(label, "select label");
      requireNonEmptyString(action, "select action");
      if (!options.length) throw new TypeError("select needs at least one option");
      const values = new Set<string>();
      for (const option of options) {
        requireString(option.label, "select option label");
        requireString(option.value, "select option value");
        if (values.has(option.value)) throw new TypeError("select option values must be unique");
        values.add(option.value);
      }
      if (!values.has(value)) throw new TypeError("select value must match one of its options");
      return { type: "select", label, value, options, action };
    },
    badge(text, tone = "muted") {
      requireString(text, "badge text");
      if (!(["normal", "muted", "positive", "warning", "danger"] as const).includes(tone)) {
        throw new TypeError("badge tone is not supported");
      }
      return { type: "text", text, tone, className: `badge badge-${tone}` };
    },
    row(...children) {
      return { type: "row", children };
    },
    column(...children) {
      return { type: "column", children };
    },
    section(title, ...children) {
      requireNonEmptyString(title, "section title");
      return { type: "section", title, children };
    },
    card(title, ...children) {
      requireNonEmptyString(title, "card title");
      return { type: "section", title, className: "card", children };
    },
    divider() {
      return { type: "divider" };
    },
    notify(title, body) {
      requireString(title, "title");
      requireString(body, "body");
      expose.invoke<void>("ui.window-state", ["notify", title, body]);
    },
    openPanel(id, content) {
      requireNonEmptyString(id, "panel id");
      validateElements(content);
      if (openPanels.has(id)) throw new Error(`Panel already open: ${id}`);
      openPanels.set(id, content);
      try {
        expose.invoke<void>("ui.window-state", ["panel.open", id, content]);
      } catch (error) {
        openPanels.delete(id);
        throw error;
      }
      let disposed = false;
      return () => {
        if (disposed) return;
        disposed = true;
        if (openPanels.delete(id)) {
          expose.invoke<void>("ui.window-state", ["panel.close", id]);
        }
      };
    },
    updatePanel(id, content) {
      requireNonEmptyString(id, "panel id");
      validateElements(content);
      if (!openPanels.has(id)) throw new Error(`Panel is not open: ${id}`);
      expose.invoke<void>("ui.window-state", ["panel.update", id, content]);
      openPanels.set(id, content);
    },
    registerSettingsPage(page) {
      if (!page || typeof page !== "object") throw new TypeError("settings page must be an object");
      requireNonEmptyString(page.id, "settings page id");
      requireNonEmptyString(page.title, "settings page title");
      if (settingsPages.has(page.id))
        throw new Error(`Settings page already registered: ${page.id}`);
      if (typeof page.render !== "function") throw new TypeError("settings page needs render()");
      const initialPage = renderPage(page);
      settingsPages.set(page.id, page);
      try {
        expose.invoke<void>("ui.window-state", ["settings.register", initialPage]);
      } catch (error) {
        settingsPages.delete(page.id);
        throw error;
      }
      const unsubscribe = page.onAction
        ? expose.subscribe("ui.window-state", (event) => {
            if (!event || typeof event !== "object") return;
            const record = event as Record<string, unknown>;
            if (record.pageId !== page.id || typeof record.action !== "string") return;
            const value =
              typeof record.value === "string" || typeof record.value === "boolean"
                ? record.value
                : undefined;
            const action = record.action;
            void Promise.resolve()
              .then(() => page.onAction?.(action, value))
              .then(() => {
                if (settingsPages.get(page.id) === page) refreshSettingsPage(page.id);
              })
              .catch((error: unknown) => {
                console.log(`Settings action failed for ${page.id}`, error);
              });
          })
        : () => undefined;
      let disposed = false;
      return () => {
        if (disposed) return;
        disposed = true;
        unsubscribe();
        if (settingsPages.delete(page.id)) {
          expose.invoke<void>("ui.window-state", ["settings.unregister", page.id]);
        }
      };
    },
    refreshSettingsPage,
    theme() {
      const theme = asStringMap(expose.invoke<unknown>("ui.window-state", ["theme"]));
      if (!theme) throw new TypeError("ui.window-state did not return a theme map");
      return theme;
    },
  };

  function refreshSettingsPage(id: string): void {
    requireNonEmptyString(id, "settings page id");
    const page = settingsPages.get(id);
    if (!page) throw new Error(`Settings page is not registered: ${id}`);
    expose.invoke<void>("ui.window-state", ["settings.update", renderPage(page)]);
  }
}
