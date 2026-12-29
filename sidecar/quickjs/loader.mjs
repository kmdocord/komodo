import * as std from "qjs:std";
import * as os from "qjs:os";

function readJson(filePath) {
  const file = std.open(filePath, "r");
  if (!file) throw new Error(`Cannot open module registry ${filePath}`);
  try {
    return JSON.parse(file.readAsString());
  } finally {
    file.close();
  }
}

function fileSpecifier(filePath) {
  const normalized = filePath.replaceAll("\\", "/");
  return normalized.startsWith("/") || /^[A-Za-z]:\//.test(normalized)
    ? normalized
    : `/${normalized}`;
}

function projectFile(projectRoot, filePath) {
  const normalized = filePath.replaceAll("\\", "/");
  const absolute = normalized.startsWith("/") || /^[A-Za-z]:\//.test(normalized);
  return fileSpecifier(
    absolute ? normalized : `${projectRoot.replaceAll("\\", "/")}/${normalized}`,
  );
}

function requireHost() {
  const host = globalThis.__kmdoAdapter;
  if (!host || typeof host.hooks !== "function" || typeof host.invoke !== "function" ||
      typeof host.subscribe !== "function" || typeof host.send !== "function" ||
      typeof host.on !== "function") {
    throw new Error("The embedded QuickJS runtime needs a kmdo host adapter");
  }
  if (!delete globalThis.__kmdoAdapter) {
    throw new Error("The QuickJS kmdo adapter could not be sealed from integrations");
  }
  return host;
}

function integrationFacade(host, record, apiModules, descriptor, plugins) {
  const allowedApis = new Set(record.declaredApis);
  const allowedEvents = new Set(record.declaredEvents);
  const requireApi = (id) => {
    if (id === "@crit/base/ExposeAPI") {
      throw new Error("ExposeAPI is dev-facing and unavailable to user integrations");
    }
    if (!allowedApis.has(id)) throw new Error(`Integration has no permission for API ${id}`);
    const api = apiModules.get(id);
    if (!api) throw new Error(`API module is not loaded: ${id}`);
    return api;
  };
  const requireEvent = (name) => {
    if (!allowedEvents.has(name)) throw new Error(`Integration has no permission for event ${name}`);
  };
  const publicApi = (ids) => {
    const id = ids.find((candidate) => allowedApis.has(candidate));
    if (!id) throw new Error(`Integration has no permission for API ${ids[0]}`);
    return requireApi(id);
  };
  const plugin = Object.freeze({
    id: descriptor.id || record.id,
    name: typeof descriptor.name === "string" ? descriptor.name : record.id,
    version: descriptor.version,
    description: descriptor.description,
    authors: Array.isArray(descriptor.authors) ? descriptor.authors : [],
  });
  const apis = Object.freeze({
    list() {
      return [...allowedApis].filter((id) => apiModules.has(id)).map((id) => ({ id }));
    },
    get(id) {
      return requireApi(id);
    },
  });
  const ipc = Object.freeze({
    send(name, payload = {}) {
      requireEvent(name);
      return host.send(name, payload);
    },
    on(name, listener) {
      requireEvent(name);
      if (typeof listener !== "function") throw new TypeError("IPC listener must be a function");
      return host.on(name, listener);
    },
  });
  return Object.freeze({
    plugin,
    plugins,
    apis,
    ipc,
    get commands() { return publicApi(["@crit/CommandAPI", "CommandAPI"]); },
    get fs() { return publicApi(["@crit/base/FSAPI", "@crit/FSAPI", "FSAPI"]); },
    get gateway() { return publicApi(["@crit/base/GatewayAPI", "@crit/GatewayAPI", "GatewayAPI"]); },
    get messaging() { return publicApi(["@crit/MessagingAPI", "MessagingAPI"]); },
    get net() { return publicApi(["@crit/base/NetAPI", "@crit/NetAPI", "NetAPI"]); },
    get process() { return publicApi(["@crit/base/ProcessAPI", "@crit/ProcessAPI", "ProcessAPI"]); },
    get rpc() { return publicApi(["@crit/RPCAPI", "RPCAPI"]); },
    get sys() { return publicApi(["@crit/SysAPI", "SysAPI"]); },
    get stream() { return publicApi(["@crit/StreamAPI", "StreamAPI"]); },
    get ui() { return publicApi(["@crit/UIAPI", "UIAPI"]); },
    get users() { return publicApi(["@crit/UserAPI", "UserAPI"]); },
    get voice() { return publicApi(["@crit/VoiceAPI", "VoiceAPI"]); },
    get window() { return publicApi(["@crit/base/WindowAPI", "@crit/WindowAPI", "WindowAPI"]); },
  });
}

async function disposeAll(cleanups) {
  let firstError;
  for (const cleanup of cleanups.reverse()) {
    try {
      await cleanup();
    } catch (error) {
      firstError ??= error;
    }
  }
  if (firstError) throw firstError;
}

async function loadModules(projectRoot, registryPath) {
  const host = requireHost();
  const registry = readJson(registryPath);
  if (registry.format !== "komodo-custom-modules" || registry.version !== 1 || !Array.isArray(registry.modules)) {
    throw new Error("Unsupported Komodo custom module registry");
  }
  let registryGeneration = Number.isSafeInteger(registry.generation)
    ? registry.generation
    : 0;
  const apiRuntime = await import(projectFile(projectRoot, registry.builtInApiModule));
  if (typeof apiRuntime.createRuntimeAPIRegistry !== "function") {
    throw new Error("Built-in API bundle does not export createRuntimeAPIRegistry()");
  }
  const apiModules = apiRuntime.createRuntimeAPIRegistry(host);
  const userModules = [];
  for (const record of registry.modules) {
    if (record.area === "api") {
      const namespace = await import(projectFile(projectRoot, record.output));
      const factory = namespace.createAPI ?? namespace.default;
      if (typeof factory !== "function") throw new Error(`Custom API ${record.id} must export createAPI()`);
      if (apiModules.has(record.id)) throw new Error(`Custom API id is already loaded: ${record.id}`);
      apiModules.set(record.id, await factory(host));
    } else if (record.area === "user") {
      userModules.push(record);
    }
  }
  const descriptors = new Map();
  const running = new Map();
  const busy = new Set();
  for (const record of userModules) {
    descriptors.set(
      record.id,
      record.descriptorData ?? readJson(projectFile(projectRoot, record.descriptor)),
    );
  }
  const activateRecord = async (record) => {
    if (running.has(record.id)) return;
    if (busy.has(record.id)) throw new Error(`Plugin lifecycle is already running: ${record.id}`);
    busy.add(record.id);
    try {
      const descriptor = descriptors.get(record.id);
      const namespace = await import(projectFile(projectRoot, record.output));
      const plugin = namespace.default;
      if (plugin && typeof plugin === "object") {
        const facade = integrationFacade(host, record, apiModules, descriptor, plugins);
        const cleanups = [];
        let started = false;
        let stopped = false;
        const stop = async () => {
          if (stopped) return;
          stopped = true;
          let firstError;
          try {
            if (started && typeof plugin.stop === "function") await plugin.stop();
          } catch (error) {
            firstError = error;
          }
          try {
            await disposeAll(cleanups);
          } catch (error) {
            firstError ??= error;
          }
          if (firstError) throw firstError;
        };
        try {
        const settings = plugin.settings;
        if (settings && settings.definitions && settings.store && typeof settings.set === "function") {
          const ui = facade.ui;
          const pageId = `kmdo.plugin.${record.id.replaceAll(/[^A-Za-z0-9_.-]/g, "_")}`;
          const renderSettings = () => {
            const controls = [];
            for (const [key, definition] of Object.entries(settings.definitions)) {
              if (!definition || typeof definition !== "object") continue;
              const label = typeof definition.description === "string" ? definition.description : key;
              const value = settings.store[key];
              const action = `setting:${key}`;
              if (definition.type === "boolean") {
                controls.push(ui.toggle(label, value === true, action));
              } else if (definition.type === "select" && Array.isArray(definition.options)) {
                controls.push(ui.select(label, String(value ?? ""), definition.options, action));
              } else {
                controls.push(ui.input(label, action, { value: String(value ?? "") }));
              }
            }
            return [ui.section(plugin.name || record.id, ...controls)];
          };
          cleanups.push(ui.registerSettingsPage({
            id: pageId,
            title: typeof plugin.name === "string" ? plugin.name : record.id,
            render: renderSettings,
            onAction(action, value) {
              if (!action.startsWith("setting:")) return;
              const key = action.slice("setting:".length);
              const definition = settings.definitions[key];
              if (!definition) return;
              let next = value;
              if (definition.type === "number" && typeof value === "string") {
                next = Number(value);
                if (!Number.isFinite(next)) return;
              }
              if ((definition.type === "boolean" && typeof next !== "boolean") ||
                  (definition.type !== "boolean" && typeof next !== "string" && typeof next !== "number")) return;
              settings.set(key, next);
            },
          }));
        }
        for (const command of plugin.commands || []) {
          if (!command || typeof command.execute !== "function") continue;
          cleanups.push(facade.commands.register({
            name: command.name,
            description: command.description,
            execute: (context, args) => command.execute(context, args),
          }));
        }
          if (typeof plugin.start === "function") {
            started = true;
            const cleanup = await plugin.start(facade);
            if (typeof cleanup === "function") cleanups.push(cleanup);
          }
          running.set(record.id, stop);
        } catch (error) {
          await stop().catch(() => undefined);
          throw error;
        }
      } else if (typeof namespace.activate === "function") {
        const cleanup = await namespace.activate(
          integrationFacade(host, record, apiModules, descriptor, plugins),
        );
        running.set(record.id, typeof cleanup === "function" ? cleanup : () => undefined);
      } else {
        throw new Error(`User integration ${record.id} must export a default definePlugin() value`);
      }
    } finally {
      busy.delete(record.id);
    }
  };
  const deactivateRecord = async (id) => {
    if (!running.has(id)) return;
    if (busy.has(id)) throw new Error(`Plugin lifecycle is already running: ${id}`);
    busy.add(id);
    const cleanup = running.get(id);
    try {
      await cleanup();
      running.delete(id);
    } finally {
      busy.delete(id);
    }
  };
  const listPlugins = () => userModules.map((record) => {
    const descriptor = descriptors.get(record.id);
    return Object.freeze({
      id: descriptor.id || record.id,
      name: typeof descriptor.name === "string" ? descriptor.name : record.id,
      description: descriptor.description,
      version: descriptor.version,
      enabled: running.has(record.id),
    });
  });
  const plugins = Object.freeze({
    list: listPlugins,
    get(id) {
      return listPlugins().find((item) => item.id === id);
    },
    isEnabled(id) {
      return running.has(id);
    },
    async enable(id) {
      const record = userModules.find((item) => item.id === id);
      if (!record) throw new Error(`Unknown user integration ${id}`);
      await activateRecord(record);
    },
    async disable(id) {
      if (!userModules.some((record) => record.id === id)) {
        throw new Error(`Unknown user integration ${id}`);
      }
      await deactivateRecord(id);
    },
    async refresh() {
      const latest = readJson(registryPath);
      if (latest.format !== "komodo-custom-modules" || latest.version !== 1 || !Array.isArray(latest.modules)) {
        throw new Error("Unsupported Komodo custom module registry");
      }
      const latestUsers = latest.modules.filter((record) => record.area === "user");
      const latestIds = new Set(latestUsers.map((record) => record.id));
      for (const record of [...userModules]) {
        if (latestIds.has(record.id)) continue;
        await deactivateRecord(record.id);
        descriptors.delete(record.id);
        userModules.splice(userModules.indexOf(record), 1);
      }
      for (const record of latestUsers) {
        const index = userModules.findIndex((item) => item.id === record.id);
        const descriptor = readJson(`${projectRoot}/${record.descriptor}`);
        if (index >= 0) {
          const current = userModules[index];
          const changed = current.output !== record.output ||
            current.descriptor !== record.descriptor ||
            JSON.stringify(current.declaredApis) !== JSON.stringify(record.declaredApis) ||
            JSON.stringify(current.declaredEvents) !== JSON.stringify(record.declaredEvents);
          if (changed) {
            const wasEnabled = running.has(record.id);
            await deactivateRecord(record.id);
            userModules[index] = record;
            descriptors.set(record.id, descriptor);
            if (wasEnabled) {
              try {
                await activateRecord(record);
              } catch (error) {
                userModules[index] = current;
                descriptors.set(
                  current.id,
                  readJson(`${projectRoot}/${current.descriptor}`),
                );
                await activateRecord(current).catch(() => undefined);
                throw error;
              }
            }
            continue;
          }
        }
        descriptors.set(record.id, descriptor);
        if (index < 0) userModules.push(record);
        else userModules[index] = record;
        if (index < 0) await activateRecord(record);
      }
      registryGeneration = Number.isSafeInteger(latest.generation)
        ? latest.generation
        : registryGeneration;
      return listPlugins();
    },
    async reload(id) {
      const record = userModules.find((item) => item.id === id);
      if (!record) throw new Error(`Unknown user integration ${id}`);
      await deactivateRecord(id);
      await activateRecord(record);
    },
    async enableAll() {
      for (const record of userModules) await activateRecord(record);
    },
    async disableAll() {
      for (const record of [...userModules].reverse()) await deactivateRecord(record.id);
    },
  });
  host.on("@kmdo/control", (request) => {
    const requestId = request && typeof request.requestId === "string"
      ? request.requestId
      : "";
    const action = request && typeof request.action === "string"
      ? request.action
      : "";
    const id = request && typeof request.id === "string" ? request.id : "";
    const respond = (ok, result) => {
      void host.send("@kmdo/control-result", { requestId, ok, result });
    };
    const run = async () => {
      if (action === "list") return plugins.list();
      if (action === "refresh") return plugins.refresh();
      if (action === "enable") return plugins.enable(id);
      if (action === "disable") return plugins.disable(id);
      if (action === "reload") return plugins.reload(id);
      throw new Error(`Unknown runtime control action: ${action}`);
    };
    void run().then(
      (result) => respond(true, result),
      (error) => respond(false, error instanceof Error ? error.message : String(error)),
    );
  });
  try {
    for (const record of userModules) {
      await activateRecord(record);
    }
  } catch (error) {
    try {
      await disposeAll([...running.values()]);
      running.clear();
    } catch (cleanupError) {
      std.err.puts(`Plugin cleanup also failed: ${cleanupError}\n`);
    }
    throw error;
  }
  if (globalThis.__KMDO_EMBEDDED === true) {
    const pollRegistry = () => {
      try {
        const latest = readJson(registryPath);
        if (
          Number.isSafeInteger(latest.generation) &&
          latest.generation !== registryGeneration
        ) {
          void plugins.refresh().then(
            () => globalThis.__kmdoSetGeneration(registryGeneration),
            (error) => std.err.puts(`Integration refresh failed: ${error}\n`),
          );
        }
      } catch (error) {
        std.err.puts(`Integration registry read failed: ${error}\n`);
      }
      os.setTimeout(pollRegistry, 250);
    };
    os.setTimeout(pollRegistry, 250);
  }
  let active = true;
  return async () => {
    if (!active) return;
    active = false;
    await disposeAll([...running.values()]);
    running.clear();
  };
}

const projectRoot = scriptArgs[1];
const registryPath = scriptArgs[2];
if (!projectRoot || !registryPath) {
  throw new Error("Embedded runtime needs a project root and module registry");
}

try {
  await loadModules(projectRoot, registryPath);
  if (globalThis.__KMDO_EMBEDDED === true) {
    const registry = readJson(registryPath);
    globalThis.__kmdoSetGeneration(
      Number.isSafeInteger(registry.generation) ? registry.generation : 0,
    );
    globalThis.__kmdoMarkReady();
  }
  std.err.puts("Komodo custom modules loaded\n");
} catch (error) {
  std.err.puts(`Komodo startup failed: ${error}\n`);
  if (globalThis.__KMDO_EMBEDDED === true) {
    globalThis.__kmdoMarkReady(false);
  }
}
