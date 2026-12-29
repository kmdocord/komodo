import type { CommandAPI, CommandContext, CommandDefinition, CommandEntry } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { requireNonEmptyString, requireString } from "../shared";

export interface CommandAPIOptions {
  onError?: (error: unknown, command: string) => void;
}

function isCommandContext(value: unknown): value is CommandContext {
  if (!value || typeof value !== "object" || !("userId" in value)) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.userId === "string" &&
    (candidate.channelId === undefined || typeof candidate.channelId === "string") &&
    (candidate.guildId === undefined || typeof candidate.guildId === "string")
  );
}

function validateCommand(command: CommandDefinition): void {
  if (!command || typeof command !== "object") throw new TypeError("command must be an object");
  requireNonEmptyString(command.name, "command.name");
  requireString(command.description, "command.description");
  if (typeof command.execute !== "function")
    throw new TypeError("command.execute must be a function");
}

export function createCommandAPI(expose: ExposeAPI, options: CommandAPIOptions = {}): CommandAPI {
  const commands = new Map<string, CommandDefinition>();
  let unsubscribe: (() => void) | undefined;
  const report = (error: unknown, name: string) => {
    if (options.onError) options.onError(error, name);
    else console.log(`CommandAPI: command ${name} failed`, error);
  };
  const releaseSubscription = () => {
    if (commands.size) return;
    const cleanup = unsubscribe;
    unsubscribe = undefined;
    cleanup?.();
  };
  const nativeCommands = (): readonly CommandEntry[] => {
    const result = expose.invoke<unknown>("command.registry", ["enumerate"]);
    if (result === undefined || result === null) return [];
    if (!Array.isArray(result))
      throw new TypeError("command.registry enumerate did not return a list");
    return result.map((item): CommandEntry => {
      if (!item || typeof item !== "object") throw new TypeError("Invalid Phoenix command entry");
      const value = item as Record<string, unknown>;
      const name = typeof value.name === "string" ? value.name : value.id;
      if (typeof name !== "string" || !name) throw new TypeError("Phoenix command has no name");
      const aliases =
        Array.isArray(value.aliases) && value.aliases.every((alias) => typeof alias === "string")
          ? (value.aliases as string[])
          : undefined;
      return {
        name,
        description: typeof value.description === "string" ? value.description : "",
        source: "phoenix",
        ...(typeof value.category === "string" ? { category: value.category } : {}),
        ...(aliases ? { aliases } : {}),
      };
    });
  };
  const enumerate: CommandAPI["enumerate"] = () => {
    const pluginCommands: CommandEntry[] = [...commands.values()].map(({ name, description }) => ({
      name,
      description,
      source: "plugin",
    }));
    return [...nativeCommands(), ...pluginCommands];
  };

  return {
    register(command: CommandDefinition) {
      validateCommand(command);
      if (commands.has(command.name)) {
        throw new Error(`Command already registered: ${command.name}`);
      }
      commands.set(command.name, command);
      try {
        unsubscribe ??= expose.subscribe("command.registry", (operation, name, context, args) => {
          if (operation !== "invoke" || typeof name !== "string") return;
          const registered = commands.get(name);
          if (!registered || !isCommandContext(context)) return;
          const commandArgs =
            Array.isArray(args) && args.every((value) => typeof value === "string") ? args : [];
          try {
            const result: unknown = registered.execute(context, commandArgs);
            if (result && typeof (result as Promise<unknown>).catch === "function") {
              void (result as Promise<unknown>).catch((error: unknown) => report(error, name));
            }
          } catch (error) {
            report(error, name);
          }
        });
        expose.invoke<void>("command.registry", ["register", command.name, command.description]);
      } catch (error) {
        commands.delete(command.name);
        releaseSubscription();
        throw error;
      }
      let disposed = false;
      return () => {
        if (disposed) return;
        disposed = true;
        if (commands.get(command.name) === command) commands.delete(command.name);
        try {
          expose.invoke<void>("command.registry", ["unregister", command.name]);
        } finally {
          releaseSubscription();
        }
      };
    },
    async invoke(name, args) {
      requireNonEmptyString(name, "command name");
      if (!Array.isArray(args) || args.some((value) => typeof value !== "string")) {
        throw new TypeError("command args must be an array of strings");
      }
      return await expose.invoke("command.registry", ["invoke", name, [...args]]);
    },
    has(name) {
      requireNonEmptyString(name, "command name");
      return commands.has(name);
    },
    list() {
      return [...commands.values()].map(({ name, description }) => ({
        name,
        description,
      }));
    },
    enumerate,
    get(name) {
      requireNonEmptyString(name, "command name");
      const normalized = name.toLocaleLowerCase();
      return enumerate().find(
        (command) =>
          command.name.toLocaleLowerCase() === normalized ||
          command.aliases?.some((alias) => alias.toLocaleLowerCase() === normalized),
      );
    },
    search(query) {
      requireString(query, "command search");
      const normalized = query.trim().toLocaleLowerCase();
      if (!normalized) return enumerate();
      return enumerate().filter((command) =>
        [command.name, command.description, command.category ?? "", ...(command.aliases ?? [])]
          .join(" ")
          .toLocaleLowerCase()
          .includes(normalized),
      );
    },
  };
}
