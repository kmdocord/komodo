export enum OptionType {
  BOOLEAN = "boolean",
  STRING = "string",
  NUMBER = "number",
  SELECT = "select",
}

export interface SettingDefinition {
  type: OptionType;
  description: string;
  default: boolean | number | string;
  options?: readonly { label: string; value: string }[];
}

export type SettingsDefinitions = Readonly<Record<string, SettingDefinition>>;
export type SettingsValues<T extends SettingsDefinitions> = {
  -readonly [K in keyof T]: T[K]["default"];
};

export interface PluginSettings<T extends SettingsDefinitions = SettingsDefinitions> {
  readonly definitions: T;
  readonly store: SettingsValues<T>;
  use<K extends keyof T>(keys: readonly K[]): Pick<SettingsValues<T>, K>;
  set<K extends keyof T>(key: K, value: SettingsValues<T>[K]): void;
}

export function definePluginSettings<const T extends SettingsDefinitions>(
  definitions: T,
): PluginSettings<T> {
  const store = Object.fromEntries(
    Object.entries(definitions).map(([key, definition]) => [key, definition.default]),
  ) as SettingsValues<T>;

  return {
    definitions,
    store,
    use(keys) {
      return Object.fromEntries(keys.map((key) => [key, store[key]])) as Pick<
        SettingsValues<T>,
        (typeof keys)[number]
      >;
    },
    set(key, value) {
      store[key] = value;
    },
  };
}
