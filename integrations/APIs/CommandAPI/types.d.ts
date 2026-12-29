export interface CommandContext {
  channelId?: string;
  guildId?: string;
  userId: string;
}
export interface CommandDefinition {
  name: string;
  description: string;
  execute(context: CommandContext, args: readonly string[]): unknown | Promise<unknown>;
}
export interface RegisteredCommand {
  name: string;
  description: string;
}
export interface CommandEntry extends RegisteredCommand {
  category?: string;
  aliases?: readonly string[];
  source: "phoenix" | "plugin";
}
export interface CommandAPI {
  register(command: CommandDefinition): () => void;
  invoke(name: string, args: readonly string[]): Promise<unknown>;
  has(name: string): boolean;
  list(): readonly RegisteredCommand[];
  enumerate(): readonly CommandEntry[];
  get(name: string): CommandEntry | undefined;
  search(query: string): readonly CommandEntry[];
}
