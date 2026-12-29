import { createHash, randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm, stat } from "node:fs/promises";
import path from "node:path";

export interface StoredIntegration {
  id: string;
  version: string;
  name: string;
  description: string;
  apis: string[];
  events: string[];
  sha256: string;
  bytes: number;
  file: string;
  activatedAt: string;
}

interface StoreState {
  format: "komodo-integration-store";
  version: 1;
  generation: number;
  active: Record<string, StoredIntegration>;
  history: Record<string, StoredIntegration[]>;
}

export interface IntegrationStoreSnapshot {
  generation: number;
  active: Record<string, StoredIntegration>;
  history: Record<string, StoredIntegration[]>;
}

const blankState = (): StoreState => ({
  format: "komodo-integration-store",
  version: 1,
  generation: 0,
  active: {},
  history: {},
});

export class IntegrationStore {
  readonly directory: string;
  private readonly stateFile: string;
  private readonly objects: string;
  private readonly lockFile: string;
  private queue: Promise<void> = Promise.resolve();

  constructor(directory: string) {
    this.directory = directory;
    this.stateFile = path.join(directory, "state.json");
    this.objects = path.join(directory, "objects");
    this.lockFile = path.join(directory, "state.lock");
  }

  private async read(): Promise<StoreState> {
    try {
      const value: unknown = JSON.parse(await readFile(this.stateFile, "utf8"));
      if (
        typeof value !== "object" ||
        value === null ||
        (value as Partial<StoreState>).format !== "komodo-integration-store" ||
        (value as Partial<StoreState>).version !== 1 ||
        typeof (value as Partial<StoreState>).active !== "object" ||
        typeof (value as Partial<StoreState>).history !== "object"
      ) {
        throw new Error("Integration store state has an unsupported format");
      }
      const state = value as StoreState;
      for (const item of [
        ...Object.values(state.active),
        ...Object.values(state.history).flat(),
      ]) {
        item.file = `objects/${item.sha256}.mjs`;
      }
      return state;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT")
        return blankState();
      throw error;
    }
  }

  private async write(state: StoreState): Promise<void> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const temporary = `${this.stateFile}.${process.pid}.${randomUUID()}.tmp`;
    const handle = await open(temporary, "wx", 0o600);
    try {
      await handle.writeFile(`${JSON.stringify(state, null, 2)}\n`);
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await rename(temporary, this.stateFile);
      const directory = await open(this.directory, "r").catch(() => null);
      if (directory) {
        await directory.sync().catch(() => undefined);
        await directory.close();
      }
    } catch (error) {
      await rm(temporary, { force: true }).catch(() => undefined);
      throw error;
    }
  }

  private serialize<T>(operation: () => Promise<T>): Promise<T> {
    const next = this.queue.then(operation, operation);
    this.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  private mutate<T>(operation: () => Promise<T>): Promise<T> {
    return this.serialize(async () => {
      await mkdir(this.directory, { recursive: true, mode: 0o700 });
      let lock = null;
      for (let attempt = 0; attempt < 100; attempt++) {
        try {
          lock = await open(this.lockFile, "wx", 0o600);
          await lock.writeFile(`${process.pid}\n`);
          await lock.sync();
          break;
        } catch (error) {
          await lock?.close().catch(() => undefined);
          lock = null;
          if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
          let owner: number | undefined;
          try {
            owner = Number((await readFile(this.lockFile, "utf8")).trim());
          } catch {
            const lockStat = await stat(this.lockFile).catch(() => null);
            if (lockStat && Date.now() - lockStat.mtimeMs > 30_000) {
              await rm(this.lockFile, { force: true });
              continue;
            }
          }
          if (owner && Number.isSafeInteger(owner)) {
            try {
              process.kill(owner, 0);
            } catch (ownerError) {
              if ((ownerError as NodeJS.ErrnoException).code === "ESRCH") {
                await rm(this.lockFile, { force: true });
                continue;
              }
            }
          }
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
      }
      if (!lock) throw new Error("Integration store is busy");
      try {
        return await operation();
      } finally {
        await lock.close();
        await rm(this.lockFile, { force: true });
      }
    });
  }

  async list(): Promise<StoredIntegration[]> {
    return this.serialize(async () =>
      Object.values((await this.read()).active),
    );
  }

  resolveObject(file: string): string {
    const resolved = path.resolve(this.directory, file);
    const relative = path.relative(this.directory, resolved);
    if (
      relative === ".." ||
      relative.startsWith(`..${path.sep}`) ||
      path.isAbsolute(relative)
    ) {
      throw new Error("Integration object path escapes its store");
    }
    return resolved;
  }

  async activate(input: {
    id: string;
    name: string;
    version: string;
    description: string;
    apis: string[];
    events: string[];
    source: string;
  }): Promise<StoredIntegration> {
    return this.mutate(async () => {
      const digest = createHash("sha256").update(input.source).digest("hex");
      const objectFile = path.join(this.objects, `${digest}.mjs`);
      await mkdir(this.objects, { recursive: true, mode: 0o700 });
      try {
        const existing = await readFile(objectFile);
        if (createHash("sha256").update(existing).digest("hex") !== digest) {
          throw new Error(
            `Stored integration object ${digest} failed its hash check`,
          );
        }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        const temporary = `${objectFile}.${process.pid}.${randomUUID()}.tmp`;
        const handle = await open(temporary, "wx", 0o600);
        try {
          await handle.writeFile(input.source);
          await handle.sync();
        } finally {
          await handle.close();
        }
        await rename(temporary, objectFile);
      }
      const state = await this.read();
      const previous = state.active[input.id];
      if (previous)
        state.history[input.id] = [
          ...(state.history[input.id] ?? []),
          previous,
        ];
      const stored: StoredIntegration = {
        id: input.id,
        name: input.name,
        version: input.version,
        description: input.description,
        apis: [...input.apis],
        events: [...input.events],
        sha256: digest,
        bytes: Buffer.byteLength(input.source),
        file: path
          .relative(this.directory, objectFile)
          .split(path.sep)
          .join("/"),
        activatedAt: new Date().toISOString(),
      };
      state.active[input.id] = stored;
      state.generation++;
      await this.write(state);
      return stored;
    });
  }

  async uninstall(id: string): Promise<StoredIntegration> {
    return this.mutate(async () => {
      const state = await this.read();
      const previous = state.active[id];
      if (!previous) throw new Error(`Integration ${id} is not active`);
      state.history[id] = [...(state.history[id] ?? []), previous];
      delete state.active[id];
      state.generation++;
      await this.write(state);
      return previous;
    });
  }

  async rollback(id: string): Promise<StoredIntegration | null> {
    return this.mutate(async () => {
      const state = await this.read();
      const history = state.history[id] ?? [];
      if (!history.length)
        throw new Error(`Integration ${id} has no prior version`);
      const previous = history.pop()!;
      const current = state.active[id];
      if (current) history.push(current);
      state.history[id] = history;
      state.active[id] = previous;
      state.generation++;
      await this.write(state);
      return previous;
    });
  }

  async generation(): Promise<number> {
    return this.serialize(async () => (await this.read()).generation);
  }

  async snapshot(): Promise<IntegrationStoreSnapshot> {
    return this.serialize(async () => {
      const state = await this.read();
      return structuredClone({
        generation: state.generation,
        active: state.active,
        history: state.history,
      });
    });
  }

  async restore(snapshot: IntegrationStoreSnapshot): Promise<void> {
    await this.mutate(async () => {
      await this.write({
        format: "komodo-integration-store",
        version: 1,
        generation: snapshot.generation + 1,
        active: structuredClone(snapshot.active),
        history: structuredClone(snapshot.history),
      });
    });
  }
}
