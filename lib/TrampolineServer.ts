import { randomBytes, timingSafeEqual } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { access, mkdir, readFile, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { transform } from "esbuild";
import { minify } from "terser";
import { IntegrationStore } from "./IntegrationStore";

const PROJECT_ROOT = process.cwd();
const PROJECT_STATE = path.join(PROJECT_ROOT, ".kmdo");
const SERVER_TOKEN = path.join(PROJECT_STATE, "trampoline.token");
const MAX_BODY_BYTES = 1024 * 1024;

type JsonRecord = Record<string, unknown>;

interface RegistryModule {
  area: "api" | "user";
  id: string;
  source: string;
  descriptor: string;
  declaredApis: string[];
  declaredEvents: string[];
  output: string;
  bytes: number;
  sha256: string;
}

interface ModuleRegistry {
  format: "komodo-custom-modules";
  version: 1;
  generation?: number;
  builtInApiModule: string;
  modules: RegistryModule[];
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function readJson<T>(file: string): Promise<T> {
  return JSON.parse(await readFile(file, "utf8")) as T;
}

async function writeJsonAtomic(file: string, value: unknown): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const temporary = `${file}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, {
    mode: 0o600,
  });
  await rename(temporary, file);
}

function response(res: ServerResponse, status: number, value: unknown): void {
  const body = Buffer.from(JSON.stringify(value));
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": body.length,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
  });
  res.end(body);
}

function authorized(req: IncomingMessage, token: Buffer): boolean {
  const header = req.headers.authorization;
  if (!header?.startsWith("Bearer ")) return false;
  const supplied = Buffer.from(header.slice(7));
  return supplied.length === token.length && timingSafeEqual(supplied, token);
}

function safeId(value: unknown): value is string {
  return (
    typeof value === "string" && /^[a-z0-9][a-z0-9._-]{0,63}$/i.test(value)
  );
}

function stringList(value: unknown, field: string): string[] {
  if (value === undefined) return [];
  if (
    !Array.isArray(value) ||
    !value.every((item) => typeof item === "string")
  ) {
    throw new Error(`${field} must be an array of strings`);
  }
  return value;
}

async function requestBody(req: IncomingMessage): Promise<JsonRecord> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > MAX_BODY_BYTES) throw new Error("Request body exceeds 1 MiB");
    chunks.push(bytes);
  }
  const value: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!isRecord(value)) throw new Error("Request body must be a JSON object");
  return value;
}

async function resolveRuntimeRoot(): Promise<string> {
  if (process.env.KMDO_INSTALL_DIR)
    return path.resolve(process.env.KMDO_INSTALL_DIR);
  const state = await readJson<{ target?: string } | null>(
    path.join(PROJECT_STATE, "update-state.json"),
  ).catch((): null => null);
  if (state?.target) return path.resolve(state.target);
  return path.join(PROJECT_STATE, "build", "package");
}

async function syncIntegrationRegistry(
  runtimeRoot: string,
  store: IntegrationStore,
): Promise<ModuleRegistry> {
  const buildRoot = path.join(runtimeRoot, ".kmdo", "build");
  const registryFile = path.join(buildRoot, "custom-modules.json");
  const registry = await readJson<ModuleRegistry>(registryFile);
  if (registry.format !== "komodo-custom-modules" || registry.version !== 1) {
    throw new Error("Unsupported embedded module registry");
  }
  const active = await store.list();
  const activeIds = new Set(active.map((item) => item.id));
  registry.modules = registry.modules.filter(
    (module) => !activeIds.has(module.id),
  );
  for (const item of active) {
    const objectFile = store.resolveObject(item.file);
    const manifestFile = `${objectFile}.json`;
    await writeJsonAtomic(manifestFile, {
      id: item.id,
      name: item.name,
      version: item.version,
      description: item.description,
      entry: path.basename(objectFile),
      apis: item.apis,
      events: item.events,
    });
    const relative = (file: string) =>
      path.relative(runtimeRoot, file).split(path.sep).join("/");
    registry.modules.push({
      area: "user",
      id: item.id,
      source: relative(path.dirname(objectFile)),
      descriptor: relative(manifestFile),
      declaredApis: item.apis,
      declaredEvents: item.events,
      output: relative(objectFile),
      bytes: item.bytes,
      sha256: item.sha256,
    });
  }
  registry.generation = await store.generation();
  await writeJsonAtomic(registryFile, registry);
  return registry;
}

async function waitForRuntimeGeneration(
  readyFile: string,
  generation: number,
): Promise<boolean> {
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    const status = await readJson<{
      ok?: boolean;
      integrationGeneration?: number;
    } | null>(readyFile).catch((): null => null);
    if (
      status?.ok === true &&
      (status.integrationGeneration ?? -1) >= generation
    ) {
      return true;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

async function loadToken(): Promise<Buffer> {
  await mkdir(PROJECT_STATE, { recursive: true, mode: 0o700 });
  try {
    const token = Buffer.from(
      (await readFile(SERVER_TOKEN, "utf8")).trim(),
      "hex",
    );
    if (token.length === 32) return token;
  } catch {
    // Create a new local bearer token below.
  }
  const token = randomBytes(32);
  await writeFile(SERVER_TOKEN, `${token.toString("hex")}\n`, { mode: 0o600 });
  return token;
}

export async function startTrampolineServer(port = 8485): Promise<void> {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Trampoline HTTP port must be between 1 and 65535");
  }
  const runtimeRoot = await resolveRuntimeRoot();
  const runtimeState = path.join(runtimeRoot, ".kmdo");
  const buildRoot = path.join(runtimeState, "build");
  const registryFile = path.join(buildRoot, "custom-modules.json");
  const bindingsFile = path.join(buildRoot, "native-bindings.json");
  const hooksFile = path.join(buildRoot, "hooks.json");
  const agentFile = path.join(
    runtimeRoot,
    "lib",
    "discord-phoenix",
    "libkomodo-agent.so",
  );
  for (const file of [registryFile, bindingsFile, agentFile]) {
    await access(file).catch(() => {
      throw new Error(
        `Missing embedded Phoenix runtime file ${file}. Build the package first.`,
      );
    });
  }

  const store = new IntegrationStore(path.join(runtimeState, "store"));
  await syncIntegrationRegistry(runtimeRoot, store);
  const token = await loadToken();
  const readyFile = path.join(runtimeState, "runtime-status.json");

  const server = createServer(async (req, res) => {
    const requestUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (!authorized(req, token)) {
      return response(res, 401, { error: "Unauthorized" });
    }
    if (req.method === "GET" && requestUrl.pathname === "/v1/status") {
      const ready = await readJson<{
        ok?: boolean;
        pid?: number;
        initializedAtUnix?: number;
        hookCount?: number;
        integrationGeneration?: number;
      } | null>(readyFile).catch((): null => null);
      const hooks = await readJson<{ apis?: Array<{ id?: string }> } | null>(
        hooksFile,
      ).catch((): null => null);
      return response(res, 200, {
        ok: ready?.ok === true,
        runtime: "embedded",
        sidecarProcess: false,
        phoenixPid: ready?.pid,
        initializedAtUnix: ready?.initializedAtUnix,
        hookCount: ready?.hookCount,
        runtimeGeneration: ready?.integrationGeneration,
        apis: (hooks?.apis ?? [])
          .map((api) => api.id)
          .filter((id): id is string => typeof id === "string"),
        integrationGeneration: await store.generation(),
        integrations: await store.list(),
        plugins: (await store.list()).map((item) => ({
          id: item.id,
          name: item.name,
          enabled: ready?.ok === true,
        })),
        patchDispatch:
          ready?.ok === true ? "embedded-entry-observers" : "not-ready",
      });
    }
    if (req.method === "GET" && requestUrl.pathname === "/v1/integrations") {
      return response(res, 200, {
        generation: await store.generation(),
        integrations: await store.list(),
      });
    }
    if (
      req.method === "POST" &&
      requestUrl.pathname === "/v1/integrations/deploy"
    ) {
      try {
        const body = await requestBody(req);
        if (!safeId(body.id)) throw new Error("id is invalid");
        if (typeof body.source !== "string" || !body.source.trim()) {
          throw new Error("source must contain TypeScript or JavaScript");
        }
        const apis = stringList(body.apis, "apis");
        const events = stringList(body.events, "events");
        const currentRegistry = await readJson<ModuleRegistry>(registryFile);
        if (
          currentRegistry.modules.some(
            (module) => module.id === body.id && module.area !== "user",
          )
        ) {
          throw new Error(
            `Integration id is reserved by an API module: ${body.id}`,
          );
        }
        const transformed = await transform(body.source, {
          loader: "ts",
          format: "esm",
          target: "es2020",
          sourcefile: `${body.id}.ts`,
        });
        const minimized = await minify(transformed.code, {
          module: true,
          compress: true,
          mangle: true,
        });
        if (!minimized.code)
          throw new Error("Integration compiler produced no JavaScript");
        const snapshot = await store.snapshot();
        const stored = await store.activate({
          id: body.id,
          name: typeof body.name === "string" ? body.name : body.id,
          version: typeof body.version === "string" ? body.version : "live",
          description:
            typeof body.description === "string" ? body.description : "",
          apis,
          events,
          source: minimized.code,
        });
        try {
          await syncIntegrationRegistry(runtimeRoot, store);
          const generation = await store.generation();
          const runtimeReady = await readJson<{ ok?: boolean } | null>(
            readyFile,
          ).catch((): null => null);
          if (
            runtimeReady?.ok === true &&
            !(await waitForRuntimeGeneration(readyFile, generation))
          ) {
            throw new Error(
              "Phoenix did not acknowledge the integration reload",
            );
          }
        } catch (error) {
          await store.restore(snapshot);
          await syncIntegrationRegistry(runtimeRoot, store).catch(
            () => undefined,
          );
          throw error;
        }
        return response(res, 200, {
          ok: true,
          id: stored.id,
          sha256: stored.sha256,
          generation: await store.generation(),
          dispatch: "embedded-runtime",
        });
      } catch (error) {
        return response(res, 400, {
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    if (
      req.method === "POST" &&
      requestUrl.pathname === "/v1/integrations/uninstall"
    ) {
      try {
        const body = await requestBody(req);
        if (!safeId(body.id)) throw new Error("id is invalid");
        const snapshot = await store.snapshot();
        const removed = await store.uninstall(body.id);
        try {
          await syncIntegrationRegistry(runtimeRoot, store);
          const generation = await store.generation();
          const runtimeReady = await readJson<{ ok?: boolean } | null>(
            readyFile,
          ).catch((): null => null);
          if (
            runtimeReady?.ok === true &&
            !(await waitForRuntimeGeneration(readyFile, generation))
          ) {
            throw new Error(
              "Phoenix did not acknowledge the integration removal",
            );
          }
        } catch (error) {
          await store.restore(snapshot);
          await syncIntegrationRegistry(runtimeRoot, store).catch(
            () => undefined,
          );
          throw error;
        }
        return response(res, 200, {
          ok: true,
          id: removed.id,
          removedSha256: removed.sha256,
          generation: await store.generation(),
        });
      } catch (error) {
        return response(res, 400, {
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    if (
      req.method === "POST" &&
      requestUrl.pathname === "/v1/integrations/rollback"
    ) {
      try {
        const body = await requestBody(req);
        if (!safeId(body.id)) throw new Error("id is invalid");
        const snapshot = await store.snapshot();
        const restored = await store.rollback(body.id);
        try {
          await syncIntegrationRegistry(runtimeRoot, store);
          const generation = await store.generation();
          const runtimeReady = await readJson<{ ok?: boolean } | null>(
            readyFile,
          ).catch((): null => null);
          if (
            runtimeReady?.ok === true &&
            !(await waitForRuntimeGeneration(readyFile, generation))
          ) {
            throw new Error(
              "Phoenix did not acknowledge the integration rollback",
            );
          }
        } catch (error) {
          await store.restore(snapshot);
          await syncIntegrationRegistry(runtimeRoot, store).catch(
            () => undefined,
          );
          throw error;
        }
        return response(res, 200, {
          ok: true,
          id: restored?.id,
          sha256: restored?.sha256,
          generation: await store.generation(),
        });
      } catch (error) {
        return response(res, 400, {
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    if (req.method === "POST" && requestUrl.pathname === "/v1/patches/deploy") {
      return response(res, 409, {
        error:
          "Native hook bindings are fixed during embedded Phoenix startup. Build and restart the package to change its matcher set.",
      });
    }
    return response(res, 404, { error: "Not found" });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
  process.once("SIGINT", () => server.close());
  process.once("SIGTERM", () => server.close());
  console.log(`Komodo Companion host listening at http://127.0.0.1:${port}`);
  console.log(`Phoenix runtime is embedded in ${runtimeRoot}`);
  console.log(`Bearer token saved to ${SERVER_TOKEN}`);
  console.log(`Companion bearer token ${token.toString("hex")}`);
}
