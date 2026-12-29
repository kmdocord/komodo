import { homedir } from "node:os";
import path from "node:path";
import { readFile, readdir, stat } from "node:fs/promises";

export type CustomModuleArea = "api" | "user";

export interface CustomModuleLocation {
  configRoot: string;
  customRoot: string;
  apis: string;
  users: string;
}

export interface CustomModule {
  area: CustomModuleArea;
  id: string;
  directory: string;
  descriptor: string;
  entry: string;
  entryFile: string;
  matcherProfile?: string;
  matcherProfileFile?: string;
  declaredApis: string[];
  declaredEvents: string[];
}

interface ModuleDescriptor {
  id?: unknown;
  entry?: unknown;
  apis?: unknown;
  events?: unknown;
  matcherProfile?: unknown;
  matchers?: unknown;
  matcher?: unknown;
}

export function customModuleLocations(
  platform: NodeJS.Platform = process.platform,
  environment: NodeJS.ProcessEnv = process.env,
  home = homedir(),
): CustomModuleLocation {
  let configRoot: string;
  if (platform === "win32") {
    configRoot = environment.APPDATA ?? path.join(home, "AppData", "Roaming");
  } else if (platform === "darwin") {
    configRoot = path.join(home, "Library", "Application Support");
  } else {
    configRoot = environment.XDG_CONFIG_HOME ?? path.join(home, ".config");
  }
  const customRoot = path.join(configRoot, "Komodo", "custom", "integrations");
  return {
    configRoot,
    customRoot,
    apis: path.join(customRoot, "api"),
    users: path.join(customRoot, "user"),
  };
}

async function existsAsDirectory(directory: string): Promise<boolean> {
  try {
    return (await stat(directory)).isDirectory();
  } catch {
    return false;
  }
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

async function readDescriptor(file: string): Promise<ModuleDescriptor> {
  const parsed: unknown = JSON.parse(await readFile(file, "utf8"));
  if (!parsed || typeof parsed !== "object") throw new Error(`Invalid module descriptor ${file}`);
  return parsed as ModuleDescriptor;
}

async function scanArea(directory: string, area: CustomModuleArea): Promise<CustomModule[]> {
  if (!(await existsAsDirectory(directory))) return [];
  const names = (await readdir(directory, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort((left, right) => left.localeCompare(right));
  const modules: CustomModule[] = [];
  for (const name of names) {
    const moduleDirectory = path.resolve(directory, name);
    const descriptor = path.join(moduleDirectory, area === "api" ? "api.json" : "manifest.json");
    const metadata = await readDescriptor(descriptor);
    if (typeof metadata.id !== "string" || !metadata.id.trim()) {
      throw new Error(`Descriptor ${descriptor} needs a non-empty id`);
    }
    const entry = area === "api" && metadata.entry === undefined ? "index.ts" : metadata.entry;
    if (typeof entry !== "string" || !entry || path.isAbsolute(entry)) {
      throw new Error(`Descriptor ${descriptor} needs a relative entry path`);
    }
    const entryFile = path.resolve(moduleDirectory, entry);
    if (!entryFile.startsWith(`${moduleDirectory}${path.sep}`)) {
      throw new Error(`Entry path escapes custom module directory ${moduleDirectory}`);
    }
    if (
      !(await stat(entryFile)
        .then((entryStat) => entryStat.isFile())
        .catch(() => false))
    ) {
      throw new Error(`Entry file is missing for custom module ${metadata.id}: ${entryFile}`);
    }
    if (!isStringArray(metadata.apis ?? []) || !isStringArray(metadata.events ?? [])) {
      throw new Error(`Descriptor ${descriptor} has an invalid apis list`);
    }
    if (
      area === "user" &&
      (metadata.matcherProfile !== undefined ||
        metadata.matchers !== undefined ||
        metadata.matcher !== undefined)
    ) {
      throw new Error(`User integration ${metadata.id} cannot declare Phoenix matchers`);
    }
    if (
      area === "api" &&
      metadata.matcherProfile !== undefined &&
      (typeof metadata.matcherProfile !== "string" || path.isAbsolute(metadata.matcherProfile))
    ) {
      throw new Error(`API descriptor ${descriptor} needs a relative matcherProfile path`);
    }
    const matcherProfile =
      area === "api" && typeof metadata.matcherProfile === "string"
        ? metadata.matcherProfile
        : undefined;
    const matcherProfileFile = matcherProfile
      ? path.resolve(moduleDirectory, matcherProfile)
      : undefined;
    if (matcherProfileFile && !matcherProfileFile.startsWith(`${moduleDirectory}${path.sep}`)) {
      throw new Error(`Matcher profile escapes custom API directory ${moduleDirectory}`);
    }
    modules.push({
      area,
      id: metadata.id,
      directory: moduleDirectory,
      descriptor,
      entry,
      entryFile,
      ...(matcherProfile ? { matcherProfile } : {}),
      ...(matcherProfileFile ? { matcherProfileFile } : {}),
      declaredApis: isStringArray(metadata.apis) ? metadata.apis : [],
      declaredEvents: isStringArray(metadata.events) ? metadata.events : [],
    });
  }
  return modules;
}

export async function discoverCustomModules(
  locations = customModuleLocations(),
): Promise<CustomModule[]> {
  const [apis, users] = await Promise.all([
    scanArea(locations.apis, "api"),
    scanArea(locations.users, "user"),
  ]);
  const seen = new Set<string>();
  for (const module of [...apis, ...users]) {
    const uniqueKey = `${module.area}\0${module.id}`;
    if (seen.has(uniqueKey)) throw new Error(`Duplicate custom ${module.area} id ${module.id}`);
    seen.add(uniqueKey);
  }
  return [...apis, ...users];
}
