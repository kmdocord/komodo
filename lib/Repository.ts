import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import {
  chmod,
  copyFile,
  mkdir,
  readdir,
  readFile,
  rename,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPatchPlan,
  discoverPhoenixHooks,
  stableHookId,
  type Matcher,
  type MatcherProfile,
} from "./sidecar/BinaryPatcher";
import { planTrampoline } from "./sidecar/Trampoline";
import { readElfImage } from "./sidecar/Elf";
import { inspectPhoenixBinary } from "./sidecar/Disassembler";
import { loadMatcherModule } from "./sidecar/KmdModules";

export const ROOT = process.cwd();
export const STATE = path.join(ROOT, ".kmdo");
export const REPO_FILE = path.join(ROOT, "komodo.repo.json");
export const LOCK_FILE = path.join(ROOT, "komodo.lock.json");

export interface RepoConfig {
  pkvr: 1;
  "@meta"?: { version?: string; name?: string };
  roots?: string[];
  repositories: Array<{ url: string; name: string; directory?: string }>;
  integrations: Record<string, string>;
  apis: Record<string, string>;
  formatter?: Record<string, unknown>;
  dependencies?: Record<string, string[]>;
}

export function repositoryDirectory(repo: {
  url: string;
  name: string;
  directory?: string;
}): string {
  if (repo.directory) return path.resolve(ROOT, repo.directory);
  if (repo.url.startsWith("file:")) return fileURLToPath(repo.url);
  return path.join(STATE, "repos", repo.name);
}

export interface Descriptor {
  id?: string;
  version?: string | number;
  entry?: string;
  matcherProfile?: string;
  hooks?: string[];
  wraps?: string[];
  apis?: string[];
  events?: string[];
  dependencies?: string[];
  exports?: string[];
  [field: string]: unknown;
}

export interface PackageRecord {
  id: string;
  kind: "api" | "integration";
  directory: string;
  descriptor: Descriptor;
  matcherProfile?: string;
  entryFile: string;
  dependencies: string[];
  hooks: string[];
  labels: string[];
}

export interface ResolvedRepository {
  ordered: PackageRecord[];
  byId: Map<string, PackageRecord>;
  edges: Array<{ from: string; to: string }>;
}

export interface SymbolResolution {
  id: string;
  label: string;
  hookId: number;
  patternAddress: string;
  address: string;
  fileOffset: number;
  stolenLength: number;
  detourSize: number;
  abi: string;
}

export interface PackageReport {
  id: string;
  kind: "api" | "integration";
  status: "pass" | "fail";
  sha256: string;
  files: number;
  dependencies: string[];
  symbols: SymbolResolution[];
  labels: string[];
  exports: string[];
  errors: string[];
}

export interface LockedPackage {
  kind: "api" | "integration";
  directory: string;
  version: string | number;
  sha256: string;
  files: number;
  status: "verified";
  binarySha256: string;
  symbols?: SymbolResolution[];
  labels?: string[];
  exports?: string[];
  dependencies?: string[];
}

export interface LegacyLockEntry {
  directory: string;
  version: string | number;
  sha256: string;
  files: number;
}

export interface LockFile {
  format: "komodo-lock";
  version: 2;
  binarySha256: string;
  testedAt: string;
  packages: Record<string, LockedPackage>;
  integrations?: Record<string, LegacyLockEntry>;
  apis?: Record<string, LegacyLockEntry>;
}

export async function readJson<T>(file: string, fallback: T): Promise<T> {
  try {
    return JSON.parse(await readFile(file, "utf8")) as T;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return fallback;
    throw error;
  }
}

export async function saveJson(file: string, value: unknown): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.${Math.random().toString(36).slice(2, 10)}.tmp`;
  await chmod(path.dirname(file), 0o700).catch(() => {});
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  await rename(temporary, file);
}

export async function digestTree(directory: string): Promise<{ hash: string; files: number }> {
  const hash = createHash("sha256");
  let files = 0;
  const visit = async (dir: string) => {
    for (const item of (await readdir(dir, { withFileTypes: true })).sort((a, b) =>
      a.name.localeCompare(b.name),
    )) {
      const full = path.join(dir, item.name);
      if (item.isSymbolicLink()) throw new Error(`Symlink is not permitted in repository: ${full}`);
      if (item.isDirectory()) await visit(full);
      else if (item.isFile()) {
        const rel = path.relative(directory, full).split(path.sep).join("/");
        hash.update(rel);
        hash.update("\0");
        hash.update(await readFile(full));
        hash.update("\0");
        files++;
      }
    }
  };
  await visit(directory);
  return { hash: hash.digest("hex"), files };
}

export async function digestFile(file: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk as Buffer);
  return hash.digest("hex");
}

function safeId(id: string): string {
  return id.replace(/[^\w.-]/g, "_");
}

function resolveDependencyId(requested: string, known: Set<string>): string {
  if (known.has(requested)) return requested;
  const suffixMatches = [...known].filter(
    (id) => id === requested || id.endsWith(`/${requested}`) || id.split("/").at(-1) === requested,
  );
  if (suffixMatches.length === 1) return suffixMatches[0]!;
  if (suffixMatches.length > 1) {
    throw new Error(`Ambiguous dependency ${requested}: ${suffixMatches.join(", ")}`);
  }
  throw new Error(`Missing dependency ${requested}`);
}

async function collectCandidateDirectories(
  config: RepoConfig,
): Promise<Array<{ kind: "api" | "integration"; root: string; directory: string }>> {
  const candidates: Array<{ kind: "api" | "integration"; root: string; directory: string }> = [];
  const builtIn = path.join(ROOT, "integrations", "APIs");
  for (const entry of await readdir(builtIn, { withFileTypes: true }).catch(() => [])) {
    if (entry.isDirectory()) {
      candidates.push({ kind: "api", root: ROOT, directory: path.join(builtIn, entry.name) });
    }
  }
  const pushConfigured = (root: string, cfg: RepoConfig) => {
    for (const directory of Object.values(cfg.apis ?? {})) {
      candidates.push({ kind: "api", root, directory: path.resolve(root, directory) });
    }
    for (const directory of Object.values(cfg.integrations ?? {})) {
      candidates.push({ kind: "integration", root, directory: path.resolve(root, directory) });
    }
  };
  pushConfigured(ROOT, config);
  for (const repo of config.repositories ?? []) {
    const checkout = repositoryDirectory(repo);
    const manifest = await readJson<Partial<RepoConfig> | null>(
      path.join(checkout, "komodo.repo.json"),
      null,
    );
    if (manifest) pushConfigured(checkout, manifest as RepoConfig);
  }
  return candidates;
}

export async function resolveRepository(
  config: RepoConfig | Promise<RepoConfig> = readJson<RepoConfig>(REPO_FILE, {
    pkvr: 1,
    repositories: [],
    integrations: {},
    apis: {},
  }),
): Promise<ResolvedRepository> {
  const cfg = await config;
  const candidates = await collectCandidateDirectories(cfg);
  const byDirectory = new Map<
    string,
    { kind: "api" | "integration"; root: string; directory: string }
  >();
  for (const candidate of candidates) {
    byDirectory.set(candidate.directory, candidate);
  }
  const records: PackageRecord[] = [];
  for (const candidate of [...byDirectory.values()].sort((a, b) =>
    a.directory.localeCompare(b.directory),
  )) {
    const descriptor = await readJson<Descriptor | null>(
      path.join(candidate.directory, candidate.kind === "api" ? "api.json" : "manifest.json"),
      null,
    );
    if (!descriptor || typeof descriptor.id !== "string" || !descriptor.id.trim()) continue;
    const entry = candidate.kind === "integration" ? descriptor.entry : "index.ts";
    const entryFile = entry
      ? path.resolve(candidate.directory, entry)
      : path.join(candidate.directory, "index.ts");
    const profile = descriptor.matcherProfile ?? "matchers.kmd";
    const profilePath = path.resolve(candidate.directory, profile);
    let profileData: MatcherProfile | null = null;
    try {
      const source = await readFile(profilePath, "utf8");
      profileData = profilePath.endsWith(".kmd")
        ? ((await loadMatcherModule(profilePath, candidate.directory)) as MatcherProfile)
        : (JSON.parse(source) as MatcherProfile);
    } catch {
      profileData = null;
    }
    const matchers: Matcher[] =
      profileData?.format === "komodo-phoenix-matchers" && Array.isArray(profileData.matchers)
        ? profileData.matchers
        : [];
    const extraDeps = cfg.dependencies?.[descriptor.id] ?? [];
    const declaredDeps = [
      ...(descriptor.dependencies ?? []),
      ...(descriptor.wraps ?? []),
      ...(descriptor.apis ?? []),
      ...extraDeps,
    ];
    records.push({
      id: descriptor.id,
      kind: candidate.kind,
      directory: candidate.directory,
      descriptor,
      matcherProfile: matchers.length ? profilePath : undefined,
      entryFile,
      dependencies: [...new Set(declaredDeps)],
      hooks: descriptor.hooks ?? matchers.map((matcher) => matcher.id),
      labels: matchers.map((matcher) => matcher.label),
    });
  }

  const byId = new Map<string, PackageRecord>();
  for (const record of records) {
    const existing = byId.get(record.id);
    if (existing) {
      throw new Error(
        `Duplicate package id ${record.id}: ${existing.directory}, ${record.directory}`,
      );
    }
    byId.set(record.id, record);
  }

  const edges: Array<{ from: string; to: string }> = [];
  const adjacency = new Map<string, string[]>();
  const indegree = new Map<string, number>();
  for (const id of byId.keys()) {
    adjacency.set(id, []);
    indegree.set(id, 0);
  }
  for (const record of records) {
    const deps = new Set(
      record.dependencies.map((dep) => resolveDependencyId(dep, new Set(byId.keys()))),
    );
    for (const dep of deps) {
      if (dep === record.id) throw new Error(`Package ${record.id} depends on itself`);
      adjacency.get(dep)!.push(record.id);
      indegree.set(record.id, indegree.get(record.id)! + 1);
      edges.push({ from: record.id, to: dep });
    }
  }

  const queue = [...byId.keys()].filter((id) => indegree.get(id) === 0).sort();
  const ordered: PackageRecord[] = [];
  while (queue.length) {
    const id = queue.shift()!;
    ordered.push(byId.get(id)!);
    for (const next of adjacency.get(id)!) {
      indegree.set(next, indegree.get(next)! - 1);
      if (indegree.get(next) === 0) {
        queue.push(next);
        queue.sort();
      }
    }
  }
  if (ordered.length !== byId.size) {
    const stuck = [...byId.keys()].filter((id) => (indegree.get(id) ?? 0) > 0);
    throw new Error(`Dependency cycle involving: ${stuck.join(", ")}`);
  }
  return { ordered, byId, edges };
}

export async function copyToSandbox(record: PackageRecord, modulesRoot: string): Promise<string> {
  const destination = path.join(modulesRoot, safeId(record.id));
  await chmod(modulesRoot, 0o700);
  await mkdir(destination, { recursive: true, mode: 0o700 });
  const copyTree = async (source: string, target: string) => {
    for (const item of await readdir(source, { withFileTypes: true })) {
      if (item.isSymbolicLink())
        throw new Error(`Symlink is not permitted: ${path.join(source, item.name)}`);
      const src = path.join(source, item.name);
      const dst = path.join(target, item.name);
      if (item.isDirectory()) {
        await mkdir(dst, { recursive: true, mode: 0o700 });
        await copyTree(src, dst);
      } else if (item.isFile()) {
        await copyFile(src, dst);
        await chmod(dst, 0o600);
      }
    }
  };
  await copyTree(record.directory, destination);
  return destination;
}

export async function validatePackage(
  record: PackageRecord,
  pureBinary: string,
  sandboxModules: string,
  allIds: Set<string>,
  globalSymbols: Map<string, string>,
): Promise<PackageReport> {
  const errors: string[] = [];
  const symbols: SymbolResolution[] = [];
  const { hash, files } = await digestTree(record.directory);
  const descriptor = record.descriptor;
  const relative = path.relative(ROOT, record.directory).split(path.sep).join("/");
  let binaryExports = new Set<string>();
  if (Array.isArray(descriptor.exports)) {
    const binary = await inspectPhoenixBinary(pureBinary, { importsOnly: true });
    binaryExports = new Set(binary.binaryExports.map((symbol) => symbol.name));
    for (const symbol of descriptor.exports) {
      if (!binaryExports.has(symbol)) errors.push(`declared binary export ${symbol} is absent`);
    }
  }

  if (descriptor.id !== record.id)
    errors.push(`descriptor id ${descriptor.id} differs from key ${record.id}`);
  for (const dep of record.dependencies) {
    if (!allIds.has(resolveDependencyId(dep, allIds))) errors.push(`unresolved dependency ${dep}`);
  }
  if (record.kind === "integration") {
    if (!descriptor.entry) errors.push("manifest.json needs an entry");
    else {
      const resolved = path.resolve(record.directory, descriptor.entry);
      if (!resolved.startsWith(`${record.directory}${path.sep}`))
        errors.push("entry escapes module directory");
      else if (
        !(await stat(resolved)
          .then((s) => s.isFile())
          .catch(() => false))
      ) {
        errors.push(`missing entry file ${descriptor.entry}`);
      }
    }
    for (const api of descriptor.apis ?? []) {
      if (!allIds.has(resolveDependencyId(api, allIds))) errors.push(`unknown API ${api}`);
    }
    if (!Array.isArray(descriptor.events)) errors.push("manifest.json needs an events array");
  }

  try {
    const copy = await copyToSandbox(record, sandboxModules);
    if (!copy.startsWith(`${sandboxModules}${path.sep}`)) errors.push("sandbox copy escaped root");
  } catch (error) {
    errors.push(`sandbox copy failed: ${error instanceof Error ? error.message : String(error)}`);
  }

  if (record.matcherProfile) {
    const image = await readElfImage(pureBinary);
    const source = await readFile(record.matcherProfile, "utf8");
    const profile: MatcherProfile = record.matcherProfile.endsWith(".kmd")
      ? ((await loadMatcherModule(
          record.matcherProfile,
          path.dirname(record.matcherProfile),
        )) as MatcherProfile)
      : (JSON.parse(source) as MatcherProfile);
    const labelSet = new Set<string>();
    for (const matcher of profile.matchers) {
      if (matcher.api !== profile.api) errors.push(`matcher ${matcher.id} escapes ${profile.api}`);
      if (!matcher.label || !/^[A-Za-z_][\w.:-]*$/.test(matcher.label)) {
        errors.push(`invalid label for ${matcher.id}`);
      } else if (
        globalSymbols.has(matcher.label) &&
        globalSymbols.get(matcher.label) !== matcher.id
      ) {
        errors.push(
          `label collision ${matcher.label} (${matcher.id} vs ${globalSymbols.get(matcher.label)})`,
        );
      } else {
        globalSymbols.set(matcher.label, matcher.id);
        labelSet.add(matcher.label);
      }
      if (matcher.status !== "ready") errors.push(`matcher ${matcher.id} is ${matcher.status}`);
    }
    for (const hook of record.hooks) {
      if (!profile.matchers.some((matcher) => matcher.id === hook)) {
        errors.push(`hook ${hook} has no matcher in ${relative}`);
      }
    }

    const discovery = await discoverPhoenixHooks(pureBinary, [record.matcherProfile]);
    const plan = await createPatchPlan(discovery, { binary: pureBinary });
    if (!plan.ready) errors.push(`patch plan blocked: ${plan.blockedBy}`);
    errors.push(...discovery.errors);
    errors.push(...plan.errors);
    for (const match of discovery.matches) {
      const matcher = profile.matchers.find((item) => item.id === match.id);
      if (matcher && matcher.label && !labelSet.has(matcher.label)) continue;
      if (match.hookId !== stableHookId(match.id)) errors.push(`hookId mismatch for ${match.id}`);
      const expectedAddress = BigInt(match.patternAddress) + BigInt(matcher?.addend ?? 0);
      if (`0x${expectedAddress.toString(16)}` !== match.address) {
        errors.push(`offset mismatch for ${match.id}`);
      }
      const patch = plan.patches.find((item) => item.id === match.id);
      if (!patch) {
        errors.push(`no jump logic for ${match.id}`);
        continue;
      }
      try {
        await planTrampoline(image, BigInt(match.address), match.abi);
      } catch (error) {
        errors.push(
          `jump logic failed for ${match.id}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      symbols.push({
        id: match.id,
        label: matcher?.label ?? match.label,
        hookId: match.hookId,
        patternAddress: match.patternAddress,
        address: match.address,
        fileOffset: patch.fileOffset,
        stolenLength: patch.stolenLength,
        detourSize: patch.detourSize,
        abi: `${patch.abi.kind}/${patch.abi.convention ?? "sysv64"}`,
      });
    }
    if (profile.matchers.length && !discovery.matches.length) {
      errors.push("no symbols resolved on pure Discord binary");
    }
    const declaredLabels = descriptor.labels;
    if (declaredLabels && typeof declaredLabels === "object") {
      for (const [label, id] of Object.entries(declaredLabels as Record<string, unknown>)) {
        if (!profile.matchers.some((matcher) => matcher.id === id && matcher.label === label)) {
          errors.push(`label ${label} does not match matcher ${String(id)}`);
        }
      }
    }
  } else if (record.hooks.length) {
    errors.push(`declares hooks ${record.hooks.join(", ")} without a matcher profile`);
  }

  return {
    id: record.id,
    kind: record.kind,
    status: errors.length ? "fail" : "pass",
    sha256: hash,
    files,
    dependencies: record.dependencies,
    symbols,
    labels: record.labels,
    exports: (descriptor.exports ?? []).filter((symbol) => binaryExports.has(symbol)),
    errors,
  };
}

export async function lockVerifiedPackages(
  reports: PackageReport[],
  repo: ResolvedRepository,
  binarySha256: string,
): Promise<LockFile> {
  const existing = await readJson<LockFile>(LOCK_FILE, {
    format: "komodo-lock",
    version: 2,
    binarySha256,
    testedAt: new Date().toISOString(),
    packages: {},
  });
  const packages: Record<string, LockedPackage> = { ...(existing.packages ?? {}) };
  for (const report of reports) {
    if (report.status !== "pass") throw new Error(`Refusing to lock failed package ${report.id}`);
    const record = repo.byId.get(report.id)!;
    packages[report.id] = {
      kind: report.kind,
      directory: path.relative(ROOT, record.directory).split(path.sep).join("/"),
      version: record.descriptor.version ?? 1,
      sha256: report.sha256,
      files: report.files,
      status: "verified",
      binarySha256,
      symbols: report.symbols,
      labels: report.labels,
      exports: report.exports,
      dependencies: report.dependencies,
    };
  }
  const lock: LockFile = {
    format: "komodo-lock",
    version: 2,
    binarySha256,
    testedAt: new Date().toISOString(),
    packages,
    ...(existing.integrations ? { integrations: existing.integrations } : {}),
    ...(existing.apis ? { apis: existing.apis } : {}),
  };
  await saveJson(LOCK_FILE, lock);
  return lock;
}

export async function assertVerifiedLock(binarySha256?: string): Promise<LockFile> {
  const lock = await readJson<LockFile | null>(LOCK_FILE, null);
  const report = await readJson<{ ok: boolean; binarySha256: string } | null>(
    path.join(STATE, "build", "test-report.json"),
    null,
  );
  if (!lock || lock.format !== "komodo-lock" || !report || !report.ok) {
    throw new Error("Pure Discord binary has not passed kmdo test; refusing to patch or install");
  }
  if (binarySha256 && lock.binarySha256 !== binarySha256) {
    throw new Error(`Lock is for a different Discord binary (${lock.binarySha256})`);
  }
  const repo = await resolveRepository();
  if (!repo.ordered.length) throw new Error("No packages in repository to verify");
  for (const record of repo.ordered) {
    const entry = lock.packages?.[record.id];
    if (!entry || entry.status !== "verified") {
      throw new Error(`Package ${record.id} is not hash-locked. Run kmdo test`);
    }
    const tree = await digestTree(record.directory);
    if (tree.hash !== entry.sha256 || tree.files !== entry.files) {
      throw new Error(`Package ${record.id} changed since kmdo test. Run kmdo test again`);
    }
  }
  return lock;
}
