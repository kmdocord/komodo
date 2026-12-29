import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { spawnSync } from "node:child_process";
import {
  access,
  chmod,
  copyFile,
  cp,
  mkdir,
  open,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { pipeline } from "node:stream/promises";
import { build as esbuild } from "esbuild";
import { createBrotliDecompress, inflateSync } from "node:zlib";
import { minimatch } from "minimatch";
import * as prettier from "prettier";
import { minify } from "terser";
import figlet from "figlet";
import {
  Architecture,
  Channel,
  type Manifest,
  Platform,
} from "../types/Manifest.d";
import { downloadDiscord } from "./Downloader";
import { androidCommand } from "./Android";
import {
  type CustomModule,
  customModuleLocations,
  discoverCustomModules,
} from "./sidecar/CustomModules";
import {
  inspectPhoenixBinary,
  type PhoenixBinaryReport,
} from "./sidecar/Disassembler";
import { readExecutableImage } from "./sidecar/Executable";
import {
  applyLivePatch,
  patchPhoenixBinary,
  type PatchedBinaryResult,
  verifyPatchedBinary,
  writePatchedBinary,
} from "./sidecar/Patcher";
import {
  createPatchPlan,
  discoverPhoenixHooks,
  type Matcher,
  type MatcherProfile,
  type PatchPlan,
  stableHookId,
} from "./sidecar/BinaryPatcher";
import { unpackTarStream } from "./Tar";
import {
  digestFile as repoDigestFile,
  digestTree as repoDigestTree,
  LOCK_FILE,
  type LockFile,
  readJson,
  repositoryDirectory,
  type RepoConfig,
  saveJson as saveRepoJson,
} from "./Repository";
import { ProgressBar } from "./tui/Progress";
import { loadMatcherModule } from "./sidecar/KmdModules";
import { renderKmdTypeScript } from "./sidecar/MatcherLanguage";
import { generateKmdBindings } from "../kmd/bindings";
import { toNodeReadable } from "./WebStream";
import { startTrampolineServer } from "./TrampolineServer";

const ROOT = process.cwd();
const TOOLCHAIN_ROOT = path.dirname(fileURLToPath(import.meta.url));
const REPO_FILE = path.join(ROOT, "komodo.repo.json");
const STATE = path.join(ROOT, ".kmdo");
const ESC = "\u001b[";
const RESET = `${ESC}0m`;
const ANSI_REGEX = /\u001b\[[0-9;]*m/g;

type RGB = readonly [number, number, number];

const PALETTE: readonly RGB[] = [
  [247, 194, 217],
  [192, 198, 255],
  [164, 232, 224],
  [252, 224, 184],
];

const TRANS_PALETTE: readonly RGB[] = [
  [91, 206, 250],
  [245, 169, 184],
  [255, 255, 255],
  [245, 169, 184],
  [91, 206, 250],
];

const NORD_BACKGROUND: RGB = [46, 52, 64];

type KmdoRunner = "bun" | "node";

function selectedRunner(): KmdoRunner {
  const value = process.env.KMDO_RUNNER ?? "bun";
  if (value !== "bun" && value !== "node") {
    throw new Error(`KMDO_RUNNER must be bun or node, received ${value}`);
  }
  return value;
}

interface FormatterConfig {
  engine?: "@komodo" | "prettier";
  preset?: "@komodo";
  config?: Record<string, unknown>;
  options?: Record<string, unknown>;
  include?: string[];
  exclude?: string[];
}

interface ApiDescriptor {
  id: string;
  version?: string | number;
  types?: string;
  typeExport?: string;
  matcherProfile?: string;
  entry?: string;
  hooks?: string[];
  [field: string]: unknown;
}

interface IntegrationManifest {
  id: string;
  version?: string | number;
  entry?: string;
  [field: string]: unknown;
}

interface CommandSpec {
  group:
    | "Build & Patch"
    | "Binary Tools"
    | "Integrations"
    | "Repository"
    | "Sidecar";
  usage: string;
  description: string;
}

const COMMANDS: Record<string, CommandSpec> = {
  build: {
    group: "Build & Patch",
    usage: "build [phoenix-binary] [--enable-notices]",
    description:
      "Compile integrations, download Phoenix, and produce a verified patch",
  },
  update: {
    group: "Build & Patch",
    usage: "update [installed-phoenix-directory]",
    description:
      "Patch the latest Phoenix release and atomically update an installation",
  },
  rollback: {
    group: "Build & Patch",
    usage: "rollback [installed-phoenix-directory]",
    description: "Restore the previous Phoenix installation bundle",
  },
  inspect: {
    group: "Build & Patch",
    usage: "inspect <bin> [matcher.kmd]",
    description: "Discover Phoenix hooks or run one KMD development query",
  },
  patch: {
    group: "Build & Patch",
    usage: "patch <bin> [output]",
    description: "Safely apply patches to Phoenix",
  },
  unpatch: {
    group: "Build & Patch",
    usage: "unpatch [patched-bin] [patch-report]",
    description: "Restore a verified original Phoenix executable",
  },
  "live-patch": {
    group: "Build & Patch",
    usage: "live-patch <pid> <bin> [addr]",
    description: "Inject trampolines into an active process",
  },
  verify: {
    group: "Binary Tools",
    usage: "verify <patched-bin> [plan]",
    description: "Verify trampolines against active patch",
  },
  xrefs: {
    group: "Binary Tools",
    usage: "xrefs <patched-bin> <string...>",
    description: "Find cross-references for Phoenix strings",
  },
  download: {
    group: "Binary Tools",
    usage: "download [platform-arch|--all] [channel]",
    description: "Download and unpack a Phoenix bundle",
  },
  android: {
    group: "Binary Tools",
    usage: "android download|build|install [options]",
    description:
      "Download Phoenix Android splits and build or install an ARM64 APK",
  },
  serve: {
    group: "Sidecar",
    usage: "serve [port]",
    description: "Start the local Trampoline sidecar HTTP server for Companion",
  },
  load: {
    group: "Integrations",
    usage: "load <dir>",
    description: "Register and lock an integration",
  },
  migrate: {
    group: "Integrations",
    usage: "migrate <dir>",
    description: "Migrate an existing integration into config",
  },
  lock: {
    group: "Integrations",
    usage: "lock <dir>",
    description:
      "Record the SHA256 hash of a dir in komodo.lock.json to prevent tampering",
  },
  custom: {
    group: "Integrations",
    usage: "custom <list | paths>",
    description: "List custom modules or print directories",
  },
  repo: {
    group: "Repository",
    usage: "repo <add|remove|get|link|fmt> <url|directory|plugin>",
    description: "Manage remote and local integration repositories",
  },
  types: {
    group: "Integrations",
    usage: "types",
    description: "Generate types for le API plugins",
  },
  startup: {
    group: "Build & Patch",
    usage: "startup <enable|disable|status> [phoenix-launcher]",
    description: "Manage the per-user startup entry for patched Phoenix",
  },
};

const emptyConfig: RepoConfig = {
  pkvr: 1,
  roots: ["integrations/"],
  repositories: [],
  integrations: {},
  apis: {},
};

const emptyLock = (): LockFile => ({
  format: "komodo-lock",
  version: 2,
  binarySha256: "",
  testedAt: "",
  packages: {},
  integrations: {},
});

function fg(r: number, g: number, b: number, text: string) {
  return `${ESC}38;2;${r};${g};${b}m${text}${RESET}`;
}

function bg(r: number, g: number, b: number, text: string) {
  return `${ESC}48;2;${r};${g};${b}m${text}${RESET}`;
}

function dim(text: string) {
  return fg(130, 138, 155, text);
}

function cell(
  fr: number,
  fgc: number,
  fb: number,
  br: number,
  bgc: number,
  bb: number,
  ch: string,
) {
  return `${ESC}38;2;${fr};${fgc};${fb}m${ESC}48;2;${br};${bgc};${bb}m${ch}`;
}

function stripAnsi(text: string): string {
  return text.replace(ANSI_REGEX, "");
}

function sliceByVisibleLength(text: string, maxVisible: number): string {
  if (maxVisible <= 0) return "";
  let visible = 0;
  let result = "";
  let i = 0;

  while (i < text.length && visible < maxVisible) {
    if (text[i] === "\u001b") {
      const end = text.indexOf("m", i);
      if (end !== -1) {
        result += text.slice(i, end + 1);
        i = end + 1;
        continue;
      }
    }
    result += text[i]!;
    visible += 1;
    i += 1;
  }

  if (result.includes("\u001b[")) {
    result += RESET;
  }
  return result;
}

function clamp01(value: number) {
  return Math.min(1, Math.max(0, value));
}

function smoothstep(edge0: number, edge1: number, x: number) {
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

function expoOut(t: number): number {
  return t === 1 ? 1 : 1 - Math.pow(2, -10 * t);
}

function mix(a: number, b: number, t: number) {
  return Math.round(a + (b - a) * t);
}

function mixRgb(a: RGB, b: RGB, t: number): RGB {
  const k = clamp01(t);
  return [mix(a[0], b[0], k), mix(a[1], b[1], k), mix(a[2], b[2], k)];
}

function blendDifference(base: RGB, top: RGB): RGB {
  return [
    Math.abs(base[0] - top[0]),
    Math.abs(base[1] - top[1]),
    Math.abs(base[2] - top[2]),
  ];
}

function sampleFromPalette(palette: readonly RGB[], t: number): RGB {
  const wrapped = ((t % 1) + 1) % 1;
  const scaled = wrapped * palette.length;
  const idx = Math.floor(scaled) % palette.length;
  const next = (idx + 1) % palette.length;
  const frac = scaled - Math.floor(scaled);
  const a = palette[idx]!;
  const b = palette[next]!;
  return [mix(a[0], b[0], frac), mix(a[1], b[1], frac), mix(a[2], b[2], frac)];
}

function samplePalette(t: number): RGB {
  return sampleFromPalette(PALETTE, t);
}

function sampleTransPalette(t: number): RGB {
  return sampleFromPalette(TRANS_PALETTE, t);
}

function sampleNordBackdrop(_t: number, _maskStrength = 1): RGB {
  return NORD_BACKGROUND;
}

function applyMaskedNordBackdrop(
  line: string,
  phaseOffset = 0,
  maskStrength = 1,
): string {
  const plain = stripAnsi(line);
  if (!plain.length) {
    const [r, g, b] = sampleNordBackdrop(phaseOffset, maskStrength);
    return `${ESC}48;2;${r};${g};${b}m`;
  }

  const firstNonSpace = plain.search(/\S/);
  const lastNonSpace =
    plain.length - [...plain].reverse().findIndex((ch) => !/\s/.test(ch));
  const [nr, ng, nb] = sampleNordBackdrop(phaseOffset, maskStrength);
  const hasAnsi = line.includes("\u001b[");
  const styled = hasAnsi
    ? line.split(RESET).join(`${RESET}${ESC}48;2;${nr};${ng};${nb}m`)
    : line;

  const prefix = plain.slice(0, firstNonSpace);
  const activeSlice = sliceByVisibleLength(styled, lastNonSpace);
  const activePart =
    firstNonSpace > 0 ? activeSlice.slice(firstNonSpace) : activeSlice;
  const suffix = plain.slice(lastNonSpace);

  return `${prefix}${ESC}48;2;${nr};${ng};${nb}m${activePart}${RESET}${suffix}`;
}

function fillNordRow(line: string, columns: number, _phaseOffset = 0): string {
  const clipped = sliceByVisibleLength(line, columns);
  const visible = [...stripAnsi(clipped)].length;
  const [r, g, b] = NORD_BACKGROUND;
  const background = `${ESC}48;2;${r};${g};${b}m`;
  const styled = `${background}${clipped.replaceAll(RESET, `${RESET}${background}`)}`;
  return `${styled}${background}${" ".repeat(Math.max(0, columns - visible))}${RESET}`;
}

function gradient(text: string, phase = 0) {
  const len = Math.max(1, text.length - 1);
  return [...text]
    .map((char, i) => {
      const [r, g, b] = samplePalette((i / len) * 0.85 + phase);
      return fg(r, g, b, char);
    })
    .join("");
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function animationsDisabled(): boolean {
  return !process.stdout.isTTY || Boolean(process.env.KMDO_NO_ANIMATION);
}

const randomMotds = [
  "NOT AFFILIATED WITH DISCORD INCORPORATION!",
  "cute communication platform",
  "is goog",
  "200,000 loc is NOT necessary for a good discord phoenix patcher",
  "uwu",
  "the code",
];
const motd = randomMotds[Math.floor(Math.random() * randomMotds.length)];

function buildLogoLines(text: string): string[] {
  const raw = [
    ..."\n".repeat(3),
    ...figlet
      .textSync(text, {
        font: "3D-ASCII",
        horizontalLayout: "default",
        verticalLayout: "default",
      })
      .split("\n"),
    motd!,
    ..."\n".repeat(3),
  ];
  while (raw.length && raw[0]!.trim() === "") raw.shift();
  while (raw.length && raw[raw.length - 1]!.trim() === "") raw.pop();
  return raw;
}

async function swipeLineLog(...lines: string[]) {
  if (!lines.length) return;

  if (!process.stdout.isTTY) {
    for (const line of lines) console.log(stripAnsi(line));
    return;
  }

  const rows = process.stdout.rows ?? 24;
  const cols = process.stdout.columns ?? 80;
  const visibleCount = Math.min(Math.max(1, rows - 1), lines.length);
  const block = lines.slice(lines.length - visibleCount).map((line, idx) => {
    const masked = applyMaskedNordBackdrop(line, idx * 0.08, 0.85);
    return fillNordRow(masked, cols, idx * 0.08);
  });

  const maxLineWidth = Math.max(
    1,
    ...block.map((line) => stripAnsi(line).length),
  );
  const maxDiagonal = Math.max(1, block.length - 1 + maxLineWidth);
  const frames = Math.min(40, Math.max(12, maxDiagonal));

  process.stdout.write(`${ESC}?25l`);
  try {
    for (let step = 1; step <= frames; step++) {
      const eased = expoOut(step / frames);
      const front = eased * maxDiagonal;

      for (let r = 0; r < block.length; r++) {
        const lineCols = Math.max(
          0,
          Math.min(maxLineWidth, Math.floor(front - r)),
        );
        const partial = fillNordRow(
          sliceByVisibleLength(block[r]!, lineCols),
          cols,
          r * 0.08,
        );
        process.stdout.write(`${partial}${ESC}K\n`);
      }

      process.stdout.write(`${ESC}${block.length}A\r`);
      await sleep(12);
    }

    for (const line of block) {
      process.stdout.write(`${line}${ESC}K\n`);
    }
  } finally {
    process.stdout.write(`${ESC}?25h`);
  }
}

async function endCapLine() {
  if (!process.stdout.isTTY) {
    console.log();
    return;
  }

  const lineText = "─".repeat(Math.max(4, (process.stdout.columns ?? 80) - 2));
  const totalChars = lineText.length;
  const steps = Math.min(totalChars, 36);

  const renderUpTo = (count: number) =>
    Array.from(lineText.slice(0, count), (ch, idx) => {
      const pos = idx / Math.max(1, lineText.length);
      const [r, g, b] = samplePalette(pos);
      const [nr, ng, nb] = NORD_BACKGROUND;
      return `${ESC}38;2;${r};${g};${b}m${ESC}48;2;${nr};${ng};${nb}m${ch}${RESET}`;
    }).join("");

  for (let i = 1; i <= steps; i++) {
    const revealCount = Math.max(
      1,
      Math.round(expoOut(i / steps) * totalChars),
    );
    process.stdout.write(`\r${renderUpTo(revealCount)}${ESC}K`);
    await sleep(12);
  }
  process.stdout.write(`\r${renderUpTo(totalChars)}${ESC}K\n`);
}

function decodePngRgba(bytes: Uint8Array): {
  width: number;
  height: number;
  rgba: Uint8Array;
} | null {
  const sig = [137, 80, 78, 71, 13, 10, 26, 10];
  for (let i = 0; i < sig.length; i++) {
    if (bytes[i] !== sig[i]) return null;
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idatChunks: Uint8Array[] = [];

  while (offset + 8 <= bytes.length) {
    const length = view.getUint32(offset);
    const type = String.fromCharCode(
      bytes[offset + 4]!,
      bytes[offset + 5]!,
      bytes[offset + 6]!,
      bytes[offset + 7]!,
    );
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    if (dataEnd + 4 > bytes.length) break;

    if (type === "IHDR") {
      width = view.getUint32(dataStart);
      height = view.getUint32(dataStart + 4);
      bitDepth = bytes[dataStart + 8]!;
      colorType = bytes[dataStart + 9]!;
    } else if (type === "IDAT") {
      idatChunks.push(bytes.subarray(dataStart, dataEnd));
    } else if (type === "IEND") {
      break;
    }
    offset = dataEnd + 4;
  }

  if (
    !width ||
    !height ||
    bitDepth !== 8 ||
    (colorType !== 2 && colorType !== 6)
  ) {
    return null;
  }

  const channels = colorType === 6 ? 4 : 3;
  const raw = inflateSync(Buffer.concat(idatChunks));
  const stride = width * channels;
  const rgba = new Uint8Array(width * height * 4);
  const prevRow = new Uint8Array(stride);
  const currRow = new Uint8Array(stride);

  const paeth = (a: number, b: number, c: number) => {
    const p = a + b - c;
    const pa = Math.abs(p - a);
    const pb = Math.abs(p - b);
    const pc = Math.abs(p - c);
    if (pa <= pb && pa <= pc) return a;
    if (pb <= pc) return b;
    return c;
  };

  let srcPos = 0;
  for (let y = 0; y < height; y++) {
    const filterType = raw[srcPos++] ?? 0;
    for (let i = 0; i < stride; i++) {
      const x = raw[srcPos++] ?? 0;
      const a = i >= channels ? currRow[i - channels]! : 0;
      const b = prevRow[i]!;
      const c = i >= channels ? prevRow[i - channels]! : 0;

      let recon = x;
      if (filterType === 1) recon = (x + a) & 0xff;
      else if (filterType === 2) recon = (x + b) & 0xff;
      else if (filterType === 3) recon = (x + ((a + b) >> 1)) & 0xff;
      else if (filterType === 4) recon = (x + paeth(a, b, c)) & 0xff;

      currRow[i] = recon;
    }

    for (let x = 0; x < width; x++) {
      const sIdx = x * channels;
      const dIdx = (y * width + x) * 4;
      rgba[dIdx] = currRow[sIdx]!;
      rgba[dIdx + 1] = currRow[sIdx + 1]!;
      rgba[dIdx + 2] = currRow[sIdx + 2]!;
      rgba[dIdx + 3] = channels === 4 ? currRow[sIdx + 3]! : 255;
    }

    prevRow.set(currRow);
  }

  return { width, height, rgba };
}

function pixelateSprite(
  rgba: Uint8Array,
  srcW: number,
  srcH: number,
  gridW: number,
  gridH: number,
): string[] {
  const lines: string[] = [];
  for (let gy = 0; gy < gridH; gy++) {
    const y0 = Math.floor((gy * srcH) / gridH);
    const y1 = Math.max(y0 + 1, Math.floor(((gy + 1) * srcH) / gridH));
    let row = "";

    for (let gx = 0; gx < gridW; gx++) {
      const x0 = Math.floor((gx * srcW) / gridW);
      const x1 = Math.max(x0 + 1, Math.floor(((gx + 1) * srcW) / gridW));

      let alphaSum = 0;
      let lumSum = 0;
      let count = 0;

      for (let py = y0; py < y1; py++) {
        for (let px = x0; px < x1; px++) {
          const idx = (py * srcW + px) * 4;
          const r = rgba[idx]!;
          const g = rgba[idx + 1]!;
          const b = rgba[idx + 2]!;
          const a = rgba[idx + 3]!;

          const effectiveAlpha =
            a < 40 || (r > 240 && g > 240 && b > 240 && a > 200) ? 0 : a / 255;
          alphaSum += effectiveAlpha;
          lumSum += (0.299 * r + 0.587 * g + 0.114 * b) / 255;
          count++;
        }
      }

      const avgAlpha = alphaSum / Math.max(1, count);
      const avgLum = lumSum / Math.max(1, count);

      if (avgAlpha < 0.22) {
        row += " ";
      } else if (avgAlpha > 0.72) {
        row += avgLum < 0.45 ? "█" : "▓";
      } else {
        row += "▒";
      }
    }
    lines.push(row);
  }
  return lines;
}

async function getPixelatedIcon(
  gridW: number,
  gridH: number,
): Promise<string[]> {
  for (const asset of [
    path.join(ROOT, "assets", "komodo-dragon.png"),
    path.join(STATE, "icon.png"),
  ]) {
    try {
      const decoded = decodePngRgba(await readFile(asset));
      if (decoded) {
        return pixelateSprite(
          decoded.rgba,
          decoded.width,
          decoded.height,
          gridW,
          gridH,
        );
      }
    } catch {}
  }

  return figlet
    .textSync("K", { font: "3-D" })
    .split("\n")
    .slice(0, gridH)
    .map((line) => line.padEnd(gridW, " ").slice(0, gridW));
}

async function intro() {
  const logo = buildLogoLines("KMDO");

  if (!process.stdout.isTTY) {
    console.log(logo.join("\n"));
    return;
  }
  if (process.env.KMDO_NO_ANIMATION) {
    for (let i = 0; i < logo.length; i++) {
      console.log(gradient(logo[i]!, i * 0.08));
    }
    return;
  }

  const iconHeight = Math.min(logo.length, 7);
  const iconWidth = 14;
  const gap = 3;
  const sprite = await getPixelatedIcon(iconWidth, iconHeight);

  const logoHeight = logo.length;
  const logoWidth = Math.max(...logo.map((line) => line.length));
  const combinedWidth = logoWidth + gap + iconWidth;

  const columns = Math.max(1, process.stdout.columns || 80);
  const rows = Math.max(1, process.stdout.rows || 24);
  const width = Math.min(columns, combinedWidth + 8);
  const height = Math.min(rows, Math.max(logoHeight + 6, 14));
  const originLeft = Math.floor((columns - width) / 2);
  const originTop = Math.floor((rows - height) / 2);
  const groupTop = Math.floor((height - logoHeight) / 2);
  const groupLeft = Math.floor((width - combinedWidth) / 2);

  const logoLeft = groupLeft;
  const spriteLeft = groupLeft + logoWidth + gap;
  const spriteTop = groupTop + Math.floor((logoHeight - iconHeight) / 2);

  const wipeInFrames = 24;
  const holdFrames = 36;
  const wipeOutFrames = 24;
  const totalFrames = wipeInFrames + holdFrames + wipeOutFrames;
  const ramp = [" ", " ", " ", "░", "▒"];

  const [nordR, nordG, nordB] = NORD_BACKGROUND;
  const nordFill = `${ESC}48;2;${nordR};${nordG};${nordB}m${" ".repeat(columns)}${RESET}`;
  process.stdout.write(`${ESC}?25l${ESC}2J`);
  for (let y = 0; y < rows; y++) {
    process.stdout.write(`${ESC}${y + 1};1H${nordFill}`);
  }
  let previousRows = Array.from({ length: height }, () =>
    Array.from({ length: width }, () => " "),
  );
  try {
    for (let frame = 0; frame < totalFrames; frame++) {
      const t = frame * 0.14;
      const pulse = 0.72 + 0.28 * Math.sin(frame * 0.22);

      let phase: "in" | "hold" | "out" = "hold";
      let progress = 1;
      if (frame < wipeInFrames) {
        phase = "in";
        progress = (frame + 1) / wipeInFrames;
      } else if (frame >= wipeInFrames + holdFrames) {
        phase = "out";
        progress = (frame - (wipeInFrames + holdFrames) + 1) / wipeOutFrames;
      }

      const out: string[][] = [];

      for (let y = 0; y < height; y++) {
        const row = Array.from({ length: width }, () => " ");
        for (let x = 0; x < width; x++) {
          const u = x / Math.max(1, width - 1);
          const v = y / Math.max(1, height - 1);
          const coord = clamp01(u * 0.85 + v * 0.15);

          const span = 0.22;
          const sweepPos = progress * (1 + span) - span * 0.5;

          const inMask =
            phase === "in"
              ? 1 -
                smoothstep(sweepPos - span * 0.5, sweepPos + span * 0.5, coord)
              : 1;
          const outMask =
            phase === "out"
              ? smoothstep(sweepPos - span * 0.5, sweepPos + span * 0.5, coord)
              : 1;

          const activeMask =
            phase === "in" ? inMask : phase === "out" ? outMask : 1;

          if (
            (phase === "in" && inMask <= 0.01) ||
            (phase === "out" && outMask <= 0.01)
          ) {
            continue;
          }

          const nx = (x - width / 2) / (width * 0.38);
          const ny = (y - height / 2) / (height * 0.42);

          const plasma =
            Math.sin(nx * 2.4 + t) +
            Math.sin(ny * 3.1 - t * 0.85) +
            Math.sin((nx + ny) * 2.0 + t * 0.65) +
            Math.sin(Math.hypot(nx * 1.1, ny * 1.4) * 3.2 - t * 1.3);

          let meta = 0;
          for (let orb = 0; orb < 3; orb++) {
            const ox = Math.sin(t * 0.7 + orb * 2.094) * 0.58;
            const oy = Math.cos(t * 0.9 + orb * 2.094) * 0.42;
            meta += 0.18 / (Math.hypot(nx - ox, ny - oy) + 0.26);
          }

          const field = ((plasma + 4) / 8) * 0.72 + Math.min(1, meta) * 0.28;
          const tint = field * 0.9 + (x / width) * 0.2 + frame * 0.02;
          const [pr, pg, pb] = samplePalette(tint);

          const distToFront = Math.abs(coord - sweepPos);
          const band = clamp01(1 - distToFront / (span * 0.65));
          const wipeGrad = samplePalette(coord * 0.9 + frame * 0.03);
          const ly = y - groupTop;
          const lx = x - logoLeft;
          const logoChar =
            ly >= 0 && ly < logoHeight && lx >= 0 && lx < logo[ly]!.length
              ? logo[ly]![lx]!
              : " ";

          const sy = y - spriteTop;
          const sx = x - spriteLeft;
          const spriteChar =
            sy >= 0 && sy < iconHeight && sx >= 0 && sx < iconWidth
              ? sprite[sy]![sx]!
              : " ";

          if (spriteChar !== " ") {
            const wavePhase =
              (sx / Math.max(1, iconWidth - 1)) * 0.55 +
              (sy / Math.max(1, iconHeight - 1)) * 0.25 +
              frame * 0.045;
            const transFg = sampleTransPalette(wavePhase);
            const maskedBackdrop = NORD_BACKGROUND;
            const finalFg =
              phase === "hold"
                ? transFg
                : mixRgb(transFg, wipeGrad, band * 0.45);

            row[x] = cell(
              finalFg[0],
              finalFg[1],
              finalFg[2],
              maskedBackdrop[0],
              maskedBackdrop[1],
              maskedBackdrop[2],
              spriteChar,
            );
          } else if (logoChar !== " ") {
            const waveLight = samplePalette(t * 0.18 + (x / width) * 0.45);
            const [dr, dg, db] = blendDifference(
              [
                Math.round(pr * 0.85),
                Math.round(pg * 0.85),
                Math.round(pb * 0.85),
              ],
              [255 - waveLight[0], 255 - waveLight[1], 255 - waveLight[2]],
            );

            const fgColor = mixRgb(
              wipeGrad,
              [dr, dg, db],
              clamp01(activeMask * 0.75 + (1 - band) * 0.25),
            );

            const bgColor = NORD_BACKGROUND;

            row[x] = cell(
              fgColor[0],
              fgColor[1],
              fgColor[2],
              bgColor[0],
              bgColor[1],
              bgColor[2],
              logoChar,
            );
          } else {
            const level = Math.min(
              ramp.length - 1,
              Math.max(0, Math.floor(field * ramp.length)),
            );
            const bgColor = NORD_BACKGROUND;
            const baseFg: RGB = [
              Math.round(pr * pulse),
              Math.round(pg * pulse),
              Math.round(pb * pulse),
            ];
            const fgColor =
              phase === "hold" ? baseFg : mixRgb(baseFg, wipeGrad, band * 0.65);

            if (ramp[level] !== " ")
              row[x] = cell(
                fgColor[0],
                fgColor[1],
                fgColor[2],
                bgColor[0],
                bgColor[1],
                bgColor[2],
                ramp[level]!,
              );
          }
        }
        out.push(row);
      }

      let updates = "";
      for (let y = 0; y < height; y++) {
        const current = out[y]!;
        let x = 0;
        while (x < width) {
          if (current[x] === previousRows[y]![x]) {
            x++;
            continue;
          }
          const start = x;
          let span = "";
          while (x < width && current[x] !== previousRows[y]![x]) {
            span += current[x]!;
            previousRows[y]![x] = current[x]!;
            x++;
          }
          updates += `${ESC}${originTop + y + 1};${originLeft + start + 1}H${ESC}48;2;${nordR};${nordG};${nordB}m${span}${RESET}`;
        }
      }
      if (updates) process.stdout.write(updates);
      await sleep(12);
    }
  } finally {
    process.stdout.write(`${ESC}?25h${RESET}`);
  }

  process.stdout.write(`${ESC}${rows};1H`);
}

function buildHelpLines(): string[] {
  const lines: string[] = [
    "",
    `  ${gradient("KMDO", 0.0)}  ${dim("Komodo CLI")}`,
    `  ${dim("Usage:")}  kmdo <command> [options]`,
    "",
  ];

  const groups: CommandSpec["group"][] = [
    "Build & Patch",
    "Binary Tools",
    "Integrations",
    "Repository",
  ];

  const maxUsage =
    Math.max(...Object.values(COMMANDS).map((cmd) => cmd.usage.length)) + 2;

  for (let i = 0; i < groups.length; i++) {
    const group = groups[i]!;
    const entries = Object.values(COMMANDS).filter(
      (cmd) => cmd.group === group,
    );
    if (!entries.length) continue;

    const [r, g, b] = samplePalette(i / groups.length);
    lines.push(`  ${fg(r, g, b, `~ ${group.toUpperCase()}`)}`);

    for (const cmd of entries) {
      const paddedUsage = cmd.usage.padEnd(maxUsage, " ");
      lines.push(
        `    ${fg(235, 240, 250, paddedUsage)} ${dim(cmd.description)}`,
      );
    }
    lines.push("");
  }

  lines.push(
    `  ${dim("Env (Visuals):")}     KMDO_NO_ANIMATION=1   Disable terminal animations`,
  );
  lines.push(`  ${dim("Env (Runner):")}      KMDO_RUNNER=bun|node`);
  lines.push("");
  return lines;
}

async function printHelp() {
  const lines = buildHelpLines();
  if (animationsDisabled()) {
    console.log(lines.map(stripAnsi).join("\n"));
    return;
  }
  await swipeLineLog(...lines);
}

const json = readJson;
const saveJson = saveRepoJson;
const digestTree = repoDigestTree;
const digestFile = repoDigestFile;

function toPosixPath(target: string): string {
  return path.relative(ROOT, target).split(path.sep).join("/");
}

async function bundleAndMinify(
  entrypoints: string[],
  errorLabel: string,
): Promise<{ code: string; bytes: number; sha256: string }> {
  const userPluginAliases: Record<string, string> = {
    "@api/Settings": "integrations/user/api/Settings.ts",
    "@components/Paragraph": "integrations/user/components/Paragraph.ts",
    "@utils/types": "integrations/user/utils/types.ts",
    "@utils/constants": "integrations/user/utils/constants.ts",
    "@webpack/common": "integrations/user/webpack/common.ts",
  };
  const bundle = await esbuild({
    entryPoints: entrypoints,
    absWorkingDir: ROOT,
    platform: "browser",
    format: "esm",
    bundle: true,
    write: false,
    minify: false,
    sourcemap: false,
    logLevel: "silent",
    plugins: [
      {
        name: "kmdo-userplugin-imports",
        setup(build) {
          build.onResolve(
            { filter: /^@(api|components|utils|webpack)\// },
            (args) => {
              const target = userPluginAliases[args.path];
              return target ? { path: path.resolve(ROOT, target) } : undefined;
            },
          );
        },
      },
    ],
  });
  const source = bundle.outputFiles[0]?.text;
  if (source === undefined) {
    throw new Error(`${errorLabel} produced no bundled output`);
  }
  const minified = await minify(source, {
    module: true,
    compress: true,
    mangle: true,
    format: { comments: false },
  });
  if (!minified.code) {
    throw new Error(`${errorLabel} minifier produced no output`);
  }
  return {
    code: minified.code,
    bytes: Buffer.byteLength(minified.code),
    sha256: createHash("sha256").update(minified.code).digest("hex"),
  };
}

async function runTypecheck(project: string, label: string): Promise<void> {
  const configPath = path.resolve(ROOT, project);
  const compiler = path.join(
    TOOLCHAIN_ROOT,
    "..",
    "node_modules",
    "typescript",
    "bin",
    "tsc",
  );
  const result = spawnSync(
    process.execPath,
    [compiler, "--noEmit", "--pretty", "-p", configPath],
    {
      cwd: ROOT,
      stdio: "inherit",
    },
  );
  if (result.error)
    throw new Error(
      `Could not launch TypeScript check for ${label}: ${result.error.message}`,
    );
  if (result.status !== 0)
    throw new Error(`TypeScript check failed for ${label}`);
}

async function compileCustomModule(module: CustomModule): Promise<{
  output: string;
  bytes: number;
  sha256: string;
}> {
  const name = createHash("sha1")
    .update(`${module.area}:${module.id}`)
    .digest("hex")
    .slice(0, 16);
  const temporary = path.join(STATE, "build", "custom", "bundles", name);
  const outputDirectory = path.join(STATE, "build", "custom", module.area);
  await mkdir(outputDirectory, { recursive: true });

  if (/\.tsx?$/.test(module.entryFile)) {
    const typecheckConfig = path.join(temporary, "tsconfig.json");
    await mkdir(temporary, { recursive: true });
    await writeFile(
      typecheckConfig,
      JSON.stringify(
        {
          extends: path.join(
            ROOT,
            "integrations",
            module.area === "user" ? "user/tsconfig.json" : "tsconfig.json",
          ),
          include: [module.entryFile],
        },
        null,
        2,
      ),
    );
    await runTypecheck(typecheckConfig, `${module.area} ${module.id}`);
  }

  const built = await bundleAndMinify(
    [module.entryFile],
    `Compilation failed for custom ${module.area} ${module.id}`,
  );
  const outputFile = path.join(
    outputDirectory,
    `${name}-${built.sha256.slice(0, 12)}.mjs`,
  );
  await writeFile(outputFile, built.code);
  return {
    output: toPosixPath(outputFile),
    bytes: built.bytes,
    sha256: built.sha256,
  };
}

async function configuredRepositoryApis(
  config: RepoConfig,
): Promise<CustomModule[]> {
  const builtInRoot = path.resolve(ROOT, "integrations", "APIs");
  const modules: CustomModule[] = [];
  const seen = new Set<string>();
  for (const directory of Object.values(config.apis ?? {})) {
    const moduleDirectory = path.resolve(ROOT, directory);
    if (
      moduleDirectory === builtInRoot ||
      moduleDirectory.startsWith(`${builtInRoot}${path.sep}`)
    ) {
      continue;
    }
    if (seen.has(moduleDirectory)) continue;
    const descriptor = path.join(moduleDirectory, "api.json");
    const metadata = await json<ApiDescriptor | null>(descriptor, null);
    if (!metadata?.id) continue;
    const entry =
      typeof metadata.entry === "string" ? metadata.entry : "index.ts";
    const entryFile = path.resolve(moduleDirectory, entry);
    if (
      path.isAbsolute(entry) ||
      !entryFile.startsWith(`${moduleDirectory}${path.sep}`)
    ) {
      throw new Error(
        `Repository API entry escapes its plugin folder: ${metadata.id}`,
      );
    }
    if (
      !(await stat(entryFile)
        .then((item) => item.isFile())
        .catch(() => false))
    ) {
      throw new Error(`Repository API ${metadata.id} is missing ${entry}`);
    }
    const matcherProfile =
      typeof metadata.matcherProfile === "string"
        ? metadata.matcherProfile
        : undefined;
    const matcherProfileFile = matcherProfile
      ? path.resolve(moduleDirectory, matcherProfile)
      : undefined;
    if (
      matcherProfile &&
      (path.isAbsolute(matcherProfile) ||
        !matcherProfileFile!.startsWith(`${moduleDirectory}${path.sep}`))
    ) {
      throw new Error(
        `Repository API matcher profile escapes its plugin folder: ${metadata.id}`,
      );
    }
    modules.push({
      area: "api",
      id: metadata.id,
      directory: moduleDirectory,
      descriptor,
      entry,
      entryFile,
      ...(matcherProfile ? { matcherProfile, matcherProfileFile } : {}),
      declaredApis: [],
      declaredEvents: [],
    });
    seen.add(moduleDirectory);
  }
  return modules;
}

function embeddedPhoenixLauncher(): string {
  return `#!/bin/sh
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
STARTUP_STATE="$ROOT/.kmdo-startup-state"
PREVIOUS=$(cat "$ROOT/.kmdo-previous-path" 2>/dev/null || true)
if [ -f "$STARTUP_STATE" ] && [ -n "$PREVIOUS" ] && [ -d "$PREVIOUS" ]; then
  restore=0
  if [ -t 0 ]; then
    printf 'Phoenix did not exit cleanly last time. Press r to restore the previous version, or Enter to continue. '
    IFS= read -r choice
    [ "$choice" = r ] && restore=1
  elif command -v zenity >/dev/null 2>&1; then
    zenity --question --title='Phoenix recovery' --text='Phoenix did not exit cleanly last time. Restore the previous version?' && restore=1
  elif command -v kdialog >/dev/null 2>&1; then
    kdialog --yesno 'Phoenix did not exit cleanly last time. Restore the previous version?' && restore=1
  fi
  if [ "$restore" -eq 1 ]; then
    cd /
    FAILED="$ROOT.kmdo-failed-$$"
    if mv "$ROOT" "$FAILED"; then
      if mv "$PREVIOUS" "$ROOT"; then exec "$ROOT/DiscordDevelopment" "$@"; fi
      mv "$FAILED" "$ROOT"
    fi
  fi
fi
printf 'running\\n' > "$STARTUP_STATE.tmp" && mv "$STARTUP_STATE.tmp" "$STARTUP_STATE"
export KMDO_EMBEDDED=1
export KMDO_ROOT="$ROOT"
export KMDO_BINDINGS="$ROOT/.kmdo/build/native-bindings.json"
export KMDO_REGISTRY="$ROOT/.kmdo/build/custom-modules.json"
export KMDO_BINARY="$ROOT/bin/discord-phoenix"
export KMDO_PATCH_REPORT="$ROOT/.kmdo/build/patch-report.json"
export KMDO_NATIVE_HOOKS="$ROOT/.kmdo/build/native-hooks.json"
export KMDO_LOADER="$ROOT/.kmdo/runtime/loader.mjs"
export KMDO_READY_FILE="$ROOT/.kmdo/runtime-status.json"
if [ "$(uname -s)" = Darwin ]; then
  export DYLD_INSERT_LIBRARIES="$ROOT/lib/discord-phoenix/libkomodo-agent.dylib\${DYLD_INSERT_LIBRARIES:+:$DYLD_INSERT_LIBRARIES}"
else
  export LD_PRELOAD="$ROOT/lib/discord-phoenix/libkomodo-agent.so\${LD_PRELOAD:+:$LD_PRELOAD}"
fi
"$ROOT/bin/discord-phoenix" "$@"
status=$?
if [ "$status" -eq 0 ]; then rm -f "$STARTUP_STATE"; else printf 'crashed %s\\n' "$status" > "$STARTUP_STATE"; fi
exit "$status"
`;
}

async function packageEmbeddedRuntime(
  packageRoot: string,
  enableNotices = false,
): Promise<void> {
  const buildRoot = path.join(STATE, "build");
  const embeddedRoot = path.join(packageRoot, ".kmdo");
  const embeddedBuild = path.join(embeddedRoot, "build");
  const runtimeDirectory = path.join(embeddedRoot, "runtime");
  const nativeBuildDirectory =
    process.platform === "win32" ? "quickjs-build-windows" : "quickjs-build";
  const agentName =
    process.platform === "win32"
      ? "libkomodo-agent.dll"
      : process.platform === "darwin"
        ? "libkomodo-agent.dylib"
        : "libkomodo-agent.so";
  const agentSource = path.join(STATE, nativeBuildDirectory, agentName);
  const agentTarget = path.join(
    packageRoot,
    "lib",
    "discord-phoenix",
    agentName,
  );
  await access(agentSource).catch(() => {
    throw new Error(`Embedded runtime library is missing at ${agentSource}`);
  });
  await mkdir(embeddedBuild, { recursive: true });
  for (const entry of await readdir(buildRoot, { withFileTypes: true })) {
    if (entry.name === "package") continue;
    await cp(
      path.join(buildRoot, entry.name),
      path.join(embeddedBuild, entry.name),
      { recursive: true, force: true },
    );
  }
  await mkdir(runtimeDirectory, { recursive: true });
  await cp(
    path.join(ROOT, "sidecar", "quickjs", "loader.mjs"),
    path.join(runtimeDirectory, "loader.mjs"),
  );
  await cp(agentSource, agentTarget);
  if (process.platform !== "win32") await chmod(agentTarget, 0o755);
  if (process.platform === "win32") {
    const windowsLauncher = path.join(
      STATE,
      "quickjs-build-windows",
      "DiscordDevelopment.exe",
    );
    await cp(windowsLauncher, path.join(packageRoot, "DiscordDevelopment.exe"));
  } else {
    const launcher = path.join(packageRoot, "DiscordDevelopment");
    await writeFile(launcher, embeddedPhoenixLauncher(), { mode: 0o755 });
    await chmod(launcher, 0o755);
  }

  const storeSource = path.join(STATE, "store");
  if (
    await stat(storeSource).then(
      () => true,
      () => false,
    )
  ) {
    await cp(storeSource, path.join(embeddedRoot, "store"), {
      recursive: true,
      force: true,
    });
  }
  if (!enableNotices) {
    const integrityFile = path.join(
      packageRoot,
      "lib",
      "discord-phoenix",
      "integrity.json",
    );
    const integrity = JSON.parse(await readFile(integrityFile, "utf8")) as {
      files?: Record<string, unknown>;
    };
    if (!integrity.files)
      throw new Error("Phoenix integrity manifest has no files map");
    const bytes = await readFile(agentTarget);
    integrity.files[`lib/discord-phoenix/${agentName}`] = {
      sha256: createHash("sha256").update(bytes).digest("hex"),
      size: bytes.byteLength,
    };
    const temporary = `${integrityFile}.${process.pid}.tmp`;
    await writeFile(temporary, `${JSON.stringify(integrity, null, 2)}\n`);
    await rename(temporary, integrityFile);
  }
  const nativeBindings = JSON.parse(
    await readFile(path.join(embeddedBuild, "native-bindings.json"), "utf8"),
  ) as {
    bindings?: Array<{ abi?: { callable?: boolean; entry?: boolean } }>;
  };
  const bindingCount = nativeBindings.bindings?.length ?? 0;
  const callableCount =
    nativeBindings.bindings?.filter(
      (binding) => binding.abi?.callable === true && binding.abi.entry === true,
    ).length ?? 0;
  console.log(`OK`);
}

async function compile(
  binaryPath?: string,
  options: { enableNotices?: boolean } = {},
) {
  await intro();

  if (
    !["linux", "darwin", "win32"].includes(process.platform) ||
    process.arch !== "x64"
  ) {
    throw new Error(
      "Embedded Phoenix hook dispatch currently builds on x86_64 Linux, macOS, and Windows",
    );
  }
  const buildScript =
    process.platform === "win32"
      ? "build-windows-agent.sh"
      : "build-quickjs.sh";
  const nativeBuild = spawnSync(
    process.platform === "win32"
      ? (process.env.KMDO_BASH ?? "bash")
      : "/bin/bash",
    [path.join(ROOT, "scripts", buildScript)],
    { cwd: ROOT, stdio: "inherit" },
  );
  if (nativeBuild.error || nativeBuild.status !== 0) {
    throw new Error(
      `Could not build the embedded Phoenix runtime${nativeBuild.error ? `, ${nativeBuild.error.message}` : `, status ${nativeBuild.status}`}`,
    );
  }

  for (const project of [
    "integrations/tsconfig.json",
    "integrations/user-project.tsconfig.json",
  ]) {
    await runTypecheck(project, project);
  }

  const bar = new ProgressBar("BUILD");
  const started = Date.now();
  const updateBuildProgress = (fraction: number, detail: string) => {
    const elapsedSeconds = (Date.now() - started) / 1000;
    void bar.update({
      fraction,
      elapsedSeconds,
      etaSeconds:
        fraction > 0 ? (elapsedSeconds * (1 - fraction)) / fraction : undefined,
      detail,
    });
  };

  const config = await json<RepoConfig>(REPO_FILE, emptyConfig);
  const customModules = [
    ...(await discoverCustomModules()),
    ...(await configuredRepositoryApis(config)),
  ];
  const customApiModules = customModules.filter(
    (module) => module.area === "api",
  );
  const apis = await readdir(path.join(ROOT, "integrations", "APIs"), {
    withFileTypes: true,
  }).catch(() => []);
  const apiModules = apis
    .filter((entry) => entry.isDirectory())
    .map((entry) => ({
      api: entry.name,
      directory: path.join(ROOT, "integrations", "APIs", entry.name),
    }))
    .sort((left, right) => left.api.localeCompare(right.api));
  const apiNames = apiModules.map((module) => module.api);

  const profiles: Array<{ file: string; api: string; matchers: Matcher[] }> =
    [];
  const matcherIds = new Set<string>();
  const nativeHookIds = new Map<number, string>();
  const apiIds = new Set<string>();
  const apiContracts: unknown[] = [];
  const integrationIds = new Set(Object.keys(config.integrations ?? {}));
  const integrationManifestIds = new Set<string>();
  const availableMatcherApis = new Set([
    ...apiNames,
    ...customApiModules.map((module) => module.id),
  ]);

  const totalWork =
    apiNames.length +
    Object.keys(config.integrations ?? {}).length +
    customModules.length +
    customApiModules.length +
    1;
  let completed = 0;

  for (const { api, directory: apiDir } of apiModules) {
    const contract = await json<ApiDescriptor | null>(
      path.join(apiDir, "api.json"),
      null,
    );
    if (!contract || typeof contract.id !== "string") {
      throw new Error(`API ${api} needs api.json with an id`);
    }
    if (apiIds.has(contract.id)) {
      throw new Error(`Duplicate API id ${contract.id}`);
    }
    apiIds.add(contract.id);

    const profilePath = path.join(
      apiDir,
      contract.matcherProfile ?? "matchers.kmd",
    );
    const profile = profilePath.endsWith(".kmd")
      ? await loadMatcherModule(profilePath, apiDir)
      : await json<MatcherProfile | null>(profilePath, null);
    if (
      !profile ||
      profile.format !== "komodo-phoenix-matchers" ||
      profile.api !== api ||
      !Array.isArray(profile.matchers)
    ) {
      throw new Error(
        `${api} needs a scoped matcher profile at ${path.relative(ROOT, profilePath)}`,
      );
    }

    for (const matcher of profile.matchers) {
      if (matcher.api !== api) {
        throw new Error(`Matcher ${matcher.id} escapes API folder ${api}`);
      }
      if (matcherIds.has(matcher.id)) {
        throw new Error(`Duplicate matcher id ${matcher.id}`);
      }
      matcherIds.add(matcher.id);

      const hookId = stableHookId(matcher.id);
      const previousId = nativeHookIds.get(hookId);
      if (previousId && previousId !== matcher.id) {
        throw new Error(
          `Native hook id collision between ${previousId} and ${matcher.id}`,
        );
      }
      nativeHookIds.set(hookId, matcher.id);
    }

    for (const contextApi of profile.contextApis ?? []) {
      if (contextApi === api || !availableMatcherApis.has(contextApi)) {
        throw new Error(
          `API ${api} declares an unavailable matcher context ${contextApi}`,
        );
      }
    }

    profiles.push({ file: profilePath, api, matchers: profile.matchers });
    const arm64Directory = path.join(apiDir, "android-arm64");
    const arm64Files = await readdir(arm64Directory).catch(() => []);
    for (const arm64File of arm64Files.filter((file) =>
      file.endsWith(".kmd"),
    )) {
      const arm64ProfilePath = path.join(arm64Directory, arm64File);
      const arm64Profile = await loadMatcherModule(arm64ProfilePath, apiDir);
      if (
        arm64Profile.api !== api ||
        arm64Profile.architecture !== "aarch64" ||
        arm64Profile.target !== profile.target
      ) {
        throw new Error(
          `${path.relative(ROOT, arm64ProfilePath)} must be an AArch64 ${api} profile for ${profile.target}`,
        );
      }
      for (const matcher of arm64Profile.matchers) {
        if (matcher.api !== api || matcherIds.has(matcher.id)) {
          throw new Error(
            `Android matcher ${matcher.id} is duplicated or escapes API ${api}`,
          );
        }
        matcherIds.add(matcher.id);
        const hookId = stableHookId(matcher.id);
        const previousId = nativeHookIds.get(hookId);
        if (previousId && previousId !== matcher.id) {
          throw new Error(
            `Native hook id collision between ${previousId} and ${matcher.id}`,
          );
        }
        nativeHookIds.set(hookId, matcher.id);
      }
      profiles.push({
        file: arm64ProfilePath,
        api,
        matchers: arm64Profile.matchers,
      });
    }
    const missing = (contract.hooks ?? []).filter(
      (hook: string) =>
        !profile.matchers.some((matcher) => matcher.id === hook),
    );
    if (missing.length) {
      throw new Error(
        `API ${api} refers to unknown Phoenix matchers ${missing.join(", ")}`,
      );
    }

    apiContracts.push({
      ...contract,
      matchers: profile.matchers.map((matcher) => ({
        ...matcher,
        hookId: stableHookId(matcher.id),
      })),
      hookStatus: Object.fromEntries(
        (contract.hooks ?? []).map((hook) => [
          hook,
          profile.matchers.find((matcher) => matcher.id === hook)?.status ??
            "missing",
        ]),
      ),
    });

    completed++;
    updateBuildProgress(
      apiNames.length ? completed / totalWork : 0,
      `API ${api}`,
    );
  }

  const builtInApiIds = new Set(apiIds);
  for (const module of customApiModules) {
    if (!module.matcherProfileFile) continue;
    if (apiIds.has(module.id))
      throw new Error(
        `Custom API id conflicts with an existing API: ${module.id}`,
      );
    const profile = await loadMatcherModule(
      module.matcherProfileFile,
      module.directory,
    );
    if (profile.api !== module.id) {
      throw new Error(
        `Custom API matcher profile must use API id ${module.id}`,
      );
    }
    for (const contextApi of profile.contextApis) {
      if (contextApi === module.id || !availableMatcherApis.has(contextApi)) {
        throw new Error(
          `Custom API ${module.id} declares an unavailable matcher context ${contextApi}`,
        );
      }
    }
    for (const matcher of profile.matchers) {
      if (matcherIds.has(matcher.id))
        throw new Error(`Duplicate matcher id ${matcher.id}`);
      matcherIds.add(matcher.id);
      const hookId = stableHookId(matcher.id);
      const previousId = nativeHookIds.get(hookId);
      if (previousId && previousId !== matcher.id) {
        throw new Error(
          `Native hook id collision between ${previousId} and ${matcher.id}`,
        );
      }
      nativeHookIds.set(hookId, matcher.id);
    }
    apiIds.add(module.id);
    profiles.push({
      file: module.matcherProfileFile,
      api: module.id,
      matchers: profile.matchers,
    });
    apiContracts.push({
      id: module.id,
      matcherProfile: module.matcherProfile,
      custom: true,
      matchers: profile.matchers.map((matcher) => ({
        ...matcher,
        hookId: stableHookId(matcher.id),
      })),
    });
    completed++;
    updateBuildProgress(completed / totalWork, `Custom API ${module.id}`);
  }

  const matchers = profiles.flatMap((profile) => profile.matchers);
  const manifestRows: unknown[] = [];
  const buildRows: Array<{
    id: string;
    entry: string;
    output: string;
    bytes: number;
    sha256: string;
  }> = [];
  const runtimeIntegrations: Array<{
    area: "user";
    id: string;
    source: string;
    descriptor: string;
    descriptorData: IntegrationManifest;
    declaredApis: string[];
    declaredEvents: string[];
    output: string;
    bytes: number;
    sha256: string;
  }> = [];
  const buildRoot = path.join(STATE, "build", "integrations");
  await mkdir(buildRoot, { recursive: true });

  for (const [id, directory] of Object.entries(config.integrations ?? {})) {
    const folder = path.resolve(ROOT, directory);
    const manifest = await json<IntegrationManifest | null>(
      path.join(folder, "manifest.json"),
      null,
    );
    if (!manifest || typeof manifest.entry !== "string") {
      manifestRows.push({ id, directory, status: "missing-manifest" });
      continue;
    }
    if (integrationManifestIds.has(manifest.id)) {
      throw new Error(`Duplicate user integration id ${manifest.id}`);
    }
    integrationManifestIds.add(manifest.id);
    integrationIds.add(manifest.id);

    const entryPath = path.resolve(folder, manifest.entry);
    if (!entryPath.startsWith(`${folder}${path.sep}`)) {
      throw new Error(`Integration entry escapes its directory: ${id}`);
    }

    const built = await bundleAndMinify(
      [entryPath],
      `TypeScript compilation failed for ${id}`,
    );
    const outputFile = path.join(
      buildRoot,
      `${createHash("sha1").update(id).digest("hex").slice(0, 12)}-${built.sha256.slice(0, 12)}.mjs`,
    );
    await writeFile(outputFile, built.code);

    buildRows.push({
      id,
      entry: path.relative(ROOT, entryPath),
      output: path.relative(ROOT, outputFile),
      bytes: built.bytes,
      sha256: built.sha256,
    });
    runtimeIntegrations.push({
      area: "user",
      id: manifest.id,
      source: folder,
      descriptor: path.join(folder, "manifest.json"),
      descriptorData: manifest,
      declaredApis: Array.isArray(manifest.apis)
        ? manifest.apis.filter(
            (value): value is string => typeof value === "string",
          )
        : [],
      declaredEvents: Array.isArray(manifest.events)
        ? manifest.events.filter(
            (value): value is string => typeof value === "string",
          )
        : [],
      output: path.relative(ROOT, outputFile),
      bytes: built.bytes,
      sha256: built.sha256,
    });

    const tree = await digestTree(folder);
    manifestRows.push({ id, directory, manifest, ...tree });
    completed++;
    updateBuildProgress(completed / totalWork, `Integration ${id}`);
  }

  const builtInApiEntry = path.join(ROOT, "integrations", "APIs", "index.ts");
  const builtInApiOutput = path.join(STATE, "build", "apis", "runtime.mjs");
  await mkdir(path.dirname(builtInApiOutput), { recursive: true });
  const builtInApi = await bundleAndMinify(
    [builtInApiEntry],
    "Built-in API compilation failed",
  );
  await writeFile(builtInApiOutput, builtInApi.code);

  const customRows: Array<{
    area: CustomModule["area"];
    id: string;
    source: string;
    descriptor: string;
    descriptorData: unknown;
    matcherProfile?: string;
    declaredApis: string[];
    declaredEvents: string[];
    output: string;
    bytes: number;
    sha256: string;
  }> = [];
  const compiledCustomApiIds = new Set<string>();

  for (const module of customModules) {
    if (module.area === "api" && builtInApiIds.has(module.id)) {
      throw new Error(
        `Custom API id conflicts with a built-in API: ${module.id}`,
      );
    }
    if (module.area === "api" && compiledCustomApiIds.has(module.id)) {
      throw new Error(`Duplicate custom API id ${module.id}`);
    }
    if (module.area === "user" && integrationIds.has(module.id)) {
      throw new Error(
        `Custom user integration id conflicts with a project integration: ${module.id}`,
      );
    }
    if (module.area === "api") {
      apiIds.add(module.id);
      compiledCustomApiIds.add(module.id);
    } else integrationIds.add(module.id);

    const built = await compileCustomModule(module);
    const descriptorData: unknown = await json<unknown>(
      module.descriptor,
      null,
    );
    customRows.push({
      area: module.area,
      id: module.id,
      source: module.directory,
      descriptor: module.descriptor,
      descriptorData,
      ...(module.matcherProfile
        ? { matcherProfile: module.matcherProfile }
        : {}),
      declaredApis: module.declaredApis,
      declaredEvents: module.declaredEvents,
      ...built,
    });

    if (module.area === "user") {
      manifestRows.push({
        id: module.id,
        directory: module.directory,
        descriptor: module.descriptor,
        status: "compiled-user-integration",
        output: built.output,
        bytes: built.bytes,
        sha256: built.sha256,
      });
    }

    completed++;
    updateBuildProgress(
      completed / totalWork,
      `Custom ${module.area} ${module.id}`,
    );
  }

  updateBuildProgress(1, "Integration compilation complete");
  await bar.finish("Integration compilation complete");

  const targetBinary = binaryPath
    ? path.resolve(binaryPath)
    : (await downloadCommand()).binaryPath;
  const bundleFiles = path.resolve(path.dirname(targetBinary), "..");
  const hasBundleLayout =
    path.basename(path.dirname(targetBinary)) === "bin" &&
    ((await stat(path.join(bundleFiles, "DiscordDevelopment")).catch(
      () => null,
    )) !== null ||
      (await stat(path.join(bundleFiles, "DiscordDevelopment.exe")).catch(
        () => null,
      )) !== null) &&
    (await stat(path.join(bundleFiles, "lib", "discord-phoenix")).catch(
      () => null,
    )) !== null;
  let patchedBinary = path.join(STATE, "build", path.basename(targetBinary));
  let integrityFile: string | undefined;
  if (hasBundleLayout) {
    const packageDirectory = path.join(STATE, "build", "package");
    await rm(packageDirectory, { recursive: true, force: true });
    await mkdir(path.dirname(packageDirectory), { recursive: true });
    await cp(bundleFiles, packageDirectory, { recursive: true, force: true });
    patchedBinary = path.join(
      packageDirectory,
      "bin",
      path.basename(targetBinary),
    );
    integrityFile = path.join(
      packageDirectory,
      "lib",
      "discord-phoenix",
      "integrity.json",
    );
    console.log(
      "Copied the complete Phoenix bundle, including CEF and media runtimes.",
    );
  }
  await patchCommand(targetBinary, patchedBinary);

  if (integrityFile && !options.enableNotices) {
    const integrity = JSON.parse(
      await readFile(integrityFile, "utf8"),
    ) as Record<string, unknown>;
    const files = integrity.files;
    if (!files || typeof files !== "object" || Array.isArray(files)) {
      throw new Error(`Invalid Phoenix integrity manifest at ${integrityFile}`);
    }
    const entries = files as Record<string, unknown>;
    const relativeExecutable = `bin/${path.basename(targetBinary)}`;
    const entry = entries[relativeExecutable];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(
        `Phoenix integrity manifest has no ${relativeExecutable} entry`,
      );
    }
    const bytes = await readFile(patchedBinary);
    entries[relativeExecutable] = {
      ...(entry as Record<string, unknown>),
      sha256: createHash("sha256").update(bytes).digest("hex"),
      size: bytes.byteLength,
    };
    await writeFile(integrityFile, `${JSON.stringify(integrity, null, 2)}\n`);
    console.log(
      "Updated Phoenix integrity metadata for the patched executable.",
    );
  } else if (integrityFile) {
    console.log(
      "Phoenix integrity notices are enabled. Original integrity metadata was kept.",
    );
  }
  if (hasBundleLayout) {
    console.log(
      `Runnable Phoenix bundle at ${path.join(
        STATE,
        "build",
        "package",
        process.platform === "win32"
          ? "DiscordDevelopment.exe"
          : "DiscordDevelopment",
      )}`,
    );
  }

  await saveJson(path.join(STATE, "build", "hooks.json"), {
    format: "komodo-hooks",
    version: 1,
    target: "discord-phoenix-rust-gpui",
    apis: apiContracts,
    integrationManifests: manifestRows,
    integrationBuilds: buildRows,
    customModules: customRows,
  });
  await saveJson(path.join(STATE, "build", "hook-ids.json"), {
    format: "komodo-hook-ids",
    version: 1,
    ids: [...nativeHookIds].map(([hookId, id]) => ({ hookId, id })),
  });
  await saveJson(path.join(STATE, "build", "custom-modules.json"), {
    format: "komodo-custom-modules",
    version: 1,
    directories: customModuleLocations(),
    builtInApiModule: toPosixPath(builtInApiOutput),
    modules: [
      ...customRows.filter((module) => module.area === "api"),
      ...runtimeIntegrations,
      ...customRows.filter((module) => module.area === "user"),
    ],
  });

  if (hasBundleLayout) {
    await packageEmbeddedRuntime(
      path.join(STATE, "build", "package"),
      options.enableNotices,
    );
  }

  await swipeLineLog(
    `~ built ${matchers.length} Phoenix matchers, ${apiNames.length} APIs, and a whopping ${manifestRows.length} integrations.`,
    `~ ...and wrote ${path.join(STATE, "build", "hooks.json")}`,
  );

  const oversized = buildRows.filter((row) => row.bytes >= 1024 * 1024);
  if (oversized.length) {
    console.warn(`${oversized.length} integration output(s) exceed 1 MiB`);
  }
}

interface UpdateJournal {
  format: "komodo-update-journal";
  version: 1;
  phase: "prepared" | "old-moved" | "new-installed";
  target: string;
  staging: string;
  previous: string;
  previousSha256: string;
  nextSha256: string;
}

async function writeAtomicJson(file: string, value: unknown): Promise<void> {
  await mkdir(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.${Date.now()}.tmp`;
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, {
    mode: 0o600,
  });
  await rename(temporary, file);
}

async function recoverUpdateJournal(): Promise<void> {
  const journalFile = path.join(STATE, "update-journal.json");
  const journal = await json<UpdateJournal | null>(journalFile, null);
  if (!journal) return;
  const targetExists = await stat(journal.target).then(
    () => true,
    () => false,
  );
  const previousExists = await stat(journal.previous).then(
    () => true,
    () => false,
  );
  const stagingExists = await stat(journal.staging).then(
    () => true,
    () => false,
  );
  const installedMatches =
    targetExists && (await bundleDigest(journal.target)) === journal.nextSha256;
  if (installedMatches) {
    await writeAtomicJson(path.join(STATE, "update-state.json"), {
      format: "komodo-update-state",
      version: 1,
      target: journal.target,
      previous: journal.previous,
      previousSha256: journal.previousSha256,
      currentSha256: journal.nextSha256,
      updatedAt: new Date().toISOString(),
    });
    await rm(journalFile, { force: true });
    return;
  }
  if ((!targetExists || journal.phase !== "prepared") && previousExists) {
    if (targetExists)
      await rm(journal.target, { recursive: true, force: true });
    await rename(journal.previous, journal.target);
  }
  if (stagingExists)
    await rm(journal.staging, { recursive: true, force: true });
  await rm(journalFile, { force: true });
  console.warn(
    "Recovered an interrupted Phoenix update by restoring the previous bundle.",
  );
}

async function bundleDigest(directory: string): Promise<string> {
  return (await repoDigestTree(directory)).hash;
}

async function acquireUpdateLock(file: string) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const handle = await open(file, "wx", 0o600);
      await handle.writeFile(`${process.pid}\n`);
      await handle.sync();
      return handle;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      const owner = Number(await readFile(file, "utf8").catch(() => "0"));
      if (owner && Number.isSafeInteger(owner)) {
        try {
          process.kill(owner, 0);
          throw new Error("Another Phoenix update is already running");
        } catch (ownerError) {
          if ((ownerError as NodeJS.ErrnoException).code !== "ESRCH") {
            if (
              ownerError instanceof Error &&
              ownerError.message.includes("already running")
            ) {
              throw ownerError;
            }
            throw new Error("Another Phoenix update is already running");
          }
        }
      } else {
        const lockStat = await stat(file).catch(() => null);
        if (!lockStat || Date.now() - lockStat.mtimeMs < 30_000) {
          throw new Error("Another Phoenix update is starting");
        }
      }
      await rm(file, { force: true });
    }
  }
  throw new Error("Could not acquire the Phoenix update lock");
}

async function recordedInstallDirectory(): Promise<string | undefined> {
  const state = await json<{ target?: string } | null>(
    path.join(STATE, "update-state.json"),
    null,
  );
  return process.env.KMDO_INSTALL_DIR ?? state?.target;
}

async function updateCommand(installDirectory?: string) {
  const selectedDirectory =
    installDirectory ?? (await recordedInstallDirectory());
  if (!selectedDirectory) {
    throw new Error(
      "First update needs an install directory, pass it once or set KMDO_INSTALL_DIR",
    );
  }
  await recoverUpdateJournal();
  await mkdir(STATE, { recursive: true });
  const lockPath = path.join(STATE, "phoenix-update.lock");
  const lock = await acquireUpdateLock(lockPath);
  try {
    const target = path.resolve(selectedDirectory);
    if (target === path.resolve(path.join(STATE, "build", "package"))) {
      throw new Error(
        "Update needs the installed bundle directory, not the build output",
      );
    }
    const executable = path.join(target, "bin", "discord-phoenix");
    if (
      !(await stat(executable).then(
        () => true,
        () => false,
      ))
    ) {
      throw new Error(`Phoenix installation not found at ${target}`);
    }
    await compile();
    const built = path.join(STATE, "build", "package");
    const staging = `${target}.kmdo-staging-${process.pid}`;
    const previous = `${target}.kmdo-previous`;
    await rm(staging, { recursive: true, force: true });
    await cp(built, staging, { recursive: true, force: true });
    if (process.platform === "linux") {
      await writeFile(
        path.join(staging, ".kmdo-previous-path"),
        `${previous}\n`,
        {
          mode: 0o600,
        },
      );
    }
    const previousSha256 = await bundleDigest(target);
    const nextSha256 = await bundleDigest(staging);
    if (
      await stat(previous).then(
        () => true,
        () => false,
      )
    ) {
      const archived = `${previous}.${Date.now()}`;
      await rename(previous, archived);
    }
    const journal: UpdateJournal = {
      format: "komodo-update-journal",
      version: 1,
      phase: "prepared",
      target,
      staging,
      previous,
      previousSha256,
      nextSha256,
    };
    const journalFile = path.join(STATE, "update-journal.json");
    await writeAtomicJson(journalFile, journal);
    await rename(target, previous);
    journal.phase = "old-moved";
    await writeAtomicJson(journalFile, journal);
    try {
      await rename(staging, target);
      journal.phase = "new-installed";
      await writeAtomicJson(journalFile, journal);
      await writeAtomicJson(path.join(STATE, "update-state.json"), {
        format: "komodo-update-state",
        version: 1,
        target,
        previous,
        previousSha256,
        currentSha256: nextSha256,
        updatedAt: new Date().toISOString(),
      });
      await rm(journalFile, { force: true });
    } catch (error) {
      await rm(target, { recursive: true, force: true }).catch(() => undefined);
      await rename(previous, target).catch(() => undefined);
      await rm(journalFile, { force: true }).catch(() => undefined);
      throw error;
    }
    console.log(
      `Updated Phoenix at ${target}. Previous bundle retained at ${previous}.`,
    );
  } finally {
    await lock.close();
    await rm(lockPath, { force: true });
  }
}

async function rollbackCommand(installDirectory?: string) {
  await recoverUpdateJournal();
  const stateFile = path.join(STATE, "update-state.json");
  const state = await json<{
    target: string;
    previous: string;
    previousSha256: string;
  } | null>(stateFile, null);
  if (!state) throw new Error("No previous Phoenix bundle is recorded");
  const selectedDirectory =
    installDirectory ?? (await recordedInstallDirectory());
  if (!selectedDirectory) {
    throw new Error("rollback needs the installed Phoenix directory");
  }
  const target = path.resolve(selectedDirectory);
  if (target !== path.resolve(state.target))
    throw new Error("Install directory does not match the recorded update");
  if ((await bundleDigest(state.previous)) !== state.previousSha256) {
    throw new Error("Previous Phoenix bundle hash changed; refusing rollback");
  }
  const failed = `${target}.kmdo-failed-${Date.now()}`;
  await rename(target, failed);
  try {
    await rename(state.previous, target);
  } catch (error) {
    await rename(failed, target).catch(() => undefined);
    throw error;
  }
  await writeAtomicJson(stateFile, {
    format: "komodo-update-state",
    version: 1,
    target,
    previous: failed,
    previousSha256: await bundleDigest(failed),
    currentSha256: state.previousSha256,
    updatedAt: new Date().toISOString(),
  });
  console.log(`Restored the previous Phoenix bundle at ${target}.`);
}

async function matcherProfiles(): Promise<string[]> {
  const apiRoot = path.join(ROOT, "integrations", "APIs");
  const dirs = await readdir(apiRoot, { withFileTypes: true });
  const builtIn = await Promise.all(
    dirs
      .filter((entry) => entry.isDirectory())
      .map(async (entry) => {
        const dir = path.join(apiRoot, entry.name);
        const contract = await json<ApiDescriptor | null>(
          path.join(dir, "api.json"),
          null,
        );
        const profiles = [
          path.join(dir, contract?.matcherProfile ?? "matchers.kmd"),
        ];
        const androidDirectory = path.join(dir, "android-arm64");
        const androidProfiles = await readdir(androidDirectory).catch(() => []);
        profiles.push(
          ...androidProfiles
            .filter((file) => file.endsWith(".kmd"))
            .map((file) => path.join(androidDirectory, file)),
        );
        return profiles;
      }),
  );
  const custom = await discoverCustomModules();
  const config = await json<RepoConfig>(REPO_FILE, emptyConfig);
  const repositoryApis = await configuredRepositoryApis(config);
  return [
    ...builtIn.flat(),
    ...custom.flatMap((module) =>
      module.area === "api" && module.matcherProfileFile
        ? [module.matcherProfileFile]
        : [],
    ),
    ...repositoryApis.flatMap((module) =>
      module.matcherProfileFile ? [module.matcherProfileFile] : [],
    ),
  ];
}

async function writePlanArtifacts(
  discovery: Awaited<ReturnType<typeof discoverPhoenixHooks>>,
  plan: PatchPlan,
  symbolTable: Awaited<ReturnType<typeof inspectPhoenixBinary>>,
) {
  const config = await json<RepoConfig>(REPO_FILE, emptyConfig);
  const builtInDirectories = await readdir(
    path.join(ROOT, "integrations", "APIs"),
    {
      withFileTypes: true,
    },
  ).catch(() => []);
  const apiDirectories = [
    ...builtInDirectories
      .filter((entry) => entry.isDirectory())
      .map((entry) => path.join(ROOT, "integrations", "APIs", entry.name)),
    ...Object.values(config.apis ?? {}).map((directory) =>
      path.resolve(ROOT, directory),
    ),
  ];
  const apiDescriptorFor = async (
    api: string,
  ): Promise<ApiDescriptor | null> => {
    for (const directory of new Set(apiDirectories)) {
      const descriptor = await json<ApiDescriptor | null>(
        path.join(directory, "api.json"),
        null,
      );
      if (
        descriptor &&
        (descriptor.id === api || path.basename(directory) === api)
      )
        return descriptor;
    }
    return null;
  };
  await saveJson(path.join(STATE, "build", "discovery.json"), discovery);
  await saveJson(path.join(STATE, "build", "patch-plan.json"), plan);
  const bindings = plan.ready
    ? await Promise.all(
        plan.patches.map(async (patch) => {
          const apiDescriptor = await apiDescriptorFor(patch.api);
          return {
            id: patch.id,
            api: apiDescriptor?.id ?? patch.api,
            apiFolder: patch.api,
            label: patch.label,
            binarySymbol:
              patch.binarySymbol ??
              symbolTable.binaryExports.find(
                (symbol) =>
                  symbol.address.toLowerCase() === patch.address.toLowerCase(),
              )?.name,
            hookId: patch.hookId,
            address: patch.address,
            addressKind:
              discovery.format === "ELF64"
                ? "elf-virtual-address"
                : discovery.format === "PE32+"
                  ? "pe-preferred-virtual-address"
                  : "mach-o-virtual-address",
            confidence: "unique",
            abi: patch.abi,
            uses: patch.uses ?? [],
            hook: patch.hook,
            trampoline: {
              fileOffset: patch.fileOffset,
              originalBytes: patch.originalBytes,
              stolenLength: patch.stolenLength,
              detourSize: patch.detourSize,
              trampolineSize: patch.trampolineSize,
              relocations: patch.relocations,
              instructions: patch.instructions,
            },
          };
        }),
      )
    : [];
  await saveJson(path.join(STATE, "build", "native-bindings.json"), {
    format: "komodo-native-bindings",
    version: 2,
    binaryFormat: discovery.format,
    targetTriple: discovery.targetTriple,
    binarySha256: discovery.sha256,
    matcherSetSha256: discovery.matcherSetSha256,
    ready: plan.ready,
    symbolTable: {
      imports: symbolTable.imports,
      exports: symbolTable.binaryExports,
    },
    bindings,
    candidateMatches: discovery.matches,
    blockedBy: plan.blockedBy,
  });
}

function reportDiscovery(
  discovery: Awaited<ReturnType<typeof discoverPhoenixHooks>>,
  plan: PatchPlan,
  state: "inspection" | "verified-write" = "inspection",
) {
  console.log(
    `Phoenix ${discovery.format} ${discovery.architecture} (${discovery.targetTriple}) sha256 ${discovery.sha256}`,
  );
  const queryOnly =
    discovery.matches.length > 0 &&
    discovery.matches.every((match) => match.queryOnly);
  if (queryOnly) {
    console.log(`Found ${discovery.matches.length} function findings.`);
    for (const finding of discovery.matches) {
      console.log(
        `  FINDING ${finding.api.padEnd(14)} ${finding.label.padEnd(32)} ${finding.patternAddress} -> function ${finding.address}`,
      );
    }
    for (const issue of discovery.errors) console.error(`  ${issue}`);
    return;
  }
  console.log(
    `Found ${discovery.matches.length} hook candidates, ${discovery.unresolved.length} pending, ${discovery.errors.length} rejected.`,
  );
  console.log(
    `Structural detour plan: ${
      plan.ready ? "READY" : "BLOCKED"
    } (${plan.patches.length} verified pass-through detours, ${plan.trampolineBytesTotal} trampoline bytes)`,
  );
  const callableHooks = plan.patches.filter(
    (patch) => patch.abi.callable === true && patch.abi.entry === true,
  ).length;
  if (state === "verified-write") {
    console.log(`GOOD TO GO!`);
  } else {
    console.log("BROKE");
  }
  for (const item of plan.patches) {
    console.log(
      `  ${item.api.padEnd(14)} ${item.id.padEnd(
        18,
      )} ${item.address} +${item.stolenLength}B ${item.abi.kind}`,
    );
  }
  for (const issue of plan.errors) console.error(`  ${issue}`);
  if (plan.blockedBy) console.error(`  blocked: ${plan.blockedBy}`);
  console.log(`Wrote ${path.join(STATE, "build", "patch-plan.json")}`);
}

async function binaryCommand(binary: string, matcherPath?: string) {
  const progress = new ProgressBar("PATCH");
  const target = path.resolve(binary);
  const profiles = matcherPath
    ? [path.resolve(matcherPath)]
    : await matcherProfiles();
  const started = Date.now();
  const discovery = await discoverPhoenixHooks(target, profiles, (update) => {
    const elapsedSeconds = (Date.now() - started) / 1000;
    const etaSeconds =
      update.fraction > 0
        ? (elapsedSeconds * (1 - update.fraction)) / update.fraction
        : undefined;
    void progress.update({
      fraction: update.fraction,
      elapsedSeconds,
      etaSeconds,
      detail: update.detail,
    });
  });
  await progress.finish("Patch discovery complete");
  const plan = await createPatchPlan(discovery, { binary: target });
  if (matcherPath) {
    reportDiscovery(discovery, plan);
    return;
  }
  const symbolTable = await inspectPhoenixBinary(target, { importsOnly: true });
  await writePlanArtifacts(discovery, plan, symbolTable);
  reportDiscovery(discovery, plan);
}

async function startupCommand(action = "status", launcherArg?: string) {
  if (!["enable", "disable", "status"].includes(action))
    throw new Error("startup expects enable, disable, or status");
  const home = os.homedir();
  const label = "org.kmdo.phoenix";
  const executable = launcherArg
    ? await realpath(path.resolve(launcherArg))
    : undefined;
  const configHome = process.env.XDG_CONFIG_HOME ?? path.join(home, ".config");
  const serviceDirectory =
    process.platform === "linux"
      ? path.join(configHome, "systemd", "user")
      : process.platform === "darwin"
        ? path.join(home, "Library", "LaunchAgents")
        : undefined;
  const serviceFile = serviceDirectory
    ? path.join(
        serviceDirectory,
        `${label}.${process.platform === "linux" ? "service" : "plist"}`,
      )
    : undefined;

  if (action === "status") {
    if (process.platform === "win32") {
      const result = spawnSync(
        "reg",
        [
          "query",
          "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
          "/v",
          "KomodoPhoenix",
        ],
        { encoding: "utf8" },
      );
      console.log(
        result.status === 0 ? result.stdout.trim() : "Startup is disabled.",
      );
    } else {
      console.log(
        serviceFile &&
          (await access(serviceFile).then(
            () => true,
            () => false,
          ))
          ? `Startup entry: ${serviceFile}`
          : "Startup is disabled.",
      );
    }
    return;
  }
  if (action === "enable" && !executable)
    throw new Error("startup enable needs the installed Phoenix launcher path");
  if (process.platform === "win32") {
    const key = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const result =
      action === "enable"
        ? spawnSync(
            "reg",
            [
              "add",
              key,
              "/v",
              "KomodoPhoenix",
              "/t",
              "REG_SZ",
              "/d",
              `\\"${executable}\\"`,
              "/f",
            ],
            { stdio: "inherit" },
          )
        : spawnSync("reg", ["delete", key, "/v", "KomodoPhoenix", "/f"], {
            stdio: "inherit",
          });
    if (result.status !== 0)
      throw new Error("Could not update the Windows user startup entry");
  } else if (process.platform === "linux" && serviceFile) {
    await mkdir(serviceDirectory!, { recursive: true });
    if (action === "enable") {
      const escaped = executable!
        .replaceAll("\\", "\\\\")
        .replaceAll('"', '\\"');
      await writeFile(
        serviceFile,
        `[Unit]\nDescription=Komodo Phoenix\n\n[Service]\nExecStart=\\"${escaped}\\"\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n`,
      );
      for (const args of [
        ["--user", "daemon-reload"],
        ["--user", "enable", "--now", `${label}.service`],
      ]) {
        const result = spawnSync("systemctl", args, { stdio: "inherit" });
        if (result.status !== 0)
          throw new Error("Could not enable the systemd user service");
      }
    } else {
      spawnSync(
        "systemctl",
        ["--user", "disable", "--now", `${label}.service`],
        { stdio: "inherit" },
      );
      await rm(serviceFile, { force: true });
      spawnSync("systemctl", ["--user", "daemon-reload"], { stdio: "inherit" });
    }
  } else if (process.platform === "darwin" && serviceFile) {
    await mkdir(serviceDirectory!, { recursive: true });
    const uid = String(process.getuid?.() ?? 0);
    if (action === "enable") {
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>${label}</string><key>ProgramArguments</key><array><string>${executable!.replaceAll("&", "&amp;").replaceAll("<", "&lt;")}</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><false/></dict></plist>\n`;
      await writeFile(serviceFile, xml);
      const result = spawnSync(
        "launchctl",
        ["bootstrap", `gui/${uid}`, serviceFile],
        { stdio: "inherit" },
      );
      if (result.status !== 0)
        throw new Error("Could not enable the LaunchAgent");
    } else {
      spawnSync("launchctl", ["bootout", `gui/${uid}`, serviceFile], {
        stdio: "inherit",
      });
      await rm(serviceFile, { force: true });
    }
  } else {
    throw new Error(`Startup management is unsupported on ${process.platform}`);
  }
  console.log(
    action === "enable"
      ? "Phoenix will start when you sign in."
      : "Phoenix startup entry removed.",
  );
}

async function patchCommand(binary: string, outputArg?: string) {
  const progress = new ProgressBar("PATCH");
  const target = path.resolve(binary);
  const profiles = await matcherProfiles();
  const started = Date.now();
  const { discovery, plan } = await patchPhoenixBinary(target, profiles, {
    onProgress: (update) => {
      const elapsedSeconds = (Date.now() - started) / 1000;
      const etaSeconds =
        update.fraction > 0
          ? (elapsedSeconds * (1 - update.fraction)) / update.fraction
          : undefined;
      void progress.update({
        fraction: update.fraction,
        elapsedSeconds,
        etaSeconds,
        detail: update.detail,
      });
    },
  });
  await progress.finish("Patch discovery complete");
  const symbolTable = await inspectPhoenixBinary(target, { importsOnly: true });
  await writePlanArtifacts(discovery, plan, symbolTable);

  if (!plan.ready) {
    throw new Error(`Cannot patch Phoenix image: ${plan.blockedBy}`);
  }

  const parsedName = path.parse(target);
  const patchedName =
    parsedName.ext.toLowerCase() === ".exe"
      ? `${parsedName.name}.komodo${parsedName.ext}`
      : `${parsedName.name}.komodo`;
  const output = path.resolve(
    outputArg ?? path.join(STATE, "build", patchedName),
  );
  await mkdir(path.dirname(output), { recursive: true });
  const result = await writePatchedBinary(target, plan, output);
  const verification = await verifyPatchedBinary(output, plan, result);
  const nativeHooks = plan.patches.map((patch) => {
    const applied = result.applied.find((item) => item.id === patch.id);
    if (!applied) throw new Error(`Patch output omitted hook ${patch.id}`);
    const expected = Buffer.from(patch.originalBytes, "hex");
    Buffer.from(applied.detourBytes, "hex").copy(expected);
    return {
      id: patch.id,
      hookId: patch.hookId,
      address: patch.address,
      stolenLength: patch.stolenLength,
      originalBytes: patch.originalBytes,
      expectedCurrentBytes: expected.toString("hex"),
      relocatedBytes: patch.relocatedBytes,
      relocations: patch.relocations,
    };
  });
  await saveJson(path.join(STATE, "build", "native-hooks.json"), {
    format: "komodo-native-hooks",
    version: 1,
    binarySha256: result.outputSha256,
    sourceSha256: result.sourceSha256,
    matcherSetSha256: plan.matcherSetSha256,
    architecture: plan.architecture,
    targetTriple: plan.targetTriple,
    hooks: nativeHooks,
  });
  await saveJson(path.join(STATE, "build", "patch-report.json"), {
    result,
    verification,
    runtimeDispatch: "embedded-observer-bridge",
    callableHooks: plan.patches.filter(
      (patch) => patch.abi.callable === true && patch.abi.entry === true,
    ).length,
    observerOnlyHooks: plan.patches.filter(
      (patch) => patch.abi.callable !== true || patch.abi.entry !== true,
    ).length,
  });
  if (!verification.ok) {
    throw new Error(`Binverify failed: ${verification.issues.join(" + ")}`);
  }
  reportDiscovery(discovery, plan, "verified-write");

  const layout =
    result.format === "ELF64"
      ? `${result.programHeaders} program headers`
      : result.format === "PE32+"
        ? "a PE trampoline section"
        : "a Mach-O trampoline segment";
  console.log(
    `Wrote ${result.applied.length} detours at ${result.trampolineBase}, ${layout}.`,
  );
  if (result.requiresResign) {
    console.warn(
      `The patched ${result.format} image needs a fresh platform signature before launch.`,
    );
  }
  console.log(`Binary rewrite at ${output} (sha256 ${result.outputSha256})`);
}

async function livePatchCommand(
  pidText: string,
  binary: string,
  trampolineBase?: string,
) {
  const pid = Number(pidText);
  if (!Number.isSafeInteger(pid) || pid <= 1) {
    throw new Error("live-patch requires a valid PID");
  }
  const target = path.resolve(binary);
  const plan = await json<PatchPlan | null>(
    path.join(STATE, "build", "patch-plan.json"),
    null,
  );
  if (!plan) {
    throw new Error("No patch plan found; run inspect or patch first");
  }
  const result = await applyLivePatch(pid, target, plan, {
    trampolineBase: trampolineBase ? BigInt(trampolineBase) : undefined,
  });
  await saveJson(path.join(STATE, "build", "live-patch-report.json"), result);
  console.log(
    `Live-patched PID ${pid} at load bias ${result.loadBias}: ${result.applied.length} trampolines at ${result.trampolineBase}`,
  );
}

async function verifyCommand(patched: string, planFile?: string) {
  const patchedPath = path.resolve(patched);
  const plan = await json<PatchPlan | null>(
    path.resolve(planFile ?? path.join(STATE, "build", "patch-plan.json")),
    null,
  );
  const report = await json<{
    result: Awaited<ReturnType<typeof writePatchedBinary>>;
  } | null>(path.join(STATE, "build", "patch-report.json"), null);
  if (!plan) throw new Error("No patch plan found");
  if (!report) throw new Error("No patch report found; run patch first");
  const verification = await verifyPatchedBinary(
    patchedPath,
    plan,
    report.result,
  );
  if (!verification.ok) {
    throw new Error(`Verification failed: ${verification.issues.join("; ")}`);
  }
  console.log(
    `Verified ${verification.applied} detours and trampolines in ${patchedPath}`,
  );
}

async function unpatchCommand(binaryArg?: string, reportArg?: string) {
  const reportPath = path.resolve(
    reportArg ?? path.join(STATE, "build", "patch-report.json"),
  );
  const report = await json<{ result: PatchedBinaryResult } | null>(
    reportPath,
    null,
  );
  if (!report?.result)
    throw new Error(`No patch result exists in ${reportPath}`);
  const target = path.resolve(binaryArg ?? report.result.output);
  if (target !== path.resolve(report.result.output)) {
    throw new Error(
      "The selected binary does not match the recorded patch output",
    );
  }
  if ((await digestFile(target)) !== report.result.outputSha256) {
    throw new Error(
      "Patched executable changed since the recorded patch; refusing to restore over it",
    );
  }
  if ((await digestFile(report.result.source)) !== report.result.sourceSha256) {
    throw new Error("Recorded original executable is missing or has changed");
  }
  const temporary = `${target}.${process.pid}.restore.tmp`;
  await copyFile(report.result.source, temporary);
  try {
    await rename(temporary, target);
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => undefined);
    throw error;
  }
  if ((await digestFile(target)) !== report.result.sourceSha256) {
    throw new Error("Restored executable did not match the original hash");
  }

  const packageRoot = path.dirname(path.dirname(target));
  const integrityFile = path.join(
    packageRoot,
    "lib",
    "discord-phoenix",
    "integrity.json",
  );
  const integrity = await json<Record<string, unknown> | null>(
    integrityFile,
    null,
  );
  if (integrity && typeof integrity.files === "object" && integrity.files) {
    const entries = integrity.files as Record<string, unknown>;
    const relative = `${path.basename(path.dirname(target))}/${path.basename(target)}`;
    const previous = entries[relative];
    if (previous && typeof previous === "object") {
      entries[relative] = {
        ...(previous as Record<string, unknown>),
        sha256: report.result.sourceSha256,
        size: (await stat(target)).size,
      };
      const temporaryManifest = `${integrityFile}.${process.pid}.tmp`;
      await writeFile(
        temporaryManifest,
        `${JSON.stringify(integrity, null, 2)}\n`,
      );
      await rename(temporaryManifest, integrityFile);
    }
  }
  console.log(`Restored ${target} to ${report.result.sourceSha256}`);
}

async function xrefsCommand(binary: string, needles: string[]) {
  if (!needles.length) {
    throw new Error("xrefs requires one or more quoted Phoenix strings");
  }
  const target = path.resolve(binary);
  const progress = new ProgressBar("XREFS");
  const started = Date.now();
  const report = await inspectPhoenixBinary(target, {
    maxControlFlow: 0,
    stringNeedles: needles,
    onProgress(update) {
      const elapsedSeconds = (Date.now() - started) / 1000;
      const etaSeconds =
        update.fraction > 0
          ? (elapsedSeconds * (1 - update.fraction)) / update.fraction
          : undefined;
      void progress.update({ ...update, elapsedSeconds, etaSeconds });
    },
  });

  const grouped = new Map<
    string,
    NonNullable<PhoenixBinaryReport["stringReferences"]>
  >();
  for (const reference of report.stringReferences ?? []) {
    const references = grouped.get(reference.target) ?? [];
    references.push(reference);
    grouped.set(reference.target, references);
  }

  const output = path.join(STATE, "disassembly", "phoenix-xrefs.json");
  await saveJson(output, {
    binary: report.binary,
    format: report.format,
    sha256: await digestFile(target),
    instructionCount: report.instructionCount,
    summary: [...grouped].map(([targetName, references]) => ({
      target: targetName,
      count: references.length,
      addresses: references.map((reference) => reference.address),
      references,
    })),
  });

  for (const [targetName, references] of grouped) {
    console.log(`${targetName}: ${references.length} reference(s)`);
  }
  console.log(`Wrote ${output}`);
}

async function recordLockEntry(
  key: string,
  relativeDir: string,
  version: string | number,
  tree: { hash: string; files: number },
  isApi: boolean,
) {
  const lock = await json<LockFile>(LOCK_FILE, emptyLock());
  const targetMap = isApi ? (lock.apis ??= {}) : lock.integrations;
  targetMap![key] = {
    directory: relativeDir,
    version,
    sha256: tree.hash,
    files: tree.files,
  };
  await saveJson(LOCK_FILE, lock);
}

async function integrationCommand(command: string, dirArg?: string) {
  if (!dirArg) {
    throw new Error(`${command} requires an integration directory`);
  }
  const directory = path.resolve(dirArg);
  const manifest = await json<IntegrationManifest | null>(
    path.join(directory, "manifest.json"),
    null,
  );
  const api = manifest
    ? null
    : await json<ApiDescriptor | null>(path.join(directory, "api.json"), null);
  const descriptor = manifest ?? api;

  if (
    !descriptor ||
    typeof descriptor.id !== "string" ||
    (manifest && typeof manifest.entry !== "string")
  ) {
    throw new Error(`${directory} needs manifest.json or api.json with an id`);
  }

  const tree = await digestTree(directory);
  const relative = path.relative(ROOT, directory).split(path.sep).join("/");
  const key = descriptor.id;
  const version = descriptor.version ?? 1;

  if (command === "lock") {
    await recordLockEntry(key, relative, version, tree, Boolean(api));
    console.log(`Locked ${key} at sha256 ${tree.hash}`);
    return;
  }

  const config = await json<RepoConfig>(REPO_FILE, emptyConfig);
  const collection = api ? config.apis : config.integrations;
  collection[key] = relative;
  await saveJson(REPO_FILE, config);
  await recordLockEntry(key, relative, version, tree, Boolean(api));
  console.log(
    `${command === "migrate" ? "Migrated" : "Loaded"} ${key} from ${relative}, sha256 ${tree.hash}`,
  );
}

async function customCommand(action: string | undefined) {
  const locations = customModuleLocations();
  if (action === "paths") {
    console.log(`API modules, ${locations.apis}`);
    console.log(`User integrations, ${locations.users}`);
    return;
  }
  if (action === "list") {
    const modules = await discoverCustomModules(locations);
    if (!modules.length) {
      console.log("No custom modules found");
      return;
    }
    for (const module of modules) {
      console.log(`${module.area}\t${module.id}\t${module.directory}`);
    }
    return;
  }
  throw new Error("Use custom list or custom paths");
}

async function formatRepo(scope: string | undefined, config: RepoConfig) {
  const preset: FormatterConfig = {
    engine: "@komodo",
    preset: "@komodo",
    options: {
      singleQuote: false,
      semi: true,
      trailingComma: "all",
      printWidth: 100,
    },
  };
  let formatConfig = (config.formatter ?? preset) as FormatterConfig;
  let searchRoot = ROOT;
  const candidates: string[] = [];

  const addTree = async (folder: string, root: string) => {
    const absolute = path.resolve(root, folder);
    if (!absolute.startsWith(`${root}${path.sep}`)) {
      throw new Error(`Formatter path escapes repository: ${folder}`);
    }
    const walk = async (dir: string): Promise<void> => {
      for (const item of await readdir(dir, { withFileTypes: true })) {
        const full = path.join(dir, item.name);
        if (item.isDirectory()) {
          if (
            !["node_modules", ".git", ".kmdo", "lo", "dist", "build"].includes(
              item.name,
            )
          ) {
            await walk(full);
          }
        } else if (item.isFile()) {
          candidates.push(full);
        }
      }
    };
    await walk(absolute);
  };

  if (scope) {
    const directory = config.integrations[scope] ?? config.apis[scope];
    if (directory) {
      await addTree(directory, ROOT);
    } else {
      const [repoName, ...rest] = scope.split("/");
      const repo = (config.repositories ?? []).find(
        (entry) => entry.name === repoName,
      );
      if (!repo || !rest.length) {
        throw new Error(`Unknown repo item ${scope}`);
      }
      const checkout = repositoryDirectory(repo);
      const manifest = await json<RepoConfig>(
        path.join(checkout, "komodo.repo.json"),
        emptyConfig,
      );
      formatConfig = (manifest.formatter ?? preset) as FormatterConfig;
      searchRoot = checkout;
      const key = rest.join("/");
      const folder = manifest.integrations[key] ?? manifest.apis[key];
      if (!folder) {
        throw new Error(`Unknown repo item ${scope}`);
      }
      await addTree(folder, checkout);
    }
  } else {
    for (const folder of [
      "lib",
      "integrations",
      "plugins",
      "types",
      "sidecar",
      "scripts",
      "kiss",
    ]) {
      await addTree(folder, ROOT);
    }
    for (const file of [
      "index.ts",
      "kmdo.ts",
      "package.json",
      "komodo.repo.json",
      "tsconfig.json",
      "justfile",
      "bun.lock",
      ".gitignore",
      ".prettierignore",
    ]) {
      candidates.push(path.join(ROOT, file));
    }
  }

  if (
    formatConfig.engine &&
    !["@komodo", "prettier"].includes(formatConfig.engine)
  ) {
    throw new Error(`Unsupported formatter engine ${formatConfig.engine}`);
  }
  if (formatConfig.preset && formatConfig.preset !== "@komodo") {
    throw new Error(`Unsupported formatter preset ${formatConfig.preset}`);
  }

  const usePreset =
    formatConfig.engine === "@komodo" || formatConfig.preset === "@komodo";
  const options = {
    ...(usePreset
      ? preset.options
      : ((await prettier.resolveConfig(searchRoot)) ?? {})),
    ...(formatConfig.config ?? formatConfig.options ?? {}),
  } as prettier.Options;
  const includes = formatConfig.include ?? [];
  const excludes = formatConfig.exclude ?? [];

  let changed = 0;
  for (const file of [...new Set(candidates)].sort()) {
    const relative = path.relative(searchRoot, file).split(path.sep).join("/");
    if (
      includes.length &&
      !includes.some((pattern) => minimatch(relative, pattern))
    )
      continue;
    if (excludes.some((pattern) => minimatch(relative, pattern))) continue;

    const info = await prettier.getFileInfo(file, {
      ignorePath: path.join(searchRoot, ".prettierignore"),
    });
    if (info.ignored || !info.inferredParser) continue;

    const source = await readFile(file, "utf8");
    const formatted = await prettier.format(source, {
      ...options,
      filepath: file,
    });
    if (formatted !== source) {
      await writeFile(file, formatted);
      changed++;
    }
  }

  console.log(
    `Formatted ${changed} file(s)${scope ? ` in ${scope}` : " across Komodo"}`,
  );
}

async function repoCommand(args: string[]) {
  const [action, value] = args;
  const config = await json<RepoConfig>(REPO_FILE, emptyConfig);

  if (action === "add" && value) {
    const localDirectory = path.resolve(ROOT, value);
    const isLocal = await stat(localDirectory)
      .then((entry) => entry.isDirectory())
      .catch(() => false);
    const name = isLocal
      ? path.basename(localDirectory)
      : value
          .replace(/\/$/, "")
          .split(/[/:]/)
          .at(-1)!
          .replace(/\.git$/, "");
    if (!name) throw new Error("Repository URL needs a final path component");
    if (
      isLocal &&
      !(await stat(path.join(localDirectory, "komodo.repo.json"))
        .then((entry) => entry.isFile())
        .catch(() => false))
    ) {
      throw new Error(
        `Local repository needs komodo.repo.json: ${localDirectory}`,
      );
    }
    config.repositories ??= [];
    if (
      config.repositories.some(
        (repo) => repo.url === value || repo.name === name,
      )
    ) {
      throw new Error("Repository is already configured");
    }
    config.repositories.push(
      isLocal
        ? {
            url: pathToFileURL(localDirectory).href,
            name,
            directory: path.relative(ROOT, localDirectory),
          }
        : { url: value, name },
    );
    await saveJson(REPO_FILE, config);
    console.log(`Added ${isLocal ? "local " : ""}repository ${name}`);
    return;
  }

  if (action === "remove" && value) {
    config.repositories ??= [];
    const before = config.repositories.length;
    config.repositories = config.repositories.filter(
      (repo) =>
        repo.url !== value && repo.name !== value && repo.directory !== value,
    );
    if (before === config.repositories.length) {
      throw new Error(`Repository not found: ${value}`);
    }
    await saveJson(REPO_FILE, config);
    console.log(`Removed repository ${value}`);
    return;
  }

  if (action === "fmt") {
    return formatRepo(value, config);
  }

  if ((action === "get" || action === "link") && value) {
    const [repoName, ...pluginParts] = value.split("/");
    const plugin = pluginParts.join("/");
    const repo = (config.repositories ?? []).find(
      (entry) => entry.name === repoName,
    );
    if (!repo) {
      throw new Error(`Repository ${repoName} is not configured`);
    }

    const checkout = repositoryDirectory(repo);
    const isLocal = Boolean(repo.directory) || repo.url.startsWith("file:");
    if (!isLocal) {
      const exists = await stat(checkout)
        .then((entry) => entry.isDirectory())
        .catch(() => false);
      const args = exists
        ? ["pull", "--ff-only"]
        : ["clone", "--depth", "1", repo.url, checkout];
      const proc = spawnSync("git", args, {
        cwd: exists ? checkout : ROOT,
        stdio: "inherit",
      });
      if (proc.status !== 0)
        throw new Error(`Git ${action} failed with exit code ${proc.status}`);
    }

    const remote = await json<RepoConfig>(
      path.join(checkout, "komodo.repo.json"),
      emptyConfig,
    );
    const isApi = Object.hasOwn(remote.apis ?? {}, plugin);
    const directory =
      remote.integrations[plugin] ??
      remote.apis?.[plugin] ??
      (plugin ? `integrations/${plugin}` : "");
    if (!directory) {
      throw new Error(`Plugin name must be ${repo.name}/<plugin>`);
    }

    const source = path.resolve(checkout, directory);
    if (source !== checkout && !source.startsWith(`${checkout}${path.sep}`)) {
      throw new Error("Repository plugin path escapes checkout");
    }

    const metadata = isApi
      ? await json<ApiDescriptor | null>(path.join(source, "api.json"), null)
      : await json<IntegrationManifest | null>(
          path.join(source, "manifest.json"),
          null,
        );
    if (!metadata || typeof metadata.id !== "string") {
      throw new Error(
        `No ${isApi ? "API" : "integration"} descriptor found at ${source}`,
      );
    }

    if (action === "get") {
      const destination = path.join(
        ROOT,
        "integrations",
        "vendor",
        metadata.id.replace(/[^\w.-]/g, "_"),
      );
      await rm(destination, { recursive: true, force: true });
      await mkdir(path.dirname(destination), { recursive: true });
      await cp(source, destination, { recursive: true, force: true });
      const target = path.relative(ROOT, destination).split(path.sep).join("/");
      if (isApi) config.apis[metadata.id] = target;
      else config.integrations[metadata.id] = target;
      await saveJson(REPO_FILE, config);
      console.log(
        `Fetched ${metadata.id} to ${path.relative(ROOT, destination)}`,
      );
    } else {
      const target = path.relative(ROOT, source).split(path.sep).join("/");
      if (isApi) config.apis[metadata.id] = target;
      else config.integrations[metadata.id] = target;
      await saveJson(REPO_FILE, config);
      console.log(`Linked ${metadata.id} to ${target}`);
    }
    return;
  }

  throw new Error(
    "Use repo add/remove <git_url|directory>, repo get/link <repo/plugin>, or repo fmt [repo/plugin]",
  );
}

async function generateApiTypes(): Promise<void> {
  const generatedKmdFiles: string[] = [];
  for (const profilePath of await matcherProfiles()) {
    const profile = await loadMatcherModule(profilePath);
    if (!profile.declarations?.length) continue;
    const output = profilePath.replace(/\.kmd$/i, ".generated.d.ts");
    await writeFile(output, renderKmdTypeScript(profile.declarations));
    const bindings = generateKmdBindings(
      profile.declarations,
      profile.layouts ?? [],
    );
    const bindingBase = profilePath.replace(/\.kmd$/i, ".bindings");
    await writeFile(`${bindingBase}.h`, bindings.c);
    await writeFile(`${bindingBase}.rs`, bindings.rust);
    await writeFile(
      `${bindingBase}.layout.json`,
      `${JSON.stringify(bindings.layouts, null, 2)}\n`,
    );
    generatedKmdFiles.push(output);
  }
  interface ApiTypeEntry {
    id: string;
    typePath?: string;
    typeExport?: string;
  }
  const config = await json<RepoConfig>(REPO_FILE, emptyConfig);
  const locations = customModuleLocations();
  const customApis = (await discoverCustomModules(locations)).filter(
    (module) => module.area === "api",
  );
  const builtInEntries = await readdir(
    path.join(ROOT, "integrations", "APIs"),
    {
      withFileTypes: true,
    },
  );
  const directories = new Set<string>([
    ...Object.values(config.apis ?? {}).map((directory) =>
      path.resolve(ROOT, directory),
    ),
    ...builtInEntries
      .filter((entry) => entry.isDirectory())
      .map((entry) => path.join(ROOT, "integrations", "APIs", entry.name)),
    ...customApis.map((module) => module.directory),
  ]);
  const entries = new Map<string, ApiTypeEntry>();
  for (const directory of directories) {
    const descriptorPath = path.join(directory, "api.json");
    const descriptor = await json<ApiDescriptor | null>(descriptorPath, null);
    if (!descriptor?.id) continue;
    if (descriptor.id === "@crit/base/ExposeAPI") continue;
    if (
      descriptor.types !== undefined &&
      typeof descriptor.types !== "string"
    ) {
      throw new Error(
        `API ${descriptor.id} types must be a relative file path`,
      );
    }
    if (
      descriptor.typeExport !== undefined &&
      typeof descriptor.typeExport !== "string"
    ) {
      throw new Error(`API ${descriptor.id} typeExport must be a string`);
    }
    const typeRelative = descriptor.types ?? "types.d.ts";
    if (path.isAbsolute(typeRelative)) {
      throw new Error(`API ${descriptor.id} types path must be relative`);
    }
    const typePath = path.resolve(directory, typeRelative);
    if (!typePath.startsWith(`${directory}${path.sep}`)) {
      throw new Error(
        `API ${descriptor.id} types path escapes its plugin folder`,
      );
    }
    const hasTypeFile = await stat(typePath)
      .then((entry) => entry.isFile())
      .catch(() => false);
    const inferredType = descriptor.id.split("/").at(-1) ?? "";
    const typeExport = descriptor.typeExport ?? inferredType;
    if (hasTypeFile && !/^[A-Za-z_$][\w$]*$/.test(typeExport)) {
      throw new Error(`API ${descriptor.id} has an invalid typeExport name`);
    }
    const entry: ApiTypeEntry = {
      id: descriptor.id,
      ...(hasTypeFile ? { typePath, typeExport } : {}),
    };
    const existing = entries.get(entry.id);
    if (existing && existing.typePath !== entry.typePath) {
      throw new Error(`Multiple API plugins claim id ${entry.id}`);
    }
    entries.set(entry.id, entry);
  }

  const outputDirectory = path.join(ROOT, "integrations", "user");
  const outputFile = path.join(outputDirectory, "generated-api-types.d.ts");
  const outputLines = ["// Auto-generated by `kmdo types` - DO NOT TOUCH!"];
  const typedEntries = [...entries.values()].sort((left, right) =>
    left.id.localeCompare(right.id),
  );
  typedEntries.forEach((entry, index) => {
    if (!entry.typePath || !entry.typeExport) return;
    let specifier = path
      .relative(outputDirectory, entry.typePath)
      .split(path.sep)
      .join("/");
    if (!specifier.startsWith(".")) specifier = `./${specifier}`;
    outputLines.push(
      `import type { ${entry.typeExport} as __KmdoApi${index} } from ${JSON.stringify(specifier)};`,
    );
  });
  outputLines.push('declare module "../../types/index" {');
  outputLines.push("  interface KmdoPluginAPIRegistry {");
  typedEntries.forEach((entry, index) => {
    outputLines.push(
      `    ${JSON.stringify(entry.id)}: ${entry.typePath ? `__KmdoApi${index}` : "unknown"};`,
    );
  });
  outputLines.push("  }");
  outputLines.push("}", "");
  await writeFile(outputFile, outputLines.join("\n"));
  for (const file of generatedKmdFiles)
    console.log(`Generated KMD types ${path.relative(ROOT, file)}`);
  const withoutTypes = typedEntries
    .filter((entry) => !entry.typePath)
    .map((entry) => entry.id);
  console.log(
    `Generated TypeScript glue for ${typedEntries.length} API plugins at ${outputFile}`,
  );
  if (withoutTypes.length) {
    console.warn(
      `No types.d.ts found for ${withoutTypes.join(", ")}, mapped as unknown`,
    );
  }
}

function mapPlatformArch(platformArch: string): {
  platform: Platform;
  architecture: Architecture;
} {
  const parts = platformArch.toLowerCase().split("-");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error(
      `Invalid platform-arch: ${platformArch} (expected <platform>-<arch>)`,
    );
  }
  const [platformName, archName] = parts as [string, string];
  const platforms: Record<string, Platform> = {
    linux: Platform.Linux,
    darwin: Platform.OSX,
    macos: Platform.OSX,
    osx: Platform.OSX,
    win32: Platform.Windows,
    win: Platform.Windows,
    windows: Platform.Windows,
  };
  const architectures: Record<string, Architecture> = {
    x64: Architecture.X64,
    amd64: Architecture.X64,
    arm64: Architecture.ARM64,
    aarch64: Architecture.ARM64,
  };
  const platform = platforms[platformName];
  const architecture = architectures[archName];
  if (!platform) throw new Error(`Unsupported platform in ${platformArch}`);
  if (!architecture) {
    throw new Error(`Unsupported architecture in ${platformArch}`);
  }
  return { platform, architecture };
}

async function findPhoenixBinary(
  extractDir: string,
  platform: Platform,
): Promise<string> {
  const candidates: string[] = [];
  const walk = async (directory: string): Promise<void> => {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const full = path.join(directory, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
      } else if (
        entry.isFile() &&
        /^(?:discord(?:-phoenix)?|discord[ -]?development)(?:\.exe)?$/i.test(
          entry.name,
        ) &&
        !/helper|crash|updater/i.test(entry.name)
      ) {
        candidates.push(full);
      }
    }
  };
  await walk(extractDir);
  const rank = (file: string) => {
    const name = path.basename(file).toLowerCase();
    if (
      platform === Platform.OSX &&
      file.includes(`${path.sep}Contents${path.sep}MacOS${path.sep}`)
    ) {
      return 0;
    }
    if (name === "discord-phoenix" || name === "discord-phoenix.exe") return 0;
    if (name === "discord" || name === "discord.exe") return 1;
    return 2;
  };
  candidates.sort((left, right) => rank(left) - rank(right));
  const expectedFormat =
    platform === Platform.Linux
      ? "ELF64"
      : platform === Platform.Windows
        ? "PE32+"
        : "Mach-O64";
  const rejected: string[] = [];
  for (const file of candidates) {
    try {
      const image = await readExecutableImage(file);
      if (image.format === expectedFormat) return file;
      rejected.push(`${file} is ${image.format}`);
    } catch (error) {
      rejected.push(
        `${file} is not a supported Phoenix executable (${error instanceof Error ? error.message : String(error)})`,
      );
    }
  }
  throw new Error(
    `Could not find a patchable ${expectedFormat} Phoenix executable in ${extractDir}${rejected.length ? `, checked ${rejected.join("; ")}` : ""}`,
  );
}

export async function downloadCommand(
  platformArch?: string,
  channel?: string,
  fetchBundle: typeof downloadDiscord = downloadDiscord,
): Promise<{
  archivePath: string;
  extractDir: string;
  binaryPath: string;
  target: string;
}> {
  const target = platformArch ?? `${process.platform}-${process.arch}`;
  const releaseChannel = channel ?? "development";
  const { platform, architecture } = mapPlatformArch(target);
  const manifest: Manifest = {
    platform,
    architecture,
    channel: (releaseChannel === Channel.Development
      ? Channel.Development
      : releaseChannel) as Channel,
  };

  const signal = new AbortController();
  const timeout = setTimeout(
    () => signal.abort(new Error("Download timed out")),
    350000,
  );
  timeout.unref?.();
  const progress = new ProgressBar("DOWNLOAD");
  const onProgress = (update: {
    bytes: number;
    total: number;
    elapsedSeconds: number;
    etaSeconds: number;
  }): void => {
    void progress.update({
      fraction: update.total > 0 ? update.bytes / update.total : 0,
      elapsedSeconds: update.elapsedSeconds,
      etaSeconds: update.etaSeconds,
      detail: `${(update.bytes / 1024 / 1024).toFixed(2)} MiB of ${(
        update.total /
        1024 /
        1024
      ).toFixed(2)} MiB`,
    });
  };

  const downloadsDir = path.join(STATE, "downloads");
  await mkdir(downloadsDir, { recursive: true });
  const archivePath = path.join(downloadsDir, `phoenix-${target}.tar.br`);
  const temporary = `${archivePath}.${process.pid}.${Math.random().toString(36).slice(2, 10)}.tmp`;

  try {
    const download = await fetchBundle(manifest, signal.signal, onProgress);
    try {
      await pipeline(
        toNodeReadable(download.body),
        createWriteStream(temporary),
      );
      await progress.finish();
    } catch (error) {
      signal.abort(error instanceof Error ? error : new Error(String(error)));
      throw error;
    }

    const actualSha256 = await digestFile(temporary);
    if (actualSha256 !== download.sha256) {
      throw new Error(
        `Phoenix bundle SHA-256 mismatch: expected ${download.sha256}, got ${actualSha256}`,
      );
    }
    const actualSize = (await stat(temporary)).size;
    if (actualSize !== download.size) {
      throw new Error(
        `Phoenix bundle size mismatch: expected ${download.size}, got ${actualSize}`,
      );
    }
    await rename(temporary, archivePath);
    console.log(`Phoenix bundle @ ${archivePath}`);

    const extractDir = path.join(downloadsDir, `phoenix-${target}`);
    const stagingDir = `${extractDir}.staging-${process.pid}`;
    await rm(stagingDir, { recursive: true, force: true });
    const source = createReadStream(archivePath);
    const brotli = createBrotliDecompress();
    const decompress = pipeline(source, brotli);
    try {
      const count = await unpackTarStream(brotli, stagingDir);
      await decompress;
      await rm(extractDir, { recursive: true, force: true });
      await rename(stagingDir, extractDir);
      console.log(`Extracted ${count} file(s) to ${extractDir}`);
    } catch (error) {
      source.destroy(error as Error);
      brotli.destroy(error as Error);
      await decompress.catch(() => {});
      await rm(stagingDir, { recursive: true, force: true }).catch(() => {});
      throw error;
    }
    const binaryPath = await findPhoenixBinary(extractDir, platform);
    console.log(`Found Phoenix executable at ${binaryPath}`);
    return { archivePath, extractDir, binaryPath, target };
  } finally {
    clearTimeout(timeout);
    await rm(temporary, { force: true }).catch(() => {});
  }
}

export async function runKmdo(args: string[]) {
  selectedRunner();
  const [command, ...rest] = args;
  if (
    !command ||
    command === "help" ||
    command === "--help" ||
    command === "-h"
  ) {
    return printHelp();
  }
  if (command === "build") {
    const enableNotices = rest.includes("--enable-notices");
    const binaryPath = rest.find((value) => value !== "--enable-notices");
    return compile(binaryPath, { enableNotices });
  }
  if (command === "update") return updateCommand(rest[0]);
  if (command === "rollback") return rollbackCommand(rest[0]);
  if (["load", "migrate", "lock"].includes(command)) {
    return integrationCommand(command, rest[0]);
  }
  if (command === "inspect") {
    if (!rest[0]) throw new Error("inspect requires a Phoenix ELF path");
    return binaryCommand(rest[0], rest[1]);
  }
  if (command === "patch") {
    if (!rest[0]) throw new Error("patch requires a Phoenix ELF path");
    return patchCommand(rest[0], rest[1]);
  }
  if (command === "unpatch") return unpatchCommand(rest[0], rest[1]);
  if (command === "live-patch") {
    if (!rest[0] || !rest[1]) {
      throw new Error("live-patch requires a PID and a Phoenix ELF path");
    }
    return livePatchCommand(rest[0], rest[1], rest[2]);
  }
  if (command === "verify") {
    if (!rest[0]) throw new Error("verify requires a patched Phoenix ELF path");
    return verifyCommand(rest[0], rest[1]);
  }
  if (command === "xrefs") {
    if (!rest[0]) throw new Error("xrefs requires a Phoenix ELF path");
    return xrefsCommand(rest[0], rest.slice(1));
  }
  if (command === "custom") return customCommand(rest[0]);
  if (command === "types") return generateApiTypes();
  if (command === "startup") return startupCommand(rest[0], rest[1]);
  if (command === "repo") return repoCommand(rest);
  if (command === "download") {
    if (rest[0] !== "--all") return downloadCommand(rest[0], rest[1]);
    const targets = [
      "linux-x64",
      "linux-arm64",
      "windows-x64",
      "windows-arm64",
      "darwin-x64",
      "darwin-arm64",
    ];
    const results: Array<{ target: string; result?: unknown; error?: string }> =
      [];
    for (const target of targets) {
      try {
        results.push({
          target,
          result: await downloadCommand(target, rest[1]),
        });
      } catch (error) {
        results.push({
          target,
          error: error instanceof Error ? error.message : String(error),
        });
        console.error(`${target}: ${results.at(-1)!.error}`);
      }
    }
    const failed = results.filter((result) => result.error);
    console.log(
      `Downloaded ${results.length - failed.length} target(s), ${failed.length} unavailable or failed.`,
    );
    if (failed.length)
      throw new Error(
        `Phoenix download failed for ${failed.map((result) => result.target).join(", ")}`,
      );
    return results;
  }
  if (command === "android") return androidCommand(rest);
  if (command === "serve") {
    const port = rest[0] === undefined ? 8485 : Number(rest[0]);
    return startTrampolineServer(port);
  }
  throw new Error(`Unknown kmdo command ${command}`);
}
