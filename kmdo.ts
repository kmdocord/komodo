#!/usr/bin/env bun
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, watch } from "node:fs";
import path from "node:path";
import { runKmdo } from "./lib/Kmdo";

const ESC = "\u001b[";
const RESET = `${ESC}0m`;

interface StackFrameTelemetry {
  functionName: string;
  file: string;
  line: number;
  column: number;
}

interface ErrorStackTelemetry {
  kind: "uncaughtException" | "unhandledRejection" | "processExit";
  name: string;
  message: string;
  exitCode: number | null;
  elapsedSeconds: number | null;
  location: string | null;
  frames: StackFrameTelemetry[];
}

interface TreeNode {
  id: string;
  label: string;
  children?: TreeNode[];
}

interface VisibleTreeRow {
  key: string;
  path: string[];
  depth: number;
  siblingIndex: number;
  isLast: boolean;
  ancestorsLast: boolean[];
  node: TreeNode;
}

interface AnimatedRowState {
  progress: number;
  duration: number;
  target: number;
  depth: number;
  siblingIndex: number;
  label: string;
  ancestorsLast: boolean[];
  isLast: boolean;
  hasChildren: boolean;
  nodeId: string;
}

interface CompiledFileEntry {
  index: number;
  relativePath: string;
  fullPath: string;
  ext: string;
  elapsedMs: number;
}

interface TscCompileSelfCheckResult {
  exitCode: number;
  compiler: string;
  runner: string;
  outDir: string;
  noEmit: boolean;
  expectedSourceCount: number;
  compiledCount: number;
  elapsedSeconds: number;
  entries: CompiledFileEntry[];
  stderrTail: string[];
}

const startedAt = performance.now();
let errorJsonOnly = false;
let errorAgentsOnly = false;
let handlingFatal = false;
let interruptRequested = false;
let requestedExitCode = 1;
let fatalPromise: Promise<void> | null = null;
let terminalCleanup: (() => void) | null = null;

function easeOutExpo(t: number): number {
  const clamped = Math.max(0, Math.min(1, t));
  return clamped >= 1 ? 1 : 1 - Math.pow(2, -10 * clamped);
}

function extractErrorJsonFlag(argv: string[]): string[] {
  const remaining: string[] = [];
  for (const arg of argv) {
    if (arg === "--error-json") {
      errorJsonOnly = true;
    } else if (arg === "--error-agent") {
      errorAgentsOnly = true;
    } else if (arg === "--i-am-an-error") {
      throw new Error("This is a test error");
    } else {
      remaining.push(arg);
    }
  }
  return remaining;
}

function parseStackFrames(stack: string): StackFrameTelemetry[] {
  const frames: StackFrameTelemetry[] = [];

  for (const rawLine of stack.split("\n").slice(1)) {
    const line = rawLine.trim();
    if (!line.startsWith("at ")) continue;

    const parenMatch = line.match(/^at\s+(.*?)\s+\((.*?):(\d+):(\d+)\)$/);
    if (parenMatch) {
      const [, fnName, file, lineStr, colStr] = parenMatch;
      frames.push({
        functionName: fnName ?? "",
        file: file ?? "",
        line: Number.parseInt(lineStr ?? "0", 10) || 0,
        column: Number.parseInt(colStr ?? "0", 10) || 0,
      });
      continue;
    }

    const bareMatch = line.match(/^at\s+(.*?):(\d+):(\d+)$/);
    if (bareMatch) {
      const [, file, lineStr, colStr] = bareMatch;
      frames.push({
        functionName: "<anonymous>",
        file: file ?? "",
        line: Number.parseInt(lineStr ?? "0", 10) || 0,
        column: Number.parseInt(colStr ?? "0", 10) || 0,
      });
    }
  }

  return frames;
}

function buildErrorTelemetry(
  kind: ErrorStackTelemetry["kind"],
  reason: unknown,
  elapsedSeconds: number | null,
  exitCode: number | null = null,
): ErrorStackTelemetry {
  if (reason instanceof Error) {
    const frames = reason.stack ? parseStackFrames(reason.stack) : [];
    const primary = frames[0];
    const location =
      primary && primary.file ? `${primary.file}:${primary.line}:${primary.column}` : null;

    return {
      kind,
      name: reason.name || "Error",
      message: reason.message.replace(/[\r\n]+/g, " "),
      exitCode,
      elapsedSeconds,
      location,
      frames,
    };
  }

  return {
    kind,
    name: typeof reason,
    message: String(reason).replace(/[\r\n]+/g, " "),
    exitCode,
    elapsedSeconds,
    location: null,
    frames: [],
  };
}

function formatAgentStackTrace(telemetry: ErrorStackTelemetry): string {
  const frameLines =
    telemetry.frames.length > 0
      ? telemetry.frames
          .map(
            (frame, i) =>
              `${i + 1}${i === 0 ? " (origin)" : "    (via)"}. ${i === 0 ? "'->" : " ".repeat(i) + "'->"} ${frame.functionName || "<anonymous>"} (${frame.file}:${frame.line}:${frame.column})`,
          )
          .join("\n")
      : "  Call: <no stack frames available>";

  return [
    "Oops.... An error occurred in kmdo. This is probably our issue.",
    `${telemetry.name}: ${telemetry.message}:`,
    frameLines,
  ].join("\n");
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function humanize(exceptionName: string): string {
  switch (exceptionName) {
    case "uncaughtException":
      return "An unexpected error occurred";
    case "unhandledRejection":
      return "A JavaScript Promise failed unexpectedly";
    default:
      return "An unknown error occurred";
  }
}

function animationsEnabled(): boolean {
  return (
    !errorJsonOnly &&
    !errorAgentsOnly &&
    Boolean(process.stderr.isTTY) &&
    Boolean(process.stdin.isTTY) &&
    typeof process.stdin.setRawMode === "function" &&
    !process.env.KMDO_NO_ANIMATION
  );
}

function autoSelfCheckEnabled(): boolean {
  return !errorJsonOnly && !errorAgentsOnly && !process.env.KMDO_SKIP_SELF_CHECK;
}

function truncateText(text: string, width: number): string {
  if (width <= 0) return "";
  const chars = Array.from(text);
  if (chars.length <= width) return text.padEnd(width, " ");
  if (width === 1) return "…";
  return `${chars.slice(0, width - 1).join("")}…`;
}

function fitText(text: string, width: number, timeSec = 0): string {
  if (width <= 0) return "";

  const chars = Array.from(text);
  if (chars.length <= width) return text.padEnd(width, " ");
  if (width === 1) return chars[0] ?? "";

  const pauseSec = 1.1;
  const charsPerSecond = 6;
  const scrollable = `${chars.join("")}   `;
  const scrollChars = Array.from(scrollable);
  const offset = Math.floor(Math.max(0, timeSec - pauseSec) * charsPerSecond) % scrollChars.length;
  return scrollChars
    .concat(scrollChars)
    .slice(offset, offset + width)
    .join("")
    .padEnd(width, " ");
}

function buildBoxHeader(title: string, innerWidth: number, colorEscape: string): string {
  const cleanTitle = ` ${title.trim()} `;
  const maxLabelLen = Math.max(4, innerWidth - 4);
  const label =
    cleanTitle.length <= maxLabelLen
      ? cleanTitle
      : ` ${cleanTitle.trim().slice(0, Math.max(1, maxLabelLen - 3))}… `;
  const remaining = Math.max(0, innerWidth - 2 - label.length);
  const leftFill = "─".repeat(Math.floor(remaining / 2));
  const rightFill = "─".repeat(Math.ceil(remaining / 2));
  return `${colorEscape}╭─${leftFill}${label}${rightFill}─╮${RESET}`;
}

function buildBoxFooter(innerWidth: number, colorEscape: string): string {
  return `${colorEscape}╰${"─".repeat(Math.max(10, innerWidth))}╯${RESET}`;
}

const PASTEL_RAINBOW_STOPS: ReadonlyArray<readonly [number, number, number]> = [
  [255, 179, 193],
  [255, 206, 163],
  [255, 241, 168],
  [178, 242, 206],
  [168, 224, 255],
  [184, 196, 255],
  [224, 184, 255],
];

function samplePastelRainbow(phase: number): [number, number, number] {
  const n = PASTEL_RAINBOW_STOPS.length;
  const wrapped = ((phase % n) + n) % n;
  const idx0 = Math.floor(wrapped);
  const idx1 = (idx0 + 1) % n;
  const frac = wrapped - idx0;
  const c0 = PASTEL_RAINBOW_STOPS[idx0]!;
  const c1 = PASTEL_RAINBOW_STOPS[idx1]!;
  return [
    Math.round(c0[0] + (c1[0] - c0[0]) * frac),
    Math.round(c0[1] + (c1[1] - c0[1]) * frac),
    Math.round(c0[2] + (c1[2] - c0[2]) * frac),
  ];
}

function scaleAnsi24Bit(line: string, alpha: number): string {
  const clamped = Math.max(0, Math.min(1, alpha));
  return line.replace(
    /\u001b\[(38|48);2;(\d+);(\d+);(\d+)m/g,
    (_full, mode: string, rStr: string, gStr: string, bStr: string) => {
      const r = Math.round(Number(rStr) * clamped);
      const g = Math.round(Number(gStr) * clamped);
      const b = Math.round(Number(bStr) * clamped);
      return `${ESC}${mode};2;${r};${g};${b}m`;
    },
  );
}

function buildTelemetryTree(telemetry: ErrorStackTelemetry): TreeNode[] {
  const frameNodes: TreeNode[] = telemetry.frames.slice(0, 8).map((frame, idx) => ({
    id: `frame-${idx}`,
    label: `${frame.functionName || "<anonymous>"} (${frame.file}:${frame.line}:${frame.column})`,
    children: [
      { id: `frame-${idx}-fn`, label: `fn: ${frame.functionName || "<anonymous>"}` },
      { id: `frame-${idx}-file`, label: `file: ${frame.file || "<unknown>"}` },
      { id: `frame-${idx}-pos`, label: `line ${frame.line}, col ${frame.column}` },
    ],
  }));

  return [
    {
      id: "meta",
      label: `${humanize(telemetry.kind)} - ${telemetry.name}: ${telemetry.message}${telemetry.location ? ` @ ${telemetry.location}` : ""}`,
      children: [
        { id: "meta-name", label: `name: ${telemetry.name}` },
        { id: "meta-msg", label: `message: ${telemetry.message}` },
        { id: "meta-code", label: `exitCode: ${telemetry.exitCode ?? "null"}` },
        {
          id: "meta-elapsed",
          label: `elapsed: ${telemetry.elapsedSeconds !== null ? `${telemetry.elapsedSeconds.toFixed(3)}s` : "unknown"}`,
        },
        { id: "meta-loc", label: `location: ${telemetry.location ?? "none"}` },
      ],
    },
    {
      id: "frames",
      label: `Stack Frames (${telemetry.frames.length})`,
      children: frameNodes.length ? frameNodes : [{ id: "frames-empty", label: "<no frames>" }],
    },
  ];
}

function buildCompileSelfCheckTree(result: TscCompileSelfCheckResult): TreeNode[] {
  const byDir = new Map<string, CompiledFileEntry[]>();
  for (const item of result.entries) {
    const dir = path.dirname(item.relativePath);
    const key = dir === "." ? "./" : `${dir}/`;
    const bucket = byDir.get(key) ?? [];
    bucket.push(item);
    byDir.set(key, bucket);
  }

  const dirNodes: TreeNode[] = Array.from(byDir.entries()).map(([dirName, files], dirIdx) => ({
    id: `dir-${dirIdx}`,
    label: `dir ${dirName} (${files.length} emitted)`,
    children: files.map((file) => ({
      id: `emit-${file.index}`,
      label: `[#${file.index}] ${path.basename(file.relativePath)} (+${file.elapsedMs.toFixed(0)}ms)`,
      children: [
        { id: `emit-${file.index}-rel`, label: `artifact: ${file.relativePath}` },
        { id: `emit-${file.index}-path`, label: `path: ${file.fullPath}` },
        { id: `emit-${file.index}-ext`, label: `type: ${file.ext || "file"}` },
      ],
    })),
  }));

  const statusText = result.noEmit
    ? "noEmit mode (0 artifacts expected)"
    : result.expectedSourceCount > 0
      ? `${result.compiledCount}/${result.expectedSourceCount} source modules emitted`
      : `${result.compiledCount} artifacts emitted`;

  return [
    {
      id: "selfcheck-summary",
      label: `tsc self-check ${result.elapsedSeconds.toFixed(3)}s`,
      children: [
        { id: "sc-compiler", label: `toolchain: ${result.runner} x ${result.compiler}` },
        { id: "sc-outdir", label: `outDir: ${result.outDir}` },
        { id: "sc-noemit", label: `noEmit: ${String(result.noEmit)}` },
        { id: "sc-expected", label: `tracked sources: ${result.expectedSourceCount}` },
        { id: "sc-compiled", label: `emitted files: ${result.compiledCount}` },
      ],
    },
    {
      id: "selfcheck-artifacts",
      label: `Emitted Artifact Tree (${result.entries.length})`,
      children:
        dirNodes.length > 0
          ? dirNodes
          : [
              {
                id: "sc-empty",
                label: result.noEmit
                  ? "<no emit requested (--noEmit)>"
                  : "<no new output files detected>",
              },
            ],
    },
    ...(result.stderrTail.length > 0
      ? [
          {
            id: "selfcheck-diag",
            label: `Compiler Output Tail (${result.stderrTail.length})`,
            children: result.stderrTail.slice(-12).map((line, i) => ({
              id: `diag-${i}`,
              label: line,
            })),
          },
        ]
      : []),
  ];
}

function isPathExpanded(nodeId: string, expandedPath: string[]): boolean {
  return expandedPath.includes(nodeId);
}

function collectVisibleTreeRows(
  nodes: TreeNode[],
  expandedPath: string[],
  prefix: string[] = [],
  depth = 0,
  ancestorsLast: boolean[] = [],
): VisibleTreeRow[] {
  const rows: VisibleTreeRow[] = [];
  nodes.forEach((node, idx) => {
    const isLast = idx === nodes.length - 1;
    const nextPath = [...prefix, node.id];
    rows.push({
      key: nextPath.join(">"),
      path: nextPath,
      depth,
      siblingIndex: idx,
      isLast,
      ancestorsLast,
      node,
    });
    const hasChildren = Boolean(node.children && node.children.length > 0);
    if (hasChildren && expandedPath[depth] === node.id) {
      rows.push(
        ...collectVisibleTreeRows(node.children!, expandedPath, nextPath, depth + 1, [
          ...ancestorsLast,
          isLast,
        ]),
      );
    }
  });
  return rows;
}

function computeRowDuration(siblingIndex: number): number {
  return 0.24 + Math.min(8, siblingIndex) * 0.032;
}

function formatAnimatedTreeLines(
  roots: TreeNode[],
  expandedPath: string[],
  cols: number,
  selectedIndex: number,
  timeSec: number,
  rowStates: Map<string, AnimatedRowState>,
  dtSec: number,
  paletteMode: "frost" | "pastel-rainbow" = "frost",
): { lines: string[]; hasActiveTransitions: boolean } {
  const visible = collectVisibleTreeRows(roots, expandedPath);
  const visibleMap = new Map<string, VisibleTreeRow>();

  for (const row of visible) {
    visibleMap.set(row.key, row);
    const hasChildren = Boolean(row.node.children && row.node.children.length > 0);
    const duration = computeRowDuration(row.siblingIndex);
    const existing = rowStates.get(row.key);

    if (!existing) {
      rowStates.set(row.key, {
        progress: 0,
        duration,
        target: 1,
        depth: row.depth,
        siblingIndex: row.siblingIndex,
        label: row.node.label,
        ancestorsLast: row.ancestorsLast,
        isLast: row.isLast,
        hasChildren,
        nodeId: row.node.id,
      });
    } else {
      if (existing.target !== 1) {
        const currentEased =
          existing.target === 1
            ? easeOutExpo(existing.progress)
            : 1 - easeOutExpo(existing.progress);
        existing.progress = 1 - currentEased;
        existing.target = 1;
      }
      existing.duration = duration;
      existing.depth = row.depth;
      existing.siblingIndex = row.siblingIndex;
      existing.label = row.node.label;
      existing.ancestorsLast = row.ancestorsLast;
      existing.isLast = row.isLast;
      existing.hasChildren = hasChildren;
      existing.nodeId = row.node.id;
    }
  }

  for (const [key, state] of rowStates.entries()) {
    if (!visibleMap.has(key) && state.target !== 0) {
      const currentEased =
        state.target === 1 ? easeOutExpo(state.progress) : 1 - easeOutExpo(state.progress);
      state.progress = 1 - currentEased;
      state.target = 0;
    }
  }

  let hasActiveTransitions = false;
  for (const [key, state] of rowStates.entries()) {
    if (state.progress < 1) {
      hasActiveTransitions = true;
      state.progress = Math.min(1, state.progress + dtSec / Math.max(0.05, state.duration));
    } else if (state.target === 0) {
      rowStates.delete(key);
    }
  }

  const lines: string[] = [];
  const innerWidth = Math.max(10, cols - 2);
  const innerCols = Math.max(8, innerWidth - 2);
  const shineCol = (((timeSec * 28) % innerCols) + innerCols) % innerCols;
  const [rbR, rbG, rbB] = samplePastelRainbow(timeSec * 1.4);
  const borderColor =
    paletteMode === "pastel-rainbow"
      ? `${ESC}38;2;${rbR};${rbG};${rbB}m`
      : `${ESC}38;2;136;192;208m`;

  const orderedKeys: string[] = [];
  const insertedExitKeys = new Set<string>();
  for (const entry of visible) {
    orderedKeys.push(entry.key);
    for (const [key, state] of rowStates.entries()) {
      if (state.target === 0 && !insertedExitKeys.has(key) && key.startsWith(`${entry.key}>`)) {
        orderedKeys.push(key);
        insertedExitKeys.add(key);
      }
    }
  }
  for (const [key, state] of rowStates.entries()) {
    if (state.target === 0 && !insertedExitKeys.has(key)) {
      orderedKeys.push(key);
      insertedExitKeys.add(key);
    }
  }

  let visibleRowCounter = 0;
  for (const key of orderedKeys) {
    const state = rowStates.get(key);
    if (!state) continue;
    const entry = visibleMap.get(key);
    const easedCurve = easeOutExpo(state.progress);
    const verticalOpen = state.target === 1 ? easedCurve : 1 - easedCurve;
    if (entry) {
      visibleRowCounter++;
    }
    if (verticalOpen <= 0.04) {
      continue;
    }

    const depth = state.depth;
    const isSelected = entry ? visibleRowCounter - 1 === selectedIndex : false;
    const branchPrefix =
      depth === 0
        ? ""
        : state.ancestorsLast.map((wasLast) => (wasLast ? "   " : "│  ")).join("") +
          (state.isLast ? "└─ " : "├─ ");

    if (verticalOpen < 0.5) {
      const indicator = state.target === 1 ? "⌄" : "⌃";
      const foldText = `${branchPrefix}${indicator} …`;
      const cursor = isSelected ? "❯ " : "  ";
      const rowBody = truncateText(`${cursor}${foldText}`, innerCols);
      const styledFold = `${borderColor}${rowBody}${RESET}`;
      lines.push(`${borderColor}│${RESET} ${styledFold} ${borderColor}│${RESET}`);
      continue;
    }

    const isExpanded = entry ? isPathExpanded(entry.node.id, expandedPath) : false;
    const twist = state.hasChildren ? (isExpanded ? "▾ " : "▸ ") : "• ";
    const fixedPrefix = `${isSelected ? "❯ " : "  "}${branchPrefix}${twist}`;
    const labelWidth = Math.max(0, innerCols - Array.from(fixedPrefix).length);
    const rowBody = `${fixedPrefix}${fitText(state.label, labelWidth, timeSec)}`;
    const brightness = 0.55 + 0.45 * verticalOpen;

    const styledChars = Array.from(rowBody, (ch, i) => {
      const wave = 0.78 + 0.22 * Math.sin(timeSec * 4.2 - visibleRowCounter * 0.55 + i * 0.16);
      const dist = Math.abs(i - shineCol);
      const gleam = Math.max(0, 1 - dist / 3.2);
      const smoothGleam = easeOutExpo(gleam);

      if (paletteMode === "pastel-rainbow") {
        const [pr, pg, pb] = samplePastelRainbow(
          timeSec * 1.9 - visibleRowCounter * 0.38 + i * 0.065,
        );
        if (isSelected) {
          const fgR = Math.min(255, Math.round((pr * 0.75 + 64 + 35 * smoothGleam) * brightness));
          const fgG = Math.min(255, Math.round((pg * 0.75 + 64 + 35 * smoothGleam) * brightness));
          const fgB = Math.min(255, Math.round((pb * 0.75 + 64 + 35 * smoothGleam) * brightness));
          const bgR = Math.round((pr * 0.24 + 18 * smoothGleam) * brightness);
          const bgG = Math.round((pg * 0.24 + 18 * smoothGleam) * brightness);
          const bgB = Math.round((pb * 0.24 + 24 * smoothGleam) * brightness);
          return `${ESC}38;2;${fgR};${fgG};${fgB}m${ESC}48;2;${bgR};${bgG};${bgB}m${ch}${RESET}`;
        }
        const r = Math.min(
          255,
          Math.round((pr * (0.82 + 0.18 * wave) + 36 * smoothGleam) * brightness),
        );
        const g = Math.min(
          255,
          Math.round((pg * (0.82 + 0.18 * wave) + 36 * smoothGleam) * brightness),
        );
        const b = Math.min(
          255,
          Math.round((pb * (0.82 + 0.18 * wave) + 36 * smoothGleam) * brightness),
        );
        return `${ESC}38;2;${r};${g};${b}m${ch}${RESET}`;
      }

      if (isSelected) {
        const fgR = Math.min(255, Math.round((220 + 35 * smoothGleam) * brightness));
        const fgG = Math.min(255, Math.round((234 + 21 * smoothGleam) * brightness));
        const fgB = Math.min(255, Math.round((244 + 11 * smoothGleam) * brightness));
        const bgR = Math.round((59 * wave + 24 * smoothGleam) * brightness);
        const bgG = Math.round((66 * wave + 28 * smoothGleam) * brightness);
        const bgB = Math.round((82 * wave + 36 * smoothGleam) * brightness);
        return `${ESC}38;2;${fgR};${fgG};${fgB}m${ESC}48;2;${bgR};${bgG};${bgB}m${ch}${RESET}`;
      }
      const r = Math.min(255, Math.round((150 + 62 * wave + 43 * smoothGleam) * brightness));
      const g = Math.min(255, Math.round((172 + 46 * wave + 37 * smoothGleam) * brightness));
      const b = Math.min(255, Math.round((198 + 34 * wave + 25 * smoothGleam) * brightness));
      return `${ESC}38;2;${r};${g};${b}m${ch}${RESET}`;
    }).join("");

    lines.push(`${borderColor}│${RESET} ${styledChars} ${borderColor}│${RESET}`);
  }

  return { lines, hasActiveTransitions };
}

function buildPastelRainbowHeaderLines(cols: number, timeSec: number): string[] {
  const innerWidth = Math.max(10, cols - 2);
  const [brR, brG, brB] = samplePastelRainbow(timeSec * 1.25);
  const borderStyle = `${ESC}38;2;${brR};${brG};${brB}m`;

  return [buildBoxHeader("Self-Check", innerWidth, borderStyle)];
}

function dampenedExpoOut(t: number): number {
  const clamped = Math.max(0, Math.min(1, t));
  return clamped >= 1 ? 1 : 1 - Math.pow(2, -8 * clamped);
}

function expoOutSwipeIn(text: string, width: number, timeSec: number): string {
  if (width <= 0) return "";

  const swipeDuration = 0.35;
  const swipeProgress = Math.min(1, Math.max(0, timeSec / swipeDuration));
  const easedSwipe = dampenedExpoOut(swipeProgress);
  const visibleWidth = Math.floor(width * easedSwipe);
  const chars = Array.from(text);

  return chars.slice(0, visibleWidth).join("").padEnd(width, " ");
}

function emojiKeywordShorthandsToEmoji(text: string): string {
  return text.replace(/:([a-z0-9_+-]+):/gi, (match, keyword) => {
    switch (keyword.toLowerCase()) {
      case "check":
        return "✅";
      case "cross":
        return "❌";
      case "warning":
        return "⚠️";
      case "info":
        return "ℹ️";
      case "check-plain":
        return "✔️";
      case "rocket":
        return "🚀";
      case "sparkles":
        return "✨";
      case "bug":
        return "🐛";
      case "fire":
        return "🔥";
      case "tm":
        return "™️";
      default:
        return match;
    }
  });
}

function buildRunnerOkLines(
  runner: string,
  cols: number,
  timeSec: number,
  fadeAlpha: number,
): string[] {
  void runner;
  const innerWidth = Math.max(10, cols - 2);
  const okLabel = emojiKeywordShorthandsToEmoji("Toolchain probably OK:tm:").trim();
  const label = expoOutSwipeIn(okLabel, okLabel.length - 1, timeSec).trimEnd();
  const remaining = Math.max(0, innerWidth - Array.from(label).length);
  const leftWidth = Math.floor(remaining / 2);
  const rightWidth = remaining - leftWidth;
  const leftDashes = " ".repeat(leftWidth);
  const rightDashes = " ".repeat(rightWidth);

  const styled = Array.from(label, (ch, idx) => {
    const [pr, pg, pb] = samplePastelRainbow(timeSec * 2.4 + idx * 0.08);
    const r = Math.round(pr * fadeAlpha);
    const g = Math.round(pg * fadeAlpha);
    const b = Math.round(pb * fadeAlpha);
    return `${ESC}38;2;${r};${g};${b}m${ch}${RESET}`;
  }).join("");

  return [`\r${leftDashes}${styled}${rightDashes}${RESET}`];
}

export async function interactivePastelRainbowTreeStage(
  result: TscCompileSelfCheckResult,
  cols = 96,
): Promise<void> {
  if (!animationsEnabled()) return;

  const roots = buildCompileSelfCheckTree(result);
  let expandedPath: string[] = roots[1] ? [roots[1].id] : roots[0] ? [roots[0].id] : [];
  let cursorIndex = 0;
  let previousLineCount = 0;
  let finished = false;
  const animOriginMs = performance.now();
  const stageHoldSec = 1.0;
  const fadeOutSec = 0.35;
  const fadeInOkSec = 0.35;
  let lastFrameMs = animOriginMs;
  const rowStates = new Map<string, AnimatedRowState>();

  const stdin = process.stdin;
  const wasRaw = stdin.isRaw;
  let timer: ReturnType<typeof setInterval> | undefined;
  let resolveWait: (() => void) | undefined;

  const cleanup = () => {
    if (timer) {
      clearInterval(timer);
      timer = undefined;
    }
    stdin.off("data", onData);
    try {
      if (stdin.setRawMode) stdin.setRawMode(Boolean(wasRaw));
    } catch {}
    stdin.pause();
    terminalCleanup = null;
  };

  const finish = () => {
    if (finished) return;
    finished = true;
    cleanup();
    clearDrawnLines(previousLineCount);
    previousLineCount = 0;
    process.stderr.write(`${ESC}?25h${RESET}`);
    resolveWait?.();
  };

  const renderStage = () => {
    if (finished) return;
    const now = performance.now();
    const dtSec = Math.max(0.004, Math.min(0.1, (now - lastFrameMs) / 1000));
    lastFrameMs = now;
    const elapsedSec = (now - animOriginMs) / 1000;

    if (elapsedSec >= stageHoldSec + fadeOutSec) {
      if (result.exitCode === 0) {
        const okElapsed = elapsedSec - (stageHoldSec + fadeOutSec);
        const okAlpha = easeOutExpo(okElapsed / fadeInOkSec);
        const okLines = buildRunnerOkLines(result.runner, cols, okElapsed, okAlpha);
        if (previousLineCount > 0) {
          clearDrawnLines(previousLineCount);
        }
        previousLineCount = okLines.length;
        process.stderr.write(okLines.map((line) => `\r${line}${ESC}K`).join("\n") + "\n");
        if (okElapsed >= fadeInOkSec + 0.45) {
          finish();
        }
        return;
      }
      finish();
      return;
    }

    const fadeAlpha =
      elapsedSec <= stageHoldSec
        ? 1
        : Math.max(0, 1 - easeOutExpo((elapsedSec - stageHoldSec) / fadeOutSec));

    const visible = collectVisibleTreeRows(roots, expandedPath);
    if (cursorIndex >= visible.length) {
      cursorIndex = Math.max(0, visible.length - 1);
    }

    const innerWidth = Math.max(10, cols - 2);
    const [brR, brG, brB] = samplePastelRainbow(elapsedSec * 1.25);
    const borderStyle = scaleAnsi24Bit(`${ESC}38;2;${brR};${brG};${brB}m`, fadeAlpha);

    const headerLines = buildPastelRainbowHeaderLines(cols, elapsedSec).map((l) =>
      scaleAnsi24Bit(l, fadeAlpha),
    );
    const animatedBody = formatAnimatedTreeLines(
      roots,
      expandedPath,
      cols,
      cursorIndex,
      elapsedSec,
      rowStates,
      dtSec,
      "pastel-rainbow",
    );
    const stageLines = [
      ...headerLines,
      ...animatedBody.lines.map((l) => scaleAnsi24Bit(l, fadeAlpha)),
      scaleAnsi24Bit(buildBoxFooter(innerWidth, borderStyle), fadeAlpha),
    ];

    if (previousLineCount > 0) {
      clearDrawnLines(previousLineCount);
    }
    previousLineCount = stageLines.length;
    process.stderr.write(stageLines.map((line) => `\r${line}${ESC}K`).join("\n") + "\n");
  };

  const onData = (chunk: Buffer) => {
    const s = chunk.toString("utf8");
    if (s.includes("\u0003")) {
      interruptRequested = true;
      finish();
      restoreTerminalAndExit(130);
    }
    if (s === "q" || s === "\u001b") {
      finish();
      return;
    }
    const visible = collectVisibleTreeRows(roots, expandedPath);
    const current = visible[cursorIndex];

    if (s.includes("\u001b[A") || s === "k") {
      cursorIndex = Math.max(0, cursorIndex - 1);
      renderStage();
      return;
    }
    if (s.includes("\u001b[B") || s === "j") {
      cursorIndex = Math.min(Math.max(0, visible.length - 1), cursorIndex + 1);
      renderStage();
      return;
    }
    if ((s === " " || s === "\r" || s === "\n" || s.includes("\u001b[C")) && current) {
      if (current.node.children?.length) {
        if (expandedPath[current.depth] === current.node.id) {
          expandedPath = expandedPath.slice(0, current.depth);
        } else {
          expandedPath = current.path.slice();
        }
        renderStage();
      }
      return;
    }
    if ((s.includes("\u001b[D") || s === "h") && current) {
      if (expandedPath[current.depth] === current.node.id) {
        expandedPath = expandedPath.slice(0, current.depth);
      } else if (current.depth > 0) {
        expandedPath = expandedPath.slice(0, current.depth);
        cursorIndex = Math.max(0, cursorIndex - 1);
      }
      renderStage();
    }
  };

  try {
    process.stderr.write(`${ESC}?25l`);
    stdin.setRawMode(true);
    stdin.resume();
    terminalCleanup = cleanup;
    stdin.on("data", onData);
    renderStage();
    timer = setInterval(renderStage, 24);
    await new Promise<void>((resolve) => {
      resolveWait = resolve;
    });
  } finally {
    finish();
  }
}

function buildBannerFrameLines(
  telemetry: ErrorStackTelemetry,
  cols: number,
  timeSec: number,
  fadeAlpha: number,
  hintText: string,
): string[] {
  const innerWidth = Math.max(10, cols - 2);
  const elapsedLabel =
    telemetry.elapsedSeconds !== null ? `${telemetry.elapsedSeconds.toFixed(3)}s` : "unknown";
  const locSuffix = telemetry.location ? ` @ ${telemetry.location}` : "";
  const codeSuffix = telemetry.exitCode !== null ? ` [code ${telemetry.exitCode}]` : "";
  const bannerTitle = fitText(
    `KMDO ERROR: ${telemetry.name}${codeSuffix} (${elapsedLabel})${locSuffix}`,
    innerWidth,
    timeSec,
  );
  const bannerBody = fitText(`${telemetry.message}`, innerWidth, timeSec);
  const bannerHint = fitText(hintText, innerWidth, timeSec);
  const pulse = 0.72 + 0.28 * Math.sin(timeSec * 4.5);
  const shinePos = (((timeSec * 36) % innerWidth) + innerWidth) % innerWidth;
  const fgR = Math.round(255 * fadeAlpha);
  const fgG = Math.round((135 + 55 * pulse) * fadeAlpha);
  const fgB = Math.round((150 + 45 * pulse) * fadeAlpha);
  const bgR = Math.round((68 + 20 * pulse) * fadeAlpha);
  const bgG = Math.round(22 * fadeAlpha);
  const bgB = Math.round(30 * fadeAlpha);
  const borderR = Math.round(220 * pulse * fadeAlpha);
  const borderG = Math.round(72 * fadeAlpha);
  const borderB = Math.round(96 * fadeAlpha);

  const shineCell = (ch: string, idx: number, baseR: number, baseG: number, baseB: number) => {
    const dist = Math.abs(idx - shinePos);
    const rawGleam = Math.max(0, 1 - dist / 3.5);
    const gleam = easeOutExpo(rawGleam);
    const r = Math.min(255, Math.round((baseR + (255 - baseR) * gleam) * fadeAlpha));
    const g = Math.min(255, Math.round((baseG + (235 - baseG) * gleam) * fadeAlpha));
    const b = Math.min(255, Math.round((baseB + (240 - baseB) * gleam) * fadeAlpha));
    return `${ESC}38;2;${r};${g};${b}m${ch}${RESET}`;
  };

  const botBorder = Array.from({ length: innerWidth }, (_, i) =>
    shineCell("─", innerWidth - 1 - i, borderR, borderG, borderB),
  ).join("");
  const borderStyle = `${ESC}38;2;${borderR};${borderG};${borderB}m`;
  const topLine = buildBoxHeader(`Error!${codeSuffix}`, innerWidth, borderStyle);
  const midLine =
    `${borderStyle}│${RESET}` +
    `${ESC}38;2;${fgR};${fgG};${fgB}m${ESC}48;2;${bgR};${bgG};${bgB}m` +
    `${bannerTitle}${RESET}` +
    `${borderStyle}│${RESET}`;
  const msgLine =
    `${borderStyle}│${RESET}` +
    `${ESC}38;2;${Math.round(240 * fadeAlpha)};${Math.round(215 * fadeAlpha)};${Math.round(220 * fadeAlpha)}m` +
    `${ESC}48;2;${Math.round(bgR * 0.7)};${Math.round(bgG * 0.7)};${Math.round(bgB * 0.7)}m` +
    `${bannerBody}${RESET}` +
    `${borderStyle}│${RESET}`;
  const hintLine =
    `${borderStyle}│${RESET}` +
    `${ESC}38;2;${Math.round(210 * fadeAlpha)};${Math.round(225 * fadeAlpha)};${Math.round(245 * fadeAlpha)}m` +
    `${ESC}48;2;${Math.round(bgR * 0.5)};${Math.round(bgG * 0.5)};${Math.round(bgB * 0.5)}m` +
    `${bannerHint}${RESET}` +
    `${borderStyle}│${RESET}`;
  const botLine = `${borderStyle}╰${botBorder}╯${RESET}`;
  return [topLine, midLine, msgLine, hintLine, botLine];
}

function clearDrawnLines(lineCount: number): void {
  if (lineCount <= 0) return;
  const blankLines = Array.from({ length: lineCount }, () => `\r${ESC}K`).join("\n");
  process.stderr.write(`${ESC}${lineCount}A${blankLines}\n${ESC}${lineCount}A`);
}

function cleanupTerminal(): void {
  const cleanup = terminalCleanup;
  terminalCleanup = null;
  try {
    cleanup?.();
  } catch {}
  try {
    if (process.stdin.isTTY && process.stdin.setRawMode) {
      process.stdin.setRawMode(false);
    }
  } catch {}
  try {
    process.stderr.write(`${ESC}?25h${RESET}`);
  } catch {}
}

function restoreTerminalAndExit(code: number) {
  handlingFatal = true;
  cleanupTerminal();
  originalExit(code);
}

const originalExit = process.exit.bind(process);
process.exit = ((code?: number): never => {
  const numericCode = typeof code === "number" ? code : Number(process.exitCode ?? 0);
  if (handlingFatal || numericCode === 0) {
    return originalExit(numericCode);
  }
  void handleFatal(
    "processExit",
    new Error(`Process explicitly exited with code ${numericCode}`),
    numericCode,
  );
  return undefined as never;
}) as typeof process.exit;

async function interactiveTreeWithLiveBanner(
  telemetry: ErrorStackTelemetry,
  cols: number,
  animOriginMs: number,
): Promise<void> {
  if (!animationsEnabled()) return;
  const roots = buildTelemetryTree(telemetry);
  let expandedPath: string[] = roots[0] ? [roots[0].id] : [];
  let cursorIndex = 0;
  let previousLineCount = 0;
  let finished = false;
  let lastFrameMs = performance.now();
  const rowStates = new Map<string, AnimatedRowState>();
  const stdin = process.stdin;
  const wasRaw = stdin.isRaw;
  let timer: ReturnType<typeof setInterval> | undefined;
  let resolveWait: (() => void) | undefined;

  const cleanup = () => {
    if (timer) {
      clearInterval(timer);
      timer = undefined;
    }
    stdin.off("data", onData);
    try {
      if (stdin.setRawMode) stdin.setRawMode(Boolean(wasRaw));
    } catch {}
    stdin.pause();
    terminalCleanup = null;
  };

  const finish = () => {
    if (finished) return;
    finished = true;
    cleanup();
    clearDrawnLines(previousLineCount);
    previousLineCount = 0;
    resolveWait?.();
  };

  const renderCombined = () => {
    if (finished) return;
    const now = performance.now();
    const dtSec = Math.max(0.004, Math.min(0.1, (now - lastFrameMs) / 1000));
    lastFrameMs = now;
    const timeSec = (now - animOriginMs) / 1000;
    const visible = collectVisibleTreeRows(roots, expandedPath);
    if (cursorIndex >= visible.length) {
      cursorIndex = Math.max(0, visible.length - 1);
    }
    const innerWidth = Math.max(10, cols - 2);
    const treeBorderStyle = `${ESC}38;2;136;192;208m`;
    const bannerLines = buildBannerFrameLines(telemetry, cols, timeSec, 1, "[q] / [esc] to close");
    const animatedBody = formatAnimatedTreeLines(
      roots,
      expandedPath,
      cols,
      cursorIndex,
      timeSec,
      rowStates,
      dtSec,
      "frost",
    );
    const treeLines = [
      buildBoxHeader("Stack Trace", innerWidth, treeBorderStyle),
      ...animatedBody.lines,
      buildBoxFooter(innerWidth, treeBorderStyle),
    ];
    const combined = [...bannerLines, ...treeLines];
    if (previousLineCount > 0) {
      clearDrawnLines(previousLineCount);
    }
    previousLineCount = combined.length;
    process.stderr.write(combined.map((line) => `\r${line}${ESC}K`).join("\n") + "\n");
  };

  const onData = (chunk: Buffer) => {
    const s = chunk.toString("utf8");
    if (s.includes("\u0003")) {
      interruptRequested = true;
      finish();
      restoreTerminalAndExit(130);
    }
    if (s === "q" || s === "\u001b") {
      finish();
      return;
    }
    const visible = collectVisibleTreeRows(roots, expandedPath);
    const current = visible[cursorIndex];
    if (s.includes("\u001b[A") || s === "k") {
      cursorIndex = Math.max(0, cursorIndex - 1);
      renderCombined();
      return;
    }
    if (s.includes("\u001b[B") || s === "j") {
      cursorIndex = Math.min(Math.max(0, visible.length - 1), cursorIndex + 1);
      renderCombined();
      return;
    }
    if ((s === " " || s === "\r" || s === "\n" || s.includes("\u001b[C")) && current) {
      if (current.node.children?.length) {
        if (expandedPath[current.depth] === current.node.id) {
          expandedPath = expandedPath.slice(0, current.depth);
        } else {
          expandedPath = current.path.slice();
        }
        renderCombined();
      }
      return;
    }
    if ((s.includes("\u001b[D") || s === "h") && current) {
      if (expandedPath[current.depth] === current.node.id) {
        expandedPath = expandedPath.slice(0, current.depth);
      } else if (current.depth > 0) {
        expandedPath = expandedPath.slice(0, current.depth);
        cursorIndex = Math.max(0, cursorIndex - 1);
      }
      renderCombined();
    }
  };

  try {
    stdin.setRawMode(true);
    stdin.resume();
    terminalCleanup = cleanup;
    stdin.on("data", onData);
    renderCombined();
    timer = setInterval(renderCombined, 20);
    await new Promise<void>((resolve) => {
      resolveWait = resolve;
    });
  } finally {
    finish();
  }
}

async function renderFailAnimations(telemetry: ErrorStackTelemetry): Promise<boolean> {
  const elapsedLabel =
    telemetry.elapsedSeconds !== null ? `${telemetry.elapsedSeconds.toFixed(3)}s` : "unknown";
  const plainSummary = `kmdo: [${telemetry.name}] ${telemetry.message}${telemetry.location ? ` at ${telemetry.location}` : ""} after ${elapsedLabel}`;
  if (errorAgentsOnly) {
    process.stderr.write(`${formatAgentStackTrace(telemetry)}\n`);
    return true;
  }
  if (!animationsEnabled()) {
    if (!errorJsonOnly) {
      process.stderr.write(`${plainSummary}\n`);
    }
    return false;
  }
  const rawCols =
    process.stderr.columns && process.stderr.columns > 0 ? process.stderr.columns : 80;
  const cols = Math.max(24, Math.min(rawCols - 1, 110));
  const fadeDurationSec = 0.35;
  const stdin = process.stdin;
  const wasRaw = stdin.isRaw;
  let spacePressed = false;
  let quitBannerPressed = false;
  let finished = false;
  const animOriginMs = performance.now();

  const onData = (chunk: Buffer) => {
    const s = chunk.toString("utf8");
    if (s.includes("\u0003")) {
      interruptRequested = true;
      cleanupInput();
      restoreTerminalAndExit(130);
    }
    if (s.includes(" ")) {
      spacePressed = true;
    } else if (s === "q" || s === "\u001b") {
      quitBannerPressed = true;
    }
  };

  const cleanupInput = () => {
    if (finished) return;
    finished = true;
    stdin.off("data", onData);
    try {
      if (stdin.setRawMode) stdin.setRawMode(Boolean(wasRaw));
    } catch {}
    stdin.pause();
    terminalCleanup = null;
  };

  try {
    stdin.setRawMode(true);
    stdin.resume();
    terminalCleanup = cleanupInput;
    stdin.on("data", onData);
    process.stderr.write(`${ESC}?25l\n\n\n\n\n`);
    while (!spacePressed && !quitBannerPressed && !interruptRequested) {
      const timeSec = (performance.now() - animOriginMs) / 1000;
      const fadeAlpha = easeOutExpo(timeSec / fadeDurationSec);
      const lines = buildBannerFrameLines(
        telemetry,
        cols,
        timeSec,
        fadeAlpha,
        "[space] for tree or [q] / [ctrl]+[c] to exit",
      );
      process.stderr.write(`${ESC}5A${lines.map((line) => `\r${line}${ESC}K`).join("\n")}\n`);
      await sleep(16);
    }
    if (spacePressed && !interruptRequested) {
      cleanupInput();
      clearDrawnLines(5);
      await interactiveTreeWithLiveBanner(telemetry, cols, animOriginMs);
    } else {
      clearDrawnLines(5);
    }
    return true;
  } finally {
    cleanupInput();
    process.stderr.write(`${ESC}?25h${RESET}`);
  }
}

async function handleFatal(
  kind: ErrorStackTelemetry["kind"],
  reason: unknown,
  exitCode: number | null = 1,
): Promise<void> {
  if (fatalPromise) {
    return fatalPromise;
  }
  handlingFatal = true;
  requestedExitCode = exitCode ?? 1;
  fatalPromise = (async () => {
    const elapsedSeconds = (performance.now() - startedAt) / 1000;
    const telemetry = buildErrorTelemetry(kind, reason, elapsedSeconds, requestedExitCode);
    if (errorJsonOnly) {
      process.stderr.write(`${JSON.stringify(telemetry, null, 2)}\n`);
    } else {
      await renderFailAnimations(telemetry);
    }
    restoreTerminalAndExit(interruptRequested ? 130 : requestedExitCode);
  })();
  return fatalPromise;
}

process.on("uncaughtException", (err) => {
  void handleFatal("uncaughtException", err, 1);
});
process.on("unhandledRejection", (reason) => {
  void handleFatal("unhandledRejection", reason, 1);
});
process.on("SIGINT", () => {
  interruptRequested = true;
  restoreTerminalAndExit(130);
});
process.on("SIGTERM", () => {
  restoreTerminalAndExit(143);
});

export async function compileWithProgress(
  tscArgs: string[] = [],
  runner = process.env.RUNNER || "bun",
  compiler = process.env.KMDO_TSC_BIN || "tsc",
  options: { openStage?: boolean } = {},
): Promise<number> {
  const compileStartMs = performance.now();
  let outDir = path.resolve("./dist");
  let noEmit = tscArgs.includes("--noEmit");

  try {
    const configRaw = execFileSync(runner, ["x", compiler, "--showConfig", ...tscArgs], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const config = JSON.parse(configRaw);
    if (config.compilerOptions?.outDir) {
      outDir = path.resolve(config.compilerOptions.outDir);
    }
    if (config.compilerOptions?.noEmit) {
      noEmit = true;
    }
  } catch {
  }

  let expectedSourceCount = 0;
  try {
    const list = execFileSync(runner, ["x", compiler, "--listFilesOnly", ...tscArgs], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    expectedSourceCount = list
      .split("\n")
      .map((f) => f.trim())
      .filter((f) => f && !f.endsWith(".d.ts")).length;
  } catch {}

  const seen = new Set<string>();
  const entries: CompiledFileEntry[] = [];
  const stderrTail: string[] = [];
  let count = 0;
  let watcher: ReturnType<typeof watch> | undefined;
  const isTTY = Boolean(process.stdout.isTTY);

  if (!noEmit) {
    mkdirSync(outDir, { recursive: true });
    watcher = watch(outDir, { recursive: true }, (_event, rawFilename) => {
      if (!rawFilename) return;
      const normalized = String(rawFilename).split(path.sep).join("/");
      if (normalized.endsWith(".d.ts") || normalized.endsWith(".map") || seen.has(normalized)) {
        return;
      }
      if (!/\.(c?m?[jt]sx?|json)$/i.test(normalized)) return;

      seen.add(normalized);
      count++;
      const entry: CompiledFileEntry = {
        index: count,
        relativePath: normalized,
        fullPath: path.join(outDir, normalized),
        ext: path.extname(normalized),
        elapsedMs: performance.now() - compileStartMs,
      };
      entries.push(entry);

      const denom = expectedSourceCount > 0 ? `/${expectedSourceCount}` : "";
      const prefix = `[${count}${denom}]`;
      const [pr, pg, pb] = samplePastelRainbow(count * 0.65);
      const line = `${ESC}38;2;${pr};${pg};${pb}m${prefix}${RESET} Compiled: ${normalized}`;

      if (isTTY) {
        process.stdout.write(`\r${ESC}K${line}\n`);
      } else {
        process.stdout.write(`${prefix} Compiled: ${normalized}\n`);
      }
    });
  }

  const exitCode = await new Promise<number>((resolve, reject) => {
    const child = spawn(runner, ["x", compiler, ...tscArgs], {
      stdio: ["inherit", "inherit", "pipe"],
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      const text = chunk.toString("utf8");
      process.stderr.write(text);
      for (const rawLine of text.split(/\r?\n/)) {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        stderrTail.push(trimmed);
        if (stderrTail.length > 32) {
          stderrTail.shift();
        }
      }
    });

    child.on("close", (code, signal) => {
      watcher?.close();
      resolve(code ?? (signal ? (signal === "SIGINT" ? 130 : 1) : 0));
    });

    child.on("error", (err) => {
      watcher?.close();
      reject(err);
    });
  });

  const elapsedSeconds = (performance.now() - compileStartMs) / 1000;
  const result: TscCompileSelfCheckResult = {
    exitCode,
    compiler,
    runner,
    outDir,
    noEmit,
    expectedSourceCount,
    compiledCount: count,
    elapsedSeconds,
    entries,
    stderrTail,
  };

  if (options.openStage !== false && animationsEnabled() && !errorJsonOnly && !errorAgentsOnly) {
    const rawCols =
      process.stderr.columns && process.stderr.columns > 0 ? process.stderr.columns : 96;
    const cols = Math.max(28, Math.min(rawCols - 1, 120));
    await interactivePastelRainbowTreeStage(result, cols);
  }

  return exitCode;
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const args = extractErrorJsonFlag(rawArgs);
  let selfCheckExitCode = 0;

  if (autoSelfCheckEnabled()) {
    const extraTscArgs = args[0] === "compile" ? args.slice(1) : [];
    selfCheckExitCode = await compileWithProgress(extraTscArgs);
  }

  if (args[0] === "compile") {
    originalExit(selfCheckExitCode);
  }
  if (selfCheckExitCode !== 0) {
    process.exitCode = selfCheckExitCode;
    return;
  }

  await runKmdo(args);
}

void main().catch((error: unknown) => {
  void handleFatal("unhandledRejection", error, 1);
});
