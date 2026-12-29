async function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

type RGB = readonly [number, number, number];

const spectrum: readonly RGB[] = [
  [247, 194, 217],
  [192, 198, 255],
  [164, 232, 224],
  [252, 224, 184],
];
const esc = "\u001b[";
const reset = `${esc}0m`;
const nordBackground = `${esc}48;2;46;52;64m`;

function fillNordRow(line: string, columns: number): string {
  if (!process.stdout.isTTY) return line;
  const styled = `${nordBackground}${line.replaceAll(reset, `${reset}${nordBackground}`)}`;
  const visibleLength = [...line.replace(/\u001b\[[0-9;]*m/g, "")].length;
  return `${styled}${nordBackground}${" ".repeat(Math.max(0, columns - visibleLength))}${reset}`;
}

function colorAt(position: number): RGB {
  const scaled = (((position % 1) + 1) % 1) * spectrum.length;
  const index = Math.floor(scaled);
  const t = scaled - index;
  const a = spectrum[index]!;
  const b = spectrum[(index + 1) % spectrum.length]!;
  return [0, 1, 2].map((channel) =>
    Math.round(a[channel]! + (b[channel]! - a[channel]!) * t),
  ) as unknown as RGB;
}

function paint(text: string, position: number, dim = false) {
  if (!process.stdout.isTTY) return text;
  const [r, g, b] = colorAt(position);
  const factor = dim ? 0.58 : 1;
  return `${esc}38;2;${Math.round(r * factor)};${Math.round(g * factor)};${Math.round(b * factor)}m${text}${esc}0m`;
}

function duration(seconds: number) {
  const value = Math.max(0, Math.round(seconds));
  const minutes = Math.floor(value / 60);
  const rest = value % 60;
  return minutes ? `${minutes}m ${rest.toString().padStart(2, "0")}s` : `${rest}s`;
}

function expoOut(value: number) {
  if (value <= 0) return 0;
  if (value >= 1) return 1;
  const eased = 1 - 2 ** (-10 * value);
  return eased / (1 - 2 ** -10);
}

export interface ProgressUpdate {
  fraction: number;
  elapsedSeconds?: number;
  etaSeconds?: number;
  detail?: string;
}

export class ProgressBar {
  private lastDecile = -1;
  private lastFraction = 0;
  private etaFrom: number | undefined;
  private etaTarget: number | undefined;
  private fadeAt = 0;
  private timer?: ReturnType<typeof setInterval>;
  private stopping = false;
  private finished = false;
  private lastShownFraction = 0;
  private lastUpdate: ProgressUpdate = { fraction: 0 };
  private queue: Promise<void> = Promise.resolve();
  private indeterminate = false;

  constructor(
    private readonly label: string,
    private readonly width = 30,
  ) {}

  update(update: ProgressUpdate): Promise<void> {
    if (this.stopping || this.finished) return this.queue;
    this.queue = this.queue.then(() => this.applyUpdate(update));
    return this.queue;
  }

  startIndeterminate(detail: string): void {
    if (this.stopping || this.finished) return;
    this.indeterminate = true;
    this.lastUpdate = { fraction: 0, detail };
    this.ensureTicker();
    this.render(0, this.lastUpdate);
  }

  private applyUpdate(update: ProgressUpdate): void {
    const fraction = Math.max(0, Math.min(1, update.fraction));
    const decile = Math.floor(fraction * 10 + 1e-9);
    const within = fraction >= 1 ? 1 : fraction * 10 - decile;
    const shown = fraction >= 1 ? 1 : (decile + expoOut(within)) / 10;
    const eta = update.etaSeconds;
    if (
      eta !== undefined &&
      this.etaTarget !== undefined &&
      (fraction - this.lastFraction >= 0.15 || Math.abs(eta - this.etaTarget) >= 12)
    ) {
      this.etaFrom = this.currentEta();
      this.etaTarget = eta;
      this.fadeAt = Date.now();
      this.ensureTicker();
    } else if (eta !== undefined) {
      this.etaFrom = eta;
      this.etaTarget = eta;
    }
    this.lastFraction = fraction;
    this.lastShownFraction = shown;
    this.lastUpdate = update;
    if (fraction < 1) this.ensureTicker();
    this.render(shown, update);
  }

  asciiInterpolateColor(text: string, position: number) {
    const [r, g, b] = colorAt(position);
    return `\x1b[38;2;${r};${g};${b}m${text}\x1b[0m`;
  }

  gradient(text: string) {
    const length = text.length;
    return Array.from(text, (char, index) => this.asciiInterpolateColor(char, index / length)).join(
      "",
    );
  }

  finish(message?: string): Promise<void> {
    if (this.stopping || this.finished) return this.queue;
    this.stopping = true;
    this.queue = this.queue.then(() => this.animateFinish(message));
    return this.queue;
  }

  private async animateFinish(message?: string): Promise<void> {
    this.finished = true;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = undefined;
    }

    const prefix = `[${this.label} complete] `;
    const cols = process.stdout.columns ?? 80;
    const dashCount = Math.max(4, cols - prefix.length - 2);
    const dashes = "─".repeat(dashCount);
    const plainLine = message ?? `${prefix}${dashes}`;

    if (!process.stdout.isTTY) {
      console.log(plainLine.replace(/\u001b\[[0-9;]*m/g, ""));
      return;
    }

    const barFrames = 14;
    const etaText =
      this.currentEta() === undefined ? "ETA 0s" : `ETA ${duration(this.currentEta()!)}`;
    const detail = this.lastUpdate.detail ? `  ${this.lastUpdate.detail}` : "";
    for (let f = 0; f < barFrames; f++) {
      const waveCenter = (f / (barFrames - 1)) * this.width;
      const bar = Array.from({ length: this.width }, (_, index) => {
        const dist = Math.abs(index - waveCenter);
        const boost = Math.max(0, 1 - dist / 4);
        const [r, g, b] = colorAt(index / this.width + f * 0.03);
        const lift = 1 + boost * 0.35;
        const cr = Math.min(255, Math.round(r * lift));
        const cg = Math.min(255, Math.round(g * lift));
        const cb = Math.min(255, Math.round(b * lift));
        const glyph = boost > 0.45 ? "━" : "═";
        return `${esc}38;2;${cr};${cg};${cb}m${glyph}${esc}0m`;
      }).join("");
      const line = `${paint(this.label, 0.04)}  ${bar}  100.0%  ${etaText}${detail}`;
      process.stdout.write(`\r${fillNordRow(line, cols)}${esc}K`);
      await sleep(24);
    }

    const totalChars = plainLine.length;
    const steps = Math.min(totalChars, 36);
    for (let i = 1; i <= steps; i++) {
      const revealCount = Math.max(1, Math.round(expoOut(i / steps) * totalChars));
      const coloredPrefix = this.gradient(prefix.slice(0, revealCount));
      const dashStart = Math.max(0, revealCount - prefix.length);
      const coloredDashes = Array.from(dashes.slice(0, dashStart), (ch, idx) =>
        this.paintDash(ch, idx / Math.max(1, dashCount)),
      ).join("");
      const customRest =
        message && revealCount > prefix.length ? plainLine.slice(prefix.length, revealCount) : "";

      const frame = message
        ? plainLine.slice(0, revealCount)
        : `${coloredPrefix}${coloredDashes}${customRest}`;
      process.stdout.write(`\r${fillNordRow(frame, cols)}${esc}K`);
      await sleep(12);
    }

    const finalLine = message
      ? message
      : `${this.gradient(prefix)}${Array.from(dashes, (ch, idx) =>
          paint(ch, idx / Math.max(1, dashCount)),
        ).join("")}`;
    process.stdout.write(`\r${fillNordRow(finalLine, cols)}${esc}K\n`);
  }

  private paintDash(text: string, position: number) {
    return paint(text, position, true);
  }

  private currentEta() {
    if (this.etaTarget === undefined) return undefined;
    const progress = Math.max(0, Math.min(1, (Date.now() - this.fadeAt) / 320));
    if (this.etaFrom === undefined || progress >= 1) return this.etaTarget;
    return this.etaFrom + (this.etaTarget - this.etaFrom) * progress;
  }

  private ensureTicker() {
    if (!process.stdout.isTTY || this.timer || this.stopping || this.finished) return;
    this.timer = setInterval(() => {
      if (this.finished) return;
      this.render(this.lastShownFraction, this.lastUpdate);
    }, 35);
    this.timer.unref?.();
  }

  private render(fraction: number, update: ProgressUpdate) {
    if (this.indeterminate) {
      const phase = (Date.now() % 1500) / 1500;
      const span = Math.max(4, Math.min(9, Math.ceil(this.width * 0.3)));
      const travel = this.width - span;
      const cycle = phase * 2;
      const head = (cycle <= 1 ? cycle : 2 - cycle) * travel;
      const bar = Array.from({ length: this.width }, (_, index) => {
        const dist = Math.abs(index - head);
        if (dist > span) return " ";
        const [r, g, b] = colorAt(index / this.width + phase * 0.7);
        const strength = Math.max(0.38, 1 - dist / (span + 1));
        return `${esc}38;2;${Math.round(r * strength)};${Math.round(g * strength)};${Math.round(b * strength)}m━${esc}0m`;
      }).join("");
      const detail = update.detail ? `  ${update.detail}` : "";
      const line = `[TASK ${paint(this.label, phase)}]  ${bar}  CHECKING${detail}`;
      if (process.stdout.isTTY) {
        process.stdout.write(`\r${fillNordRow(line, process.stdout.columns ?? 80)}${esc}K`);
      } else {
        const second = Math.floor(Date.now() / 1000);
        if (second !== this.lastDecile) {
          this.lastDecile = second;
          console.log(line.replace(/\u001b\[[0-9;]*m/g, ""));
        }
      }
      return;
    }
    const done = Math.round(fraction * this.width);
    const remaining = this.width - done;

    const periodMs = 1100;
    const phase = (Date.now() % periodMs) / periodMs;
    const waveSpan = Math.max(3, Math.min(8, Math.ceil(this.width * 0.24)));
    const waveHead = done + phase * (remaining + waveSpan);

    const bar = Array.from({ length: this.width }, (_, index) => {
      if (index < done) return paint("━", index / this.width);
      if (!process.stdout.isTTY || remaining <= 0) return " ";

      const distBehind = waveHead - index;
      if (distBehind >= 0 && distBehind <= waveSpan) {
        const glyph = "─";
        const shade = Math.round(255 * (1 - distBehind / waveSpan));
        return `${esc}38;2;${shade};${shade};${shade}m${glyph}${esc}0m`;
      }
      return " ";
    }).join("");

    const percent = `${(fraction * 100).toFixed(1).padStart(5, " ")}%`;
    const eta = this.currentEta();
    const percentPerSecond =
      update.elapsedSeconds && update.fraction > 0
        ? update.fraction / update.elapsedSeconds
        : undefined;
    const etaText = eta === undefined ? "ETA --" : `ETA ${duration(eta)}`;
    const detail = update.detail ? `  ${update.detail}` : "";
    const line = `[TASK ${paint(this.label, 0.04)}]  ${bar}  ${percent}  ${etaText}${detail} [${dim(percentPerSecond ? (percentPerSecond < 0.01 ? "SLOW!!" : "      ") : percentPerSecond === undefined ? "--" : "")}]`;
    if (process.stdout.isTTY)
      process.stdout.write(`\r${fillNordRow(line, process.stdout.columns ?? 80)}${esc}K`);
    else {
      const decile = Math.floor(fraction * 10 + 1e-9);
      if (decile !== this.lastDecile) {
        this.lastDecile = decile;
        console.log(line.replace(/\u001b\[[0-9;]*m/g, ""));
      }
    }
  }
}

function dim(text: string) {
  if (!process.stdout.isTTY) return text;
  return `${esc}2m${text}${esc}22m`;
}