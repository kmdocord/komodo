import { beforeAll, describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { Readable, Writable } from "node:stream";
import { createBrotliCompress } from "node:zlib";
import { pipeline } from "node:stream/promises";
import { unpackTarStream } from "../lib/Tar";
import { ProgressBar } from "../lib/TUI/Progress";

function makeTar(entries: Array<{ name: string; body: string }>): Buffer {
  const blocks: Buffer[] = [];
  for (const entry of entries) {
    const header = Buffer.alloc(512);
    header.write(entry.name, 0, "utf8");
    header.write("0000644\0", 100, "utf8");
    header.write("0000000\0", 108, "utf8");
    header.write("0000000\0", 116, "utf8");
    header.write(entry.body.length.toString(8).padStart(11, "0") + "\0", 124, "utf8");
    header.write("00000000000\0", 136, "utf8");
    header.write("0", 156, "ascii");
    header.write("ustar\0", 257, "ascii");
    header.write("00", 263, "ascii");
    const body = Buffer.from(entry.body);
    blocks.push(header, body, Buffer.alloc(512 - (body.length % 512)));
  }
  blocks.push(Buffer.alloc(1024));
  return Buffer.concat(blocks);
}

async function makeTarBr(entries: Array<{ name: string; body: string }>): Promise<Buffer> {
  const chunks: Buffer[] = [];
  const sink = new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(Buffer.from(chunk));
      callback();
    },
  });
  await pipeline(Readable.from([makeTar(entries)]), createBrotliCompress(), sink);
  return Buffer.concat(chunks);
}

describe("ProgressBar async safety", () => {
  it("serializes rapid updates and idempotent finish without races", async () => {
    const lines: string[] = [];
    const original = console.log;
    console.log = (...args: unknown[]) => lines.push(args.join(" "));
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const bar = new ProgressBar("TEST");
      for (let i = 1; i <= 100; i++) {
        void bar.update({ fraction: i / 100, etaSeconds: 100 - i, detail: `${i}%` });
      }
      const first = bar.finish("DONE");
      const second = bar.finish("DONE");
      expect(first).toBe(second);
      await Promise.all([first, second]);
      await bar.update({ fraction: 0.5 });
      expect(unhandled).toHaveLength(0);
      expect(lines).toContain("DONE");
      const taskLines = lines.filter((line) => line.startsWith("[TASK"));
      expect(taskLines).toHaveLength(11);
      const percentages = taskLines.map((line) => Number(line.match(/(\d+\.\d)%/)?.[1]));
      expect(percentages).toEqual([...percentages].sort((a, b) => a - b));
    } finally {
      process.off("unhandledRejection", onUnhandled);
      console.log = original;
    }
  });
});

describe("Tar streaming", () => {
  it("unpacks valid entries and blocks traversal", async () => {
    const root = "/tmp/opencode/kmdo-tar-test";
    await unpackTarStream(
      Readable.from([makeTar([{ name: "bin/discord-phoenix", body: "PHOENIX" }])]),
      root,
    );
    expect(await Bun.file(`${root}/bin/discord-phoenix`).text()).toBe("PHOENIX");
    await expect(
      unpackTarStream(Readable.from([makeTar([{ name: "../escape", body: "bad" }])]), root),
    ).rejects.toThrow("Unsafe archive entry path blocked");
  });
});

describe("downloadCommand async wiring", () => {
  let mismatch = false;
  let validSha = "";

  let archive: Buffer;
  let sha256: string;
  let downloadCommand: typeof import("../lib/Kmdo").downloadCommand;
  const fetchBundle = (async (
    _manifest: unknown,
    _signal: AbortSignal,
    onProgress?: (p: {
      bytes: number;
      total: number;
      elapsedSeconds: number;
      etaSeconds: number;
    }) => void,
  ) => {
    onProgress?.({ bytes: archive.length, total: archive.length, elapsedSeconds: 0, etaSeconds: 0 });
    return {
      body: new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(archive);
          controller.close();
        },
      }),
      sha256: mismatch ? "0".repeat(64) : sha256,
      size: archive.length,
      filename: "fake.tar.br",
    };
  }) as never;

  beforeAll(async () => {
    archive = await makeTarBr([{ name: "bin/discord-phoenix", body: "PHONY" }]);
    sha256 = createHash("sha256").update(archive).digest("hex");
    ({ downloadCommand } = await import("../lib/Kmdo"));
  });

  it("honors requested platform-arch instead of host platform", async () => {
    await expect(downloadCommand("bogus-x64", "development")).rejects.toThrow(
      "Unsupported platform",
    );
    await expect(downloadCommand("linux-ppc64", "development")).rejects.toThrow(
      "Unsupported architecture",
    );
    await downloadCommand("linux-x64", "development", fetchBundle);
    expect(await Bun.file(".kmdo/downloads/phoenix-linux-x64/bin/discord-phoenix").text()).toBe(
      "PHONY",
    );
    validSha = createHash("sha256")
      .update(Buffer.from(await Bun.file(".kmdo/downloads/phoenix-linux-x64.tar.br").arrayBuffer()))
      .digest("hex");
  });

  it("rejects a SHA-256 mismatch before extraction", async () => {
    mismatch = true;
    try {
      await expect(downloadCommand("linux-x64", "development", fetchBundle)).rejects.toThrow(
        "SHA-256 mismatch",
      );
      expect(
        createHash("sha256")
          .update(Buffer.from(await Bun.file(".kmdo/downloads/phoenix-linux-x64.tar.br").arrayBuffer()))
          .digest("hex"),
      ).toBe(validSha);
    } finally {
      mismatch = false;
    }
  });

});
