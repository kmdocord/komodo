import { describe, expect, it } from "bun:test";
import { EventEmitter } from "node:events";
import { downloadDiscord } from "../lib/Downloader";
import { Architecture, Channel, Platform, type Manifest } from "../types/Manifest.d";

interface FakeBody extends EventEmitter {
  chunks: Buffer[];
  destroyed: boolean;
  destroy(reason?: Error): this;
}

function fakeBody(chunks: Buffer[], emitOnAttach = false): FakeBody {
  const body = new EventEmitter() as FakeBody;
  body.chunks = chunks;
  body.destroyed = false;
  let emitted = false;
  const originalOn = body.on.bind(body);
  body.on = function (event: string | symbol, listener: (...args: any[]) => void) {
    originalOn(event, listener);
    if (emitOnAttach && event === "data" && !emitted) {
      emitted = true;
      queueMicrotask(() => this.emit("data", this.chunks[0]!));
    }
    return this;
  } as typeof body.on;
  body.destroy = function () {
    this.destroyed = true;
    return this;
  };
  body.json = async () => JSON.parse(Buffer.concat(chunks).toString("utf8"));
  body.text = async () => Buffer.concat(chunks).toString("utf8");
  body.dump = async () => {};
  return body;
}

describe("Downloader async stream boundary", () => {
  it("reports sync progress once and cleans up on abort", async () => {
    const manifestBody = fakeBody([
      Buffer.from(
        JSON.stringify({
          full: {
            host_version: [1, 2, 3],
            package_sha256: "a".repeat(64),
            package_size: 8,
            url: "https://development.dl2.discordapp.net/distro/phoenix/development/linux/x64/1.2.3/full.distro",
          },
        }),
      ),
    ]);
    const packageBody = fakeBody([Buffer.from("abcd"), Buffer.from("efgh")], true);
    const requests: string[] = [];
    const requestFn = (async (url: string) => {
      requests.push(url);
      return url.includes("manifests/latest")
        ? { statusCode: 200, body: manifestBody }
        : { statusCode: 200, body: packageBody, headers: { "content-length": "8" } };
    }) as never;

    const progress: number[] = [];
    const abort = new AbortController();
    const download = await downloadDiscord(
      { platform: Platform.Linux, architecture: Architecture.X64, channel: Channel.Development } as Manifest,
      abort.signal,
      (update) => {
        expect(typeof update).toBe("object");
        progress.push(update.bytes);
      },
      requestFn,
    );
    expect(requests).toHaveLength(2);

    const reader = download.body.getReader();
    const first = await reader.read();
    expect(new TextDecoder().decode(first.value)).toBe("abcd");
    expect(progress).toEqual([4]);

    abort.abort(new Error("cancelled"));
    await expect(reader.read()).rejects.toThrow("cancelled");
    expect(packageBody.destroyed).toBe(true);
    expect(packageBody.listenerCount("data")).toBe(0);
    expect(packageBody.listenerCount("end")).toBe(0);
    expect(packageBody.listenerCount("error")).toBe(0);
  });
});
