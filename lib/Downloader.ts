import { Dispatcher, request } from "undici";
import "undici";
import {
  Architecture,
  archQueryMap,
  Platform,
  platformQueryMap,
  type Manifest,
} from "../types/Manifest.d";

// via https://raw.githubusercontent.com/Vendicated/DiscordPhoenixPatcher/3422a81ddeac63ddc6bef7f18d963556732fdd9e/src/desktop/download.ts
interface DiscordManifest {
  full: {
    host_version: number[];
    package_sha256: string;
    package_size: number;
    url: string;
  };
}

export interface DownloadProgress {
  bytes: number;
  total: number;
  elapsedSeconds: number;
  etaSeconds: number;
}

export interface DiscordDownload {
  body: ReadableStream<Uint8Array>;
  sha256: string;
  size: number;
  filename: string;
}

export function responseBody<T>(response: Dispatcher.ResponseData): Promise<T> {
  if (!response.body) {
    throw new Error("Response body is null.");
  }
  return response.body.json() as Promise<T>;
}

function linkAbort(source: AbortSignal | undefined, target: AbortController): () => void {
  if (!source) return () => target.abort();
  if (source.aborted) {
    target.abort();
    return () => {};
  }
  const forward = () => target.abort(source.reason);
  source.addEventListener("abort", forward, { once: true });
  return () => source.removeEventListener("abort", forward);
}

export type RequestFn = typeof request;

export async function downloadDiscord(
  manifest: Manifest,
  signal?: AbortSignal,
  onProgress?: (progress: DownloadProgress) => void,
  requestFn: RequestFn = request,
): Promise<DiscordDownload> {
  const manifestURL = new URL("https://updates.discord.com/distributions/phoenix/manifests/latest");
  manifestURL.search = new URLSearchParams({
    platform: platformQueryMap[manifest.platform],
    arch: archQueryMap[manifest.architecture],
    channel: manifest.channel,
  }).toString();

  const controller = new AbortController();
  const unlink = linkAbort(signal, controller);
  let streamCreated = false;
  try {
    const fetched = await requestFn(manifestURL.toString(), { signal: controller.signal });
    if (fetched.statusCode !== 200) {
      const detail = fetched.body ? await fetched.body.text() : "";
      throw new Error(`Discord's desktop manifest returned HTTP ${fetched.statusCode}: ${detail}`);
    }

    const data = await responseBody<DiscordManifest>(fetched);
    const full = data.full;
    if (
      !Array.isArray(full?.host_version) ||
      !full.host_version.length ||
      !full.host_version.every((part: number) => Number.isSafeInteger(part) && part >= 0) ||
      !Number.isSafeInteger(full.package_size) ||
      full.package_size <= 0 ||
      !/^[a-f0-9]{64}$/.test(full.package_sha256)
    ) {
      throw new Error("Missing full package in Discord's desktop manifest.");
    }

    const version = full.host_version.join(".");
    const packageURL = new URL(full.url);
    if (
      packageURL.origin !== `https://${manifest.channel}.dl2.discordapp.net` ||
      packageURL.pathname !==
        `/distro/phoenix/${manifest.channel}/${platformQueryMap[manifest.platform]}/${archQueryMap[manifest.architecture]}/${version}/full.distro`
    ) {
      throw new Error("Unexpected desktop package URL in Discord's manifest.");
    }

    const downloadResponse = await requestFn(packageURL.toString(), {
      signal: controller.signal,
    });
    if (downloadResponse.statusCode !== 200 || !downloadResponse.body) {
      await downloadResponse.body?.dump();
      throw new Error(`Discord's desktop package returned HTTP ${downloadResponse.statusCode}.`);
    }

    const length = downloadResponse.headers["content-length"];
    if (length !== undefined && Number(length) !== full.package_size) {
      downloadResponse.body.destroy();
      throw new Error("Discord's desktop package size differs from its manifest.");
    }

    const upstream = downloadResponse.body;
    const ttlBytes = full.package_size;
    const timeStart = Date.now();
    let bytesDownloaded = 0;
    let completed = false;

    const report = (final: boolean) => {
      if (completed) return;
      if (final) completed = true;
      const elapsedSeconds = (Date.now() - timeStart) / 1000;
      const bytes = final ? ttlBytes : Math.min(bytesDownloaded, ttlBytes);
      const fraction = ttlBytes > 0 ? bytes / ttlBytes : 1;
      onProgress?.({
        bytes,
        total: ttlBytes,
        elapsedSeconds,
        etaSeconds:
          final || fraction <= 0 ? 0 : Math.max(0, elapsedSeconds / fraction - elapsedSeconds),
      });
    };

    let cleanup = () => {};
    const body = new ReadableStream<Uint8Array>({
      start(streamController) {
        let closed = false;
        const onData = (chunk: Buffer | string) => {
          bytesDownloaded += chunk.length;
          report(false);
          streamController.enqueue(
            typeof chunk === "string" ? new TextEncoder().encode(chunk) : new Uint8Array(chunk),
          );
        };
        const onEnd = () => {
          if (closed) return;
          closed = true;
          cleanup();
          report(true);
          streamController.close();
        };
        const onError = (error: Error) => {
          if (closed) return;
          closed = true;
          cleanup();
          streamController.error(error);
        };
        const onAbort = () => {
          if (closed) return;
          closed = true;
          cleanup();
          const reason = controller.signal.reason;
          upstream.destroy(reason instanceof Error ? reason : undefined);
          streamController.error(reason instanceof Error ? reason : new Error("Download aborted"));
        };
        cleanup = () => {
          upstream.removeListener("data", onData);
          upstream.removeListener("end", onEnd);
          upstream.removeListener("error", onError);
          controller.signal.removeEventListener("abort", onAbort);
          unlink();
        };
        upstream.on("data", onData);
        upstream.on("end", onEnd);
        upstream.on("error", onError);
        if (controller.signal.aborted) onAbort();
        else controller.signal.addEventListener("abort", onAbort, { once: true });
      },
      cancel(reason) {
        cleanup();
        upstream.destroy(reason instanceof Error ? reason : undefined);
      },
    });

    streamCreated = true;
    return {
      body,
      sha256: full.package_sha256,
      size: full.package_size,
      filename: `discord-phoenix-${version}-${manifest.platform}-${manifest.architecture}.tar.br`,
    };
  } catch (error) {
    controller.abort();
    unlink();
    throw error;
  } finally {
    if (!streamCreated) unlink();
  }
}
