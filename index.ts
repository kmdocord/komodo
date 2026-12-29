import { createHash } from "crypto";
import { createReadStream, createWriteStream } from "node:fs";
import fs from "fs/promises";
import path from "path";
import { pipeline } from "node:stream/promises";
import { toNodeReadable } from "./lib/WebStream";
import { createBrotliDecompress } from "zlib";
import yargs from "yargs";
import { downloadDiscord } from "./lib/Downloader";
import { inspectPhoenixBinary } from "./lib/sidecar/Disassembler";
import { unpackTarStream } from "./lib/Tar";
import { ProgressBar } from "./lib/tui/Progress";
import { Architecture, Channel, Platform } from "./types/Manifest.d";

async function verifySha256(
  filePath: string,
  expectedHex: string,
  onProgress?: (fraction: number) => void,
): Promise<void> {
  const hash = createHash("sha256");
  const total = (await fs.stat(filePath)).size;
  let read = 0;
  for await (const chunk of createReadStream(filePath)) {
    hash.update(chunk as Buffer);
    read += (chunk as Buffer).length;
    onProgress?.(total ? read / total : 1);
  }
  const actualHex = hash.digest("hex");
  if (actualHex !== expectedHex.toLowerCase()) {
    throw new Error(`SHA-256 mismatch: expected ${expectedHex}, got ${actualHex}`);
  }
}

if (import.meta.main) {
  const argv = await yargs(process.argv.slice(2))
    .scriptName("kmdo")
    .usage("$0 <cmd> [args]")
    .command("download", "Download Discord", (y) => {
      return y.option("channel", {
        alias: "c",
        type: "string",
        description: "The channel to download from (development, ...)",
        default: Channel.Development,
      });
    })
    .command("inspect <binary>", "Inspect the Phoenix ELF with Capstone", (y) => {
      return y
        .positional("binary", {
          type: "string",
          description: "Path to the Discord Phoenix ELF executable",
        })
        .option("max-control-flow", {
          type: "number",
          default: 2000,
          description: "Maximum call and jump instructions to include",
        })
        .option("output", {
          alias: "o",
          type: "string",
          description: "Write the discovery report to a JSON file",
        });
    })
    .help()
    .parse();

  if (argv._[0] === "download") {
    const manifest = {
      channel: argv.channel as Channel,
      architecture: Architecture.X64,
      platform: Platform.Linux,
    };

    console.log(
      `Downloading Discord for ${manifest.platform} (${manifest.architecture}) from ${manifest.channel} channel...`,
    );

    try {
      const downloadProgress = new ProgressBar("DOWNLOAD");
      const result = await downloadDiscord(manifest, undefined, (state) => {
        void downloadProgress.update({
          fraction: state.bytes / state.total,
          elapsedSeconds: state.elapsedSeconds,
          etaSeconds: state.etaSeconds,
          detail: `${(state.bytes / 1024 / 1024).toFixed(0)} / ${(state.total / 1024 / 1024).toFixed(0)} MiB`,
        });
      });
      const archivePath = path.resolve(result.filename);
      await pipeline(
        toNodeReadable(result.body),
        createWriteStream(`${archivePath}.${process.pid}.tmp`),
      );
      await fs.rename(`${archivePath}.${process.pid}.tmp`, archivePath);
      await downloadProgress.finish();
      console.log(`Downloaded Discord to ${archivePath}`);

      const verifyProgress = new ProgressBar("VERIFY");
      await verifySha256(archivePath, result.sha256, (fraction) => {
        void verifyProgress.update({ fraction, detail: "SHA-256" });
      });
      await verifyProgress.finish();

      const extractRoot = path.resolve(
        `discord-${manifest.platform}-${manifest.architecture}-${manifest.channel}`,
      );
      console.log(`Extracting to ${extractRoot}...`);

      const fileStream = createReadStream(archivePath);
      const brotliStream = createBrotliDecompress();
      const decompress = pipeline(fileStream, brotliStream);
      try {
        await unpackTarStream(brotliStream, extractRoot);
        await decompress;
      } catch (error) {
        fileStream.destroy(error as Error);
        brotliStream.destroy(error as Error);
        await decompress.catch(() => {});
        throw error;
      }
      console.log(`Extracted Discord to ${extractRoot}`);
    } catch (error) {
      console.error("Error downloading Discord:", error);
      process.exitCode = 1;
    }
  }

  if (argv._[0] === "inspect") {
    try {
      const report = await inspectPhoenixBinary(path.resolve(String(argv.binary)), {
        maxControlFlow: Number(argv["max-control-flow"]),
      });
      const json = JSON.stringify(report, null, 2);
      if (argv.output) {
        const outputPath = path.resolve(String(argv.output));
        await fs.mkdir(path.dirname(outputPath), { recursive: true });
        await fs.writeFile(outputPath, json);
        console.log(`Wrote Phoenix discovery report to ${outputPath}`);
      } else {
        console.log(json);
      }
    } catch (error) {
      console.error("Error inspecting Phoenix binary:", error);
      process.exitCode = 1;
    }
  }
}
