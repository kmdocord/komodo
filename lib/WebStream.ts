import { Readable } from "node:stream";

async function* chunksFromWebStream(
  stream: ReadableStream<Uint8Array>,
): AsyncGenerator<Uint8Array> {
  const reader = stream.getReader();
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) return;
      yield chunk.value;
    }
  } finally {
    reader.releaseLock();
  }
}

export function toNodeReadable(stream: ReadableStream<Uint8Array>): Readable {
  return Readable.from(chunksFromWebStream(stream));
}
