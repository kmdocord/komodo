import type { Message } from "./MessagingAPI/types";
import type { User } from "./UserAPI/types";
import type { GatewayEvent } from "./GatewayAPI/types";
import type { VoiceState } from "./VoiceAPI/types";
import type { NetResponse } from "./NetAPI/types";

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function requireString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new TypeError(`${field} must be a string`);
  return value;
}

export function requireNonEmptyString(value: unknown, field: string): string {
  const text = requireString(value, field);
  if (!text.trim()) throw new TypeError(`${field} must be a non-empty string`);
  return text;
}

export function requireUint8Array(value: unknown, field: string): Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${field} must be a Uint8Array`);
  return value;
}

export function requireBoolean(value: unknown, field: string): boolean {
  if (typeof value !== "boolean") throw new TypeError(`${field} must be a boolean`);
  return value;
}

export function requireFiniteNumber(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new TypeError(`${field} must be a finite number`);
  }
  return value;
}

export function asStringMap(value: unknown): Record<string, string> | undefined {
  if (!isRecord(value)) return undefined;
  const result = Object.create(null) as Record<string, string>;
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== "string") return undefined;
    result[key] = entry;
  }
  return result;
}

export function asBytes(value: unknown): Uint8Array | undefined {
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (
    Array.isArray(value) &&
    value.every((item) => typeof item === "number" && item >= 0 && item <= 255)
  ) {
    return Uint8Array.from(value as number[]);
  }
  return undefined;
}

export function asMessage(value: unknown): Message | undefined {
  if (!isRecord(value)) return undefined;
  if (
    typeof value.id !== "string" ||
    typeof value.channelId !== "string" ||
    typeof value.authorId !== "string" ||
    typeof value.content !== "string" ||
    typeof value.timestamp !== "number" ||
    !Number.isFinite(value.timestamp)
  ) {
    return undefined;
  }
  return {
    id: value.id,
    channelId: value.channelId,
    authorId: value.authorId,
    content: value.content,
    timestamp: value.timestamp,
  };
}

export function asUser(value: unknown): User | undefined {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.username !== "string") {
    return undefined;
  }
  const user: User = { id: value.id, username: value.username };
  if (typeof value.globalName === "string") user.globalName = value.globalName;
  if (typeof value.avatarUrl === "string") user.avatarUrl = value.avatarUrl;
  return user;
}

export function asGatewayEvent<T = unknown>(value: unknown): GatewayEvent<T> | undefined {
  if (!isRecord(value) || typeof value.name !== "string") return undefined;
  const event: GatewayEvent<T> = { name: value.name, payload: value.payload as T };
  if (typeof value.sequence === "number" && Number.isFinite(value.sequence)) {
    event.sequence = value.sequence;
  }
  return event;
}

export function asVoiceState(value: unknown): VoiceState | undefined {
  if (!isRecord(value) || typeof value.muted !== "boolean" || typeof value.deafened !== "boolean") {
    return undefined;
  }
  const state: VoiceState = { muted: value.muted, deafened: value.deafened };
  if (typeof value.channelId === "string") state.channelId = value.channelId;
  return state;
}

export function asWindowState(
  value: unknown,
): { focused: boolean; maximized: boolean } | undefined {
  if (
    !isRecord(value) ||
    typeof value.focused !== "boolean" ||
    typeof value.maximized !== "boolean"
  ) {
    return undefined;
  }
  return { focused: value.focused, maximized: value.maximized };
}

export function asNetResponse(value: unknown): NetResponse | undefined {
  if (!isRecord(value)) return undefined;
  const status = value.status;
  const headers = asStringMap(value.headers);
  const body = asBytes(value.body);
  if (typeof status !== "number" || !Number.isFinite(status) || !headers || !body) return undefined;
  return { status, headers, body };
}

export function createSharedSubscription(
  subscribe: (listener: (...args: unknown[]) => void) => () => void,
): (listener: (...args: unknown[]) => void) => () => void {
  const listeners = new Map<(...args: unknown[]) => void, number>();
  let unsubscribe: (() => void) | undefined;
  const dispatch = (...args: unknown[]) => {
    for (const listener of [...listeners.keys()]) {
      try {
        void Promise.resolve(listener(...args)).catch((error: unknown) => {
          console.log("Phoenix API event listener failed", error);
        });
      } catch (error) {
        console.log("Phoenix API event listener failed", error);
      }
    }
  };
  return (listener) => {
    if (typeof listener !== "function") throw new TypeError("listener must be a function");
    const count = listeners.get(listener) ?? 0;
    listeners.set(listener, count + 1);
    if (!unsubscribe) {
      try {
        unsubscribe = subscribe(dispatch);
      } catch (error) {
        listeners.delete(listener);
        throw error;
      }
    }
    let disposed = false;
    return () => {
      if (disposed) return;
      disposed = true;
      const current = listeners.get(listener) ?? 0;
      if (current > 1) listeners.set(listener, current - 1);
      else listeners.delete(listener);
      if (!listeners.size) {
        const cleanup = unsubscribe;
        unsubscribe = undefined;
        cleanup?.();
      }
    };
  };
}
