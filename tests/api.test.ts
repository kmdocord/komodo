import { describe, expect, it } from "bun:test";
import { createRuntimeAPIRegistry } from "../integrations/APIs/index";
import { createCommandAPI } from "../integrations/APIs/CommandAPI/index";
import { HookUnavailableError, createExposeAPI, type HostBridge } from "../integrations/APIs/ExposeAPI/index";

interface MockState {
  hooks: Array<{ id: string; symbol: string; address: string; confidence: "unique" }>;
  calls: Array<{ id: string; args: readonly unknown[] }>;
  subscriptions: Map<string, Set<(...args: unknown[]) => void>>;
  responses: Map<string, (args: readonly unknown[]) => unknown>;
}

function createMockHost(ids: string[]) {
  const state: MockState = {
    hooks: ids.map((id) => ({ id, symbol: id, address: "0x1234", confidence: "unique" })),
    calls: [],
    subscriptions: new Map(),
    responses: new Map(),
  };
  const bridge: HostBridge = {
    hooks: () => state.hooks,
    invoke<T>(id: string, args: readonly unknown[]): T {
      state.calls.push({ id, args });
      const handler = state.responses.get(id);
      return (handler ? handler(args) : undefined) as T;
    },
    subscribe(id: string, listener: (...args: unknown[]) => void) {
      let listeners = state.subscriptions.get(id);
      if (!listeners) {
        listeners = new Set();
        state.subscriptions.set(id, listeners);
      }
      listeners.add(listener);
      return () => {
        listeners!.delete(listener);
      };
    },
  };
  const emit = (id: string, ...args: unknown[]) => {
    for (const listener of [...(state.subscriptions.get(id) ?? [])]) listener(...args);
  };
  return { state, bridge, emit };
}

const ALL_HOOKS = [
  "command.registry",
  "fs.read",
  "fs.write",
  "gateway.dispatch",
  "messaging.send",
  "net.request",
  "process.info",
  "rpc.dispatch",
  "stream.session",
  "ui.window-state",
  "user.current",
  "voice.session",
  "window.state",
  "window.controls",
];

describe("ExposeAPI", () => {
  it("rejects duplicate/unverified hooks and missing ids", () => {
    const { bridge } = createMockHost([]);
    bridge.hooks = () => [
      { id: "a", symbol: "a", address: "0x1", confidence: "unique" },
      { id: "a", symbol: "a2", address: "0x2", confidence: "unique" },
      { id: "b", symbol: "b", address: "not-hex", confidence: "unique" },
    ];
    const expose = createExposeAPI(bridge);
    expect(expose.hooks().map((h) => h.id)).toEqual(["a"]);
    expect(expose.has("a")).toBe(true);
    expect(expose.has("b")).toBe(false);
    expect(() => expose.invoke("b")).toThrow(HookUnavailableError);
    expect(() => expose.subscribe("b", () => {})).toThrow(HookUnavailableError);
  });
});

describe("runtime API registry", () => {
  it("exposes all 13 built-in APIs", () => {
    const { bridge } = createMockHost(ALL_HOOKS);
    expect([...createRuntimeAPIRegistry(bridge).keys()]).toEqual([
      "@crit/base/ExposeAPI",
      "@crit/CommandAPI",
      "@crit/base/FSAPI",
      "@crit/base/GatewayAPI",
      "@crit/MessagingAPI",
      "@crit/base/NetAPI",
      "@crit/base/ProcessAPI",
      "@crit/RPCAPI",
      "@crit/StreamAPI",
      "@crit/UIAPI",
      "@crit/UserAPI",
      "@crit/VoiceAPI",
      "@crit/base/WindowAPI",
    ]);
  });
});

describe("CommandAPI", () => {
  it("validates commands, dispatches async safely and cleans up", async () => {
    const { state, bridge, emit } = createMockHost(ALL_HOOKS);
    const errors: string[] = [];
    const api = createCommandAPI(createExposeAPI(bridge), {
      onError: (error) => errors.push(String(error)),
    });
    expect(() => api.register({ name: "", description: "x", execute: () => {} })).toThrow();
    expect(() => api.register({ name: "x", description: "x", execute: 1 as any })).toThrow();

    let calls = 0;
    const dispose = api.register({
      name: "ping",
      description: "ping",
      execute: async () => {
        calls++;
        throw new Error("boom");
      },
    });
    emit("command.registry", "invoke", "ping", { userId: "u1" }, ["a"]);
    await Bun.sleep(0);
    expect(calls).toBe(1);
    expect(state.calls.some((c) => c.args[0] === "register")).toBe(true);
    expect(state.subscriptions.get("command.registry")?.size).toBe(1);

    const disposeAgain = api.register({
      name: "pong",
      description: "pong",
      execute: () => "pong",
    });
    emit("command.registry", "invoke", "pong", { userId: "u1" }, []);
    dispose();
    dispose();
    expect(state.subscriptions.get("command.registry")?.size).toBe(1);
    disposeAgain();
    expect(state.subscriptions.get("command.registry")?.size).toBe(0);
    expect(state.calls.filter((c) => c.args[0] === "unregister")).toHaveLength(2);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain("boom");
  });
});

describe("GatewayAPI / MessagingAPI / RPCAPI shared subscriptions", () => {
  it("ref-counts subscriptions and ignores malformed events", () => {
    const { state, bridge, emit } = createMockHost(ALL_HOOKS);
    const apis = createRuntimeAPIRegistry(bridge);
    const gateway = apis.get("@crit/base/GatewayAPI") as any;
    const messaging = apis.get("@crit/MessagingAPI") as any;
    const rpc = apis.get("@crit/RPCAPI") as any;

    const seen: string[] = [];
    const off1 = gateway.on("READY", (e: any) => seen.push(e.payload.name));
    const off2 = gateway.on("READY", (e: any) => seen.push(e.payload.name));
    emit("gateway.dispatch", { name: "READY", payload: { name: "ok" } });
    emit("gateway.dispatch", { bad: true });
    expect(seen).toEqual(["ok", "ok"]);
    expect(state.subscriptions.get("gateway.dispatch")?.size).toBe(1);
    off1();
    off1();
    expect(state.subscriptions.get("gateway.dispatch")?.size).toBe(1);
    off2();
    expect(state.subscriptions.get("gateway.dispatch")?.size).toBe(0);

    const messages: string[] = [];
    messaging.onMessage((m: any) => messages.push(m.content));
    messaging.onMessage((m: any) => messages.push(m.content));
    emit("messaging.send", { id: "1", channelId: "c", authorId: "a", content: "hi", timestamp: 1 });
    expect(messages).toEqual(["hi", "hi"]);

    const rpcSeen: unknown[] = [];
    rpc.on("method", (p: unknown) => rpcSeen.push(p));
    emit("rpc.dispatch", "other", 1);
    emit("rpc.dispatch", "method", { ok: true });
    expect(rpcSeen).toEqual([{ ok: true }]);
  });
});

describe("API input/output validation", () => {
  it("validates payloads and normalizes host results", async () => {
    const { state, bridge } = createMockHost(ALL_HOOKS);
    const apis = createRuntimeAPIRegistry(bridge);
    state.responses.set("fs.read", () => [1, 2, 3]);
    state.responses.set("fs.write", () => undefined);
    state.responses.set("messaging.send", (args) =>
      args[0] === "get"
        ? { id: "m1", channelId: "c1", authorId: "u1", content: "body", timestamp: 42 }
        : { id: "m2", channelId: "c1", authorId: "u1", content: "sent", timestamp: 43 },
    );
    state.responses.set("net.request", () => ({ status: 200, headers: { "x": "1" }, body: [65] }));
    state.responses.set("process.info", (args) => (args[0] === "pid" ? 1234 : "Linux"));
    state.responses.set("gateway.dispatch", () => "connected");
    state.responses.set("stream.session", () => "live");
    state.responses.set("ui.window-state", (args) =>
      args[0] === "theme" ? { dark: "#000" } : undefined,
    );
    state.responses.set("user.current", (args) =>
      args[0] === "get" ? { id: "u2", username: "bob" } : { id: "u1", username: "alice" },
    );
    state.responses.set("voice.session", () => ({ muted: false, deafened: false }));
    state.responses.set("window.state", () => ({ focused: true, maximized: false }));

    const fs = apis.get("@crit/base/FSAPI") as any;
    const messaging = apis.get("@crit/MessagingAPI") as any;
    const net = apis.get("@crit/base/NetAPI") as any;
    const process = apis.get("@crit/base/ProcessAPI") as any;
    const gateway = apis.get("@crit/base/GatewayAPI") as any;
    const stream = apis.get("@crit/StreamAPI") as any;
    const ui = apis.get("@crit/UIAPI") as any;
    const user = apis.get("@crit/UserAPI") as any;
    const voice = apis.get("@crit/VoiceAPI") as any;
    const window = apis.get("@crit/base/WindowAPI") as any;

    expect(await fs.read("/a")).toEqual(new Uint8Array([1, 2, 3]));
    await expect(fs.read("")).rejects.toThrow();
    await expect(fs.write("/a", "bad")).rejects.toThrow();
    await fs.write("/a", new Uint8Array([9]));
    expect((await messaging.send("c1", "hello")).content).toBe("sent");
    await expect(messaging.send("", "hello")).rejects.toThrow();
    expect((await messaging.get("m1"))?.id).toBe("m1");

    expect((await net.request({ url: "https://discord.com" })).body).toEqual(new Uint8Array([65]));
    await expect(net.request({ url: "file:///etc/passwd" })).rejects.toThrow();
    expect((await net.get("https://discord.com")).status).toBe(200);
    expect((await net.post("https://discord.com", "x")).status).toBe(200);

    expect(process.pid()).toBe(1234);
    expect(process.platform()).toBe("Linux");
    expect(gateway.state()).toBe("connected");
    expect(stream.state()).toBe("live");
    await stream.start({ quality: "high" });
    await expect(stream.start({ quality: 1 })).rejects.toThrow();
    await stream.stop();

    ui.notify("title", "body");
    expect(() => ui.notify(null, "body")).toThrow();
    const closePanel = ui.openPanel("p1", { a: 1 });
    expect(() => ui.openPanel("p1", 2)).toThrow();
    closePanel();
    closePanel();
    expect(ui.theme()).toEqual({ dark: "#000" });

    expect(user.current()?.username).toBe("alice");
    expect((await user.get("u2"))?.username).toBe("bob");
    expect(voice.state().muted).toBe(false);
    await voice.join("c1");
    await voice.setMuted(true);
    await expect(voice.setMuted("yes")).rejects.toThrow();
    await voice.leave();
    expect(window.state().focused).toBe(true);
    window.minimize();
    window.maximize();
    window.restore();
  });
});
