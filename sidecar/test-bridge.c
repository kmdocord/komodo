#include "bridge.h"
#include "sha256.h"

#include "quickjs-libc.h"
#include "quickjs.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int64_t (*TargetFn)(int64_t, int64_t);

static uint32_t g_handler_calls = 0;
static TargetFn g_target = NULL;
static KomodoBridge *g_bridge = NULL;

static KomodoStatus bridge_handler(uint32_t hook_id, const char *hook_id_text,
                                   KomodoSlice payload,
                                   KomodoMutableSlice *response, void *opaque) {
  (void)opaque;
  assert(hook_id == 0x12345678u);
  assert(strcmp(hook_id_text, "test.add") == 0);
  long long left = 0;
  long long right = 0;
  assert(sscanf((const char *)payload.data, "[%lld, %lld]", &left, &right) ==
         2);
  TargetFn original = komodo_hooks_original(hook_id);
  assert(original != NULL);
  int64_t result = original((int64_t)left, (int64_t)right);
  int written = snprintf((char *)response->data, response->capacity,
                         "{\"value\":%lld}", (long long)result);
  assert(written > 0 && (size_t)written < response->capacity);
  response->length = (size_t)written;
  g_handler_calls++;
  return KOMODO_OK;
}

static KomodoStatus native_hook_handler(uint32_t hook_id, KomodoSlice payload,
                                        KomodoMutableSlice *response) {
  return bridge_handler(hook_id, "test.add", payload, response, NULL);
}

static JSValue js_emit(JSContext *ctx, JSValueConst this_val, int argc,
                       JSValueConst *argv) {
  (void)this_val;
  if (argc < 1)
    return JS_ThrowTypeError(ctx, "emit expects a payload");
  const char *text = JS_ToCString(ctx, argv[0]);
  if (!text)
    return JS_EXCEPTION;
  KomodoStatus status = komodo_hooks_emit(
      0x12345678u, (KomodoSlice){(const uint8_t *)text, strlen(text)});
  JS_FreeCString(ctx, text);
  if (status != KOMODO_OK)
    return JS_ThrowInternalError(ctx, "emit failed");
  return JS_UNDEFINED;
}

static JSValue js_call_target(JSContext *ctx, JSValueConst this_val, int argc,
                              JSValueConst *argv) {
  (void)this_val;
  (void)argc;
  (void)argv;
  if (!g_target)
    return JS_ThrowInternalError(ctx, "test target is unavailable");
  return JS_NewInt64(ctx, g_target(8, 9));
}

static JSValue js_pump_bridge(JSContext *ctx, JSValueConst this_val, int argc,
                              JSValueConst *argv) {
  (void)this_val;
  (void)argc;
  (void)argv;
  size_t delivered = 0;
  KomodoStatus status = komodo_bridge_pump(g_bridge, 64, &delivered);
  if (status != KOMODO_OK)
    return JS_ThrowInternalError(ctx, "bridge event pump failed");
  return JS_NewInt32(ctx, (int32_t)delivered);
}

int main(void) {
  size_t granularity = (size_t)sysconf(_SC_PAGESIZE);
  uint8_t *region =
      mmap(NULL, granularity * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert(region != MAP_FAILED);
  uint8_t *code = region;
  uintptr_t target = (uintptr_t)code;
  g_target = (TargetFn)target;
  /* mov rax, rdi; add rax, rsi; add rax, 1000; nop; ret */
  uint8_t bytes[15] = {0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0x48,
                       0x05, 0xe8, 0x03, 0x00, 0x00, 0x90, 0xc3};
  memcpy(code, bytes, sizeof(bytes) - 1);
  TargetFn fn = (TargetFn)target;
  assert(fn(3, 4) == 1007);

  uint8_t profile[32];
  uint8_t binary_hash[32];
  for (unsigned i = 0; i < 32; i++) {
    profile[i] = (uint8_t)(0xabu + i);
    binary_hash[i] = (uint8_t)(0xcdu + i);
  }
  assert(komodo_hooks_set_profile(profile) == KOMODO_OK);
  assert(komodo_hooks_register(
             0x12345678u, "test.add", "TestAPI", "synthetic-add", "test_add",
             "{\"kind\":\"detour\",\"convention\":\"sysv64\"}", target,
             native_hook_handler) == KOMODO_OK);
  uint8_t stolen[14];
  memcpy(stolen, bytes, sizeof(stolen));
  KomodoTrampolineSpecV1 spec = {
      .hook_id = 0x12345678u,
      .hook_address = target,
      .stolen_length = sizeof(stolen),
      .stolen_bytes = stolen,
      .trampoline_length = sizeof(stolen),
      .trampoline_bytes = stolen,
      .relocation_count = 0,
      .relocations = NULL,
  };
  KomodoBridgeBinding binding = {
      .id = "test.add",
      .api = "TestAPI",
      .label = "synthetic-add",
      .binary_symbol = "test_add",
      .abi_json = "{\"kind\":\"detour\",\"convention\":\"sysv64\"}",
      .hook_id = 0x12345678u,
      .address = target,
  };
  KomodoBridgeConfig config = {
      .profile_sha256 = profile,
      .bindings_binary_sha256 = binary_hash,
      .running_binary_sha256 = binary_hash,
      .bindings = &binding,
      .binding_count = 1,
      .hook_handler = bridge_handler,
  };
  KomodoBridge *bridge = NULL;
  assert(komodo_bridge_create(&config, &bridge) == KOMODO_OK);
  g_bridge = bridge;
  assert(komodo_hooks_install(&spec, 1) == KOMODO_OK);
  assert(fn(3, 4) == 1007);
  assert(fn(10, 20) == 1030);

  JSRuntime *rt = JS_NewRuntime();
  assert(rt != NULL);
  JSContext *ctx = JS_NewContext(rt);
  assert(ctx != NULL);
  js_std_init_handlers(rt);
  js_init_module_std(ctx, "qjs:std");
  assert(komodo_qjs_attach(ctx, komodo_bridge_host(bridge)) == KOMODO_OK);

  JSValue global = JS_GetGlobalObject(ctx);
  JS_DefinePropertyValueStr(ctx, global, "__kmdoEmit",
                            JS_NewCFunction(ctx, js_emit, "emit", 1),
                            JS_PROP_C_W_E);
  JS_DefinePropertyValueStr(
      ctx, global, "__kmdoCall",
      JS_NewCFunction(ctx, js_call_target, "callTarget", 0), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr(
      ctx, global, "__kmdoPumpBridge",
      JS_NewCFunction(ctx, js_pump_bridge, "pumpBridge", 0), JS_PROP_C_W_E);
  const char *script =
      "const hooks = globalThis.__kmdoAdapter.hooks();\n"
      "if (hooks.length !== 1 || hooks[0].id !== 'test.add' || "
      "hooks[0].confidence !== 'unique') "
      "throw new Error('binding list mismatch');\n"
      "const value = globalThis.__kmdoAdapter.invoke('test.add', [3, 4]);\n"
      "if (value.value !== 1007) throw new Error('hook invoke returned ' + "
      "value.value);\n"
      "let received = null;\n"
      "const stop = globalThis.__kmdoAdapter.subscribe('test.add', (payload) "
      "=> { received = "
      "payload; });\n"
      "globalThis.__kmdoEmit('{\"fired\":true}');\n"
      "if (!received || received.fired !== true) throw new Error('event not "
      "delivered');\n"
      "if (globalThis.__kmdoCall() !== 1017) throw new Error('detoured call "
      "result changed');\n"
      "globalThis.__kmdoPumpBridge();\n"
      "if (!received || received.registers.rdi !== '0x8' || "
      "received.registers.rsi !== '0x9') throw new Error('native detour event "
      "missing');\n"
      "stop();\n"
      "if (!delete globalThis.__kmdoAdapter) throw new Error('adapter not "
      "sealable');\n";
  JSValue evaluated = JS_Eval(ctx, script, strlen(script), "<test-bridge>",
                              JS_EVAL_TYPE_GLOBAL);
  if (JS_IsException(evaluated))
    js_std_dump_error(ctx);
  assert(!JS_IsException(evaluated));
  JS_FreeValue(ctx, evaluated);
  JS_FreeValue(ctx, global);

  assert(g_handler_calls == 1);
  komodo_qjs_detach(ctx);
  komodo_bridge_destroy(bridge);
  js_std_free_handlers(rt);
  JS_FreeContext(ctx);
  JS_FreeRuntime(rt);

  assert(komodo_hooks_v1()->call(0x12345678u,
                                 (KomodoSlice){(const uint8_t *)"[3,4]", 5},
                                 &(KomodoMutableSlice){0}) == KOMODO_NOT_READY);
  assert(memcmp(code, bytes, sizeof(stolen)) == 0);
  assert(fn(3, 4) == 1007);
  munmap(region, granularity * 2);
  puts("bridge.c: detour -> native bridge -> QuickJS invoke/event -> "
       "trampoline OK");
  return 0;
}
