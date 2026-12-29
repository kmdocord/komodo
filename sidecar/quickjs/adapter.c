#include "quickjs.h"
#include "hooks.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KOMODO_RESPONSE_CAPACITY (1024u * 1024u)
#define KOMODO_RESPONSE_POOL_SLOTS 1u

typedef struct KomodoAdapterState KomodoAdapterState;
typedef struct KomodoSubscription KomodoSubscription;

struct KomodoSubscription {
  KomodoAdapterState *state;
  uint64_t token;
  JSValue callback;
  int is_ipc;
  KomodoSubscription *next;
};

struct KomodoAdapterState {
  JSContext *ctx;
  const KomodoSidecarHostV1 *host;
  KomodoSubscription *subscriptions;
  uint8_t *response_pool[KOMODO_RESPONSE_POOL_SLOTS];
  unsigned response_depth;
};

typedef struct KomodoResponseLease {
  uint8_t *data;
  unsigned slot;
  int temporary;
} KomodoResponseLease;

static int acquire_response(KomodoAdapterState *state, KomodoResponseLease *lease) {
  unsigned slot = state->response_depth++;
  lease->slot = slot;
  lease->temporary = slot >= KOMODO_RESPONSE_POOL_SLOTS;
  if (lease->temporary) {
    lease->data = malloc(KOMODO_RESPONSE_CAPACITY);
  } else {
    if (!state->response_pool[slot]) state->response_pool[slot] = malloc(KOMODO_RESPONSE_CAPACITY);
    lease->data = state->response_pool[slot];
  }
  if (!lease->data) {
    state->response_depth--;
    return 0;
  }
  return 1;
}

static void release_response(KomodoAdapterState *state, KomodoResponseLease *lease) {
  if (lease->temporary) free(lease->data);
  if (state->response_depth) state->response_depth--;
}

static JSValue throw_status(JSContext *ctx, const char *operation, KomodoStatus status) {
  const char *reason = "native host failure";
  switch (status) {
  case KOMODO_NOT_READY: reason = "Phoenix hook is unresolved"; break;
  case KOMODO_DENIED: reason = "host denied this operation"; break;
  case KOMODO_NOT_FOUND: reason = "hook or IPC route was not found"; break;
  case KOMODO_BAD_ARGUMENT: reason = "host rejected the arguments"; break;
  case KOMODO_INTERNAL_ERROR: reason = "native host returned an internal error"; break;
  case KOMODO_OK: return JS_UNDEFINED;
  }
  return JS_ThrowTypeError(ctx, "%s: %s", operation, reason);
}

static KomodoAdapterState *state_for(JSContext *ctx) {
  KomodoAdapterState *state = JS_GetContextOpaque(ctx);
  if (!state || !state->host)
    JS_ThrowInternalError(ctx, "Komodo native adapter is not attached");
  return state;
}

static const KomodoHookBindingV1 *find_binding(KomodoAdapterState *state,
                                                const char *id) {
  const KomodoSidecarHostV1 *host = state->host;
  if (!host->hooks) return NULL;
  for (size_t i = 0; i < host->binding_count; i++) {
    const KomodoHookBindingV1 *binding = &host->bindings[i];
    if (binding->id && strcmp(binding->id, id) == 0 &&
        binding->confidence == KOMODO_HOOK_CONFIDENCE_UNIQUE &&
        binding->address != 0)
      return binding;
  }
  return NULL;
}

static JSValue stringify(JSContext *ctx, JSValueConst value,
                         const char **text, size_t *length) {
  JSValue encoded = JS_JSONStringify(ctx, value, JS_UNDEFINED, JS_UNDEFINED);
  if (JS_IsException(encoded)) return encoded;
  if (JS_IsUndefined(encoded)) {
    JS_FreeValue(ctx, encoded);
    return JS_ThrowTypeError(ctx, "Komodo bridge payload must be JSON serializable");
  }
  *text = JS_ToCStringLen(ctx, length, encoded);
  if (!*text) {
    JS_FreeValue(ctx, encoded);
    return JS_EXCEPTION;
  }
  JS_FreeValue(ctx, encoded);
  return JS_UNDEFINED;
}

static JSValue parse_json(JSContext *ctx, const uint8_t *data, size_t length) {
  if (!length) return JS_UNDEFINED;
  char *copy = malloc(length + 1);
  if (!copy) return JS_ThrowOutOfMemory(ctx);
  memcpy(copy, data, length);
  copy[length] = '\0';
  JSValue value = JS_ParseJSON(ctx, copy, length, "<komodo-host>");
  free(copy);
  return value;
}

static JSValue adapter_hooks(JSContext *ctx, JSValueConst this_val, int argc,
                             JSValueConst *argv) {
  (void)this_val;
  (void)argc;
  (void)argv;
  KomodoAdapterState *state = state_for(ctx);
  if (!state) return JS_EXCEPTION;
  JSValue list = JS_NewArray(ctx);
  if (JS_IsException(list)) return list;
  uint32_t output_index = 0;
  if (!state->host->hooks) return list;
  for (size_t i = 0; i < state->host->binding_count; i++) {
    const KomodoHookBindingV1 *binding = &state->host->bindings[i];
    if (!binding->id || !binding->api || !binding->label || !binding->address ||
        binding->confidence != KOMODO_HOOK_CONFIDENCE_UNIQUE)
      continue;
    JSValue item = JS_NewObject(ctx);
    char address[2 + sizeof(uintptr_t) * 2 + 1];
    snprintf(address, sizeof(address), "0x%" PRIxPTR, binding->address);
    JS_DefinePropertyValueStr(ctx, item, "id", JS_NewString(ctx, binding->id), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, item, "api", JS_NewString(ctx, binding->api), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, item, "label", JS_NewString(ctx, binding->label), JS_PROP_C_W_E);
    if (binding->binary_symbol)
      JS_DefinePropertyValueStr(ctx, item, "binarySymbol", JS_NewString(ctx, binding->binary_symbol), JS_PROP_C_W_E);
    if (binding->abi_json)
      JS_DefinePropertyValueStr(ctx, item, "abi", JS_NewString(ctx, binding->abi_json), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, item, "address", JS_NewString(ctx, address), JS_PROP_C_W_E);
    JS_DefinePropertyValueStr(ctx, item, "confidence", JS_NewString(ctx, "unique"), JS_PROP_C_W_E);
    JS_DefinePropertyValueUint32(ctx, list, output_index++, item, JS_PROP_C_W_E);
  }
  return list;
}

static JSValue adapter_invoke(JSContext *ctx, JSValueConst this_val, int argc,
                              JSValueConst *argv) {
  (void)this_val;
  if (argc < 2) return JS_ThrowTypeError(ctx, "invoke expects a hook id and arguments");
  KomodoAdapterState *state = state_for(ctx);
  if (!state) return JS_EXCEPTION;
  const char *id = JS_ToCString(ctx, argv[0]);
  if (!id) return JS_EXCEPTION;
  const KomodoHookBindingV1 *binding = find_binding(state, id);
  if (!binding) {
    JSValue error = JS_ThrowReferenceError(ctx, "Phoenix hook is not uniquely resolved: %s", id);
    JS_FreeCString(ctx, id);
    return error;
  }
  if (!state->host->hooks || !state->host->hooks->call) {
    JS_FreeCString(ctx, id);
    return JS_ThrowInternalError(ctx, "Phoenix call transport is not attached");
  }
  const char *payload_text = NULL;
  size_t payload_length = 0;
  JSValue encoded = stringify(ctx, argv[1], &payload_text, &payload_length);
  if (JS_IsException(encoded)) {
    JS_FreeCString(ctx, id);
    return encoded;
  }
  KomodoSlice payload = {(const uint8_t *)payload_text, payload_length};
  KomodoResponseLease lease = {0};
  if (!acquire_response(state, &lease)) {
    JS_FreeCString(ctx, payload_text);
    JS_FreeCString(ctx, id);
    return JS_ThrowOutOfMemory(ctx);
  }
  KomodoMutableSlice result = {lease.data, KOMODO_RESPONSE_CAPACITY, 0};
  KomodoStatus status = state->host->hooks->call(binding->hook_id, payload, &result);
  JS_FreeCString(ctx, payload_text);
  JS_FreeCString(ctx, id);
  if (status != KOMODO_OK) {
    release_response(state, &lease);
    return throw_status(ctx, "Phoenix hook call", status);
  }
  if (result.data != lease.data || result.length > result.capacity) {
    release_response(state, &lease);
    return JS_ThrowInternalError(ctx, "Phoenix host returned an invalid result buffer");
  }
  if (result.length == 0) {
    release_response(state, &lease);
    return JS_UNDEFINED;
  }
  JSValue value = parse_json(ctx, lease.data, result.length);
  release_response(state, &lease);
  return value;
}

static JSValue adapter_send(JSContext *ctx, JSValueConst this_val, int argc,
                            JSValueConst *argv) {
  (void)this_val;
  if (argc < 2) return JS_ThrowTypeError(ctx, "send expects an event name and payload");
  KomodoAdapterState *state = state_for(ctx);
  if (!state) return JS_EXCEPTION;
  if (!state->host->ipc || !state->host->ipc->send)
    return JS_ThrowInternalError(ctx, "Komodo IPC transport is not attached");
  const char *name = JS_ToCString(ctx, argv[0]);
  if (!name) return JS_EXCEPTION;
  const char *payload_text = NULL;
  size_t payload_length = 0;
  JSValue encoded = stringify(ctx, argv[1], &payload_text, &payload_length);
  if (JS_IsException(encoded)) {
    JS_FreeCString(ctx, name);
    return encoded;
  }
  KomodoSlice payload = {(const uint8_t *)payload_text, payload_length};
  KomodoResponseLease lease = {0};
  if (!acquire_response(state, &lease)) {
    JS_FreeCString(ctx, payload_text);
    JS_FreeCString(ctx, name);
    return JS_ThrowOutOfMemory(ctx);
  }
  KomodoMutableSlice result = {lease.data, KOMODO_RESPONSE_CAPACITY, 0};
  KomodoStatus status = state->host->ipc->send(name, payload, &result);
  JS_FreeCString(ctx, payload_text);
  JS_FreeCString(ctx, name);
  if (status != KOMODO_OK) {
    release_response(state, &lease);
    return throw_status(ctx, "Komodo IPC send", status);
  }
  if (result.data != lease.data || result.length > result.capacity) {
    release_response(state, &lease);
    return JS_ThrowInternalError(ctx, "Komodo IPC returned an invalid response buffer");
  }
  if (result.length == 0) {
    release_response(state, &lease);
    return JS_UNDEFINED;
  }
  JSValue value = parse_json(ctx, lease.data, result.length);
  release_response(state, &lease);
  return value;
}

static void event_callback(uint32_t event_id, KomodoSlice payload, void *opaque) {
  (void)event_id;
  KomodoSubscription *subscription = opaque;
  if (!subscription || !subscription->state || !subscription->state->ctx) return;
  if (payload.length && !payload.data) return;
  JSContext *ctx = subscription->state->ctx;
  JSValue value = parse_json(ctx, payload.data, payload.length);
  if (JS_IsException(value)) return;
  JSValue *args = NULL;
  int argc = 1;
  if (JS_IsArray(value)) {
    int64_t length = 0;
    if (JS_GetLength(ctx, value, &length) == 0 && length > 0 && length <= 16) {
      args = calloc((size_t)length, sizeof(*args));
      if (args) {
        argc = (int)length;
        for (int i = 0; i < argc; i++) args[i] = JS_GetPropertyUint32(ctx, value, (uint32_t)i);
      }
    }
  }
  JSValue result = JS_Call(ctx, subscription->callback, JS_UNDEFINED, argc, args ? args : &value);
  JS_FreeValue(ctx, result);
  if (args) {
    for (int i = 0; i < argc; i++) JS_FreeValue(ctx, args[i]);
    free(args);
  }
  JS_FreeValue(ctx, value);
}

static void remove_subscription(KomodoAdapterState *state,
                                KomodoSubscription *subscription) {
  KomodoSubscription **cursor = &state->subscriptions;
  while (*cursor && *cursor != subscription) cursor = &(*cursor)->next;
  if (*cursor) *cursor = subscription->next;
  JS_FreeValue(state->ctx, subscription->callback);
  free(subscription);
}

static JSValue unsubscribe_call(JSContext *ctx, JSValueConst this_val, int argc,
                                JSValueConst *argv, int magic,
                                JSValueConst *function_data) {
  (void)this_val;
  (void)argc;
  (void)argv;
  (void)magic;
  KomodoAdapterState *state = state_for(ctx);
  if (!state) return JS_EXCEPTION;
  uint64_t token = 0;
  if (JS_ToBigUint64(ctx, &token, function_data[0]) < 0) return JS_EXCEPTION;
  KomodoSubscription *subscription = state->subscriptions;
  while (subscription && subscription->token != token) subscription = subscription->next;
  if (!subscription) return JS_UNDEFINED;
  const KomodoSidecarHostV1 *host = state->host;
  KomodoStatus status = KOMODO_NOT_READY;
  if (subscription->is_ipc) {
    if (host->ipc && host->ipc->unsubscribe) status = host->ipc->unsubscribe(token);
  } else if (host->hooks && host->hooks->unsubscribe) {
    status = host->hooks->unsubscribe(token);
  }
  remove_subscription(state, subscription);
  if (status != KOMODO_OK && status != KOMODO_NOT_FOUND)
    return throw_status(ctx, "Komodo unsubscribe", status);
  return JS_UNDEFINED;
}

static JSValue subscribe_common(JSContext *ctx, int argc, JSValueConst *argv,
                                int is_ipc) {
  if (argc < 2 || !JS_IsFunction(ctx, argv[1]))
    return JS_ThrowTypeError(ctx, "subscribe expects a name and function");
  KomodoAdapterState *state = state_for(ctx);
  if (!state) return JS_EXCEPTION;
  const char *name = JS_ToCString(ctx, argv[0]);
  if (!name) return JS_EXCEPTION;
  KomodoSubscription *subscription = calloc(1, sizeof(*subscription));
  if (!subscription) {
    JS_FreeCString(ctx, name);
    return JS_ThrowOutOfMemory(ctx);
  }
  subscription->state = state;
  subscription->callback = JS_DupValue(ctx, argv[1]);
  subscription->is_ipc = is_ipc;
  KomodoStatus status;
  if (is_ipc) {
    if (!state->host->ipc || !state->host->ipc->subscribe) {
      remove_subscription(state, subscription);
      JS_FreeCString(ctx, name);
      return JS_ThrowInternalError(ctx, "Komodo IPC transport is not attached");
    }
    status = state->host->ipc->subscribe(name, event_callback, subscription, &subscription->token);
  } else {
    const KomodoHookBindingV1 *binding = find_binding(state, name);
    if (!binding || !state->host->hooks || !state->host->hooks->subscribe) {
      remove_subscription(state, subscription);
      JS_FreeCString(ctx, name);
      return JS_ThrowReferenceError(ctx, "Phoenix hook is not uniquely resolved: %s", name);
    }
    status = state->host->hooks->subscribe(binding->hook_id, event_callback, subscription,
                                           &subscription->token);
  }
  JS_FreeCString(ctx, name);
  if (status != KOMODO_OK) {
    remove_subscription(state, subscription);
    return throw_status(ctx, "Komodo subscribe", status);
  }
  subscription->next = state->subscriptions;
  state->subscriptions = subscription;
  JSValue token = JS_NewBigUint64(ctx, subscription->token);
  JSValue unsubscribe = JS_NewCFunctionData(ctx, unsubscribe_call, 0, 0, 1, &token);
  JS_FreeValue(ctx, token);
  return unsubscribe;
}

static JSValue adapter_subscribe(JSContext *ctx, JSValueConst this_val, int argc,
                                 JSValueConst *argv) {
  (void)this_val;
  return subscribe_common(ctx, argc, argv, 0);
}

static JSValue adapter_on(JSContext *ctx, JSValueConst this_val, int argc,
                          JSValueConst *argv) {
  (void)this_val;
  return subscribe_common(ctx, argc, argv, 1);
}

KomodoStatus komodo_qjs_attach(JSContext *ctx, const KomodoSidecarHostV1 *host) {
  if (!ctx || !host || host->abi_version != KOMODO_HOOKS_ABI_VERSION ||
      host->struct_size < sizeof(*host) || (host->binding_count && !host->bindings))
    return KOMODO_BAD_ARGUMENT;
  if (host->binding_count) {
    int has_running_hash = 0;
    int has_bindings_hash = 0;
    for (size_t i = 0; i < 32; i++) {
      has_running_hash |= host->running_binary_sha256[i] != 0;
      has_bindings_hash |= host->bindings_binary_sha256[i] != 0;
    }
    if (!has_running_hash || !has_bindings_hash ||
        memcmp(host->running_binary_sha256, host->bindings_binary_sha256, 32) != 0)
      return KOMODO_NOT_READY;
  }
  if (host->hooks && (host->hooks->abi_version != KOMODO_HOOKS_ABI_VERSION ||
                      host->hooks->struct_size < sizeof(*host->hooks)))
    return KOMODO_BAD_ARGUMENT;
  if (host->ipc && (host->ipc->abi_version != KOMODO_HOOKS_ABI_VERSION ||
                    host->ipc->struct_size < sizeof(*host->ipc)))
    return KOMODO_BAD_ARGUMENT;
  if (host->hooks) {
    int has_expected_profile = 0;
    for (size_t i = 0; i < sizeof(host->expected_profile_sha256); i++)
      has_expected_profile |= host->expected_profile_sha256[i] != 0;
    if (!has_expected_profile ||
        memcmp(host->expected_profile_sha256, host->hooks->profile_sha256,
               sizeof(host->expected_profile_sha256)) != 0)
      return KOMODO_NOT_READY;
  }
  if (JS_GetContextOpaque(ctx)) return KOMODO_DENIED;
  for (size_t i = 0; i < host->binding_count; i++) {
    const KomodoHookBindingV1 *binding = &host->bindings[i];
    if (!binding->id || !binding->id[0] || !binding->api || !binding->api[0] ||
        !binding->label || !binding->label[0] ||
        binding->hook_id == 0 ||
        (binding->confidence == KOMODO_HOOK_CONFIDENCE_UNIQUE && binding->address == 0))
      return KOMODO_BAD_ARGUMENT;
    for (size_t j = 0; j < i; j++) {
      if (strcmp(binding->id, host->bindings[j].id) == 0 ||
          binding->hook_id == host->bindings[j].hook_id)
        return KOMODO_BAD_ARGUMENT;
    }
  }
  KomodoAdapterState *state = calloc(1, sizeof(*state));
  if (!state) return KOMODO_INTERNAL_ERROR;
  state->ctx = ctx;
  state->host = host;
  JS_SetContextOpaque(ctx, state);
  JSValue adapter = JS_NewObject(ctx);
  JS_DefinePropertyValueStr(ctx, adapter, "hooks", JS_NewCFunction(ctx, adapter_hooks, "hooks", 0), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr(ctx, adapter, "invoke", JS_NewCFunction(ctx, adapter_invoke, "invoke", 2), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr(ctx, adapter, "subscribe", JS_NewCFunction(ctx, adapter_subscribe, "subscribe", 2), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr(ctx, adapter, "send", JS_NewCFunction(ctx, adapter_send, "send", 2), JS_PROP_C_W_E);
  JS_DefinePropertyValueStr(ctx, adapter, "on", JS_NewCFunction(ctx, adapter_on, "on", 2), JS_PROP_C_W_E);
  JSValue global = JS_GetGlobalObject(ctx);
  JS_DefinePropertyValueStr(ctx, global, "__kmdoAdapter", adapter, JS_PROP_C_W_E);
  JS_FreeValue(ctx, global);
  return KOMODO_OK;
}

void komodo_qjs_detach(JSContext *ctx) {
  if (!ctx) return;
  KomodoAdapterState *state = JS_GetContextOpaque(ctx);
  if (!state) return;
  while (state->subscriptions) {
    KomodoSubscription *subscription = state->subscriptions;
    if (subscription->is_ipc) {
      if (state->host->ipc && state->host->ipc->unsubscribe)
        state->host->ipc->unsubscribe(subscription->token);
    } else if (state->host->hooks && state->host->hooks->unsubscribe) {
      state->host->hooks->unsubscribe(subscription->token);
    }
    remove_subscription(state, subscription);
  }
  JSValue global = JS_GetGlobalObject(ctx);
  JS_DefinePropertyValueStr(ctx, global, "__kmdoAdapter", JS_UNDEFINED, JS_PROP_C_W_E);
  JS_FreeValue(ctx, global);
  JS_SetContextOpaque(ctx, NULL);
  for (unsigned i = 0; i < KOMODO_RESPONSE_POOL_SLOTS; i++) free(state->response_pool[i]);
  free(state);
}
