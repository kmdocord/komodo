#include "bridge.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KOMODO_IPC_HOOK_PREFIX "hook:"
#define KOMODO_HOOK_EVENT_CAPACITY 256u
#define KOMODO_HOOK_EVENT_PAYLOAD 1024u

typedef struct KomodoQueuedHookEvent {
  uint32_t hook_id;
  size_t length;
  uint8_t payload[KOMODO_HOOK_EVENT_PAYLOAD];
} KomodoQueuedHookEvent;

typedef struct KomodoBridgeSubscription {
  char *name;
  KomodoEventFn callback;
  void *opaque;
  uint64_t token;
  struct KomodoBridgeSubscription *next;
} KomodoBridgeSubscription;

struct KomodoBridge {
  KomodoBridgeConfig config;
  char **strings;
  size_t string_count;
  KomodoBridgeBinding *bindings;
  KomodoHookBindingV1 *native_bindings;
  KomodoHooksV1 hooks;
  KomodoIpcV1 ipc;
  KomodoSidecarHostV1 host;
  KomodoBridgeSubscription *subscriptions;
  uint64_t next_token;
  atomic_flag event_lock;
  KomodoQueuedHookEvent hook_events[KOMODO_HOOK_EVENT_CAPACITY];
  size_t event_head;
  size_t event_tail;
  size_t event_count;
};

static KomodoBridge *g_active_bridge = NULL;

static KomodoStatus bridge_queue_hook_event(KomodoBridge *bridge,
                                            uint32_t hook_id,
                                            const uint8_t *payload,
                                            size_t length) {
  if (!bridge || !hook_id || (length && !payload))
    return KOMODO_BAD_ARGUMENT;
  if (length > KOMODO_HOOK_EVENT_PAYLOAD)
    return KOMODO_INTERNAL_ERROR;
  while (atomic_flag_test_and_set_explicit(&bridge->event_lock,
                                           memory_order_acquire)) {
  }
  if (bridge->event_count == KOMODO_HOOK_EVENT_CAPACITY) {
    atomic_flag_clear_explicit(&bridge->event_lock, memory_order_release);
    return KOMODO_INTERNAL_ERROR;
  }
  KomodoQueuedHookEvent *event = &bridge->hook_events[bridge->event_tail];
  event->hook_id = hook_id;
  event->length = length;
  if (length)
    memcpy(event->payload, payload, length);
  bridge->event_tail = (bridge->event_tail + 1) % KOMODO_HOOK_EVENT_CAPACITY;
  bridge->event_count++;
  atomic_flag_clear_explicit(&bridge->event_lock, memory_order_release);
  return KOMODO_OK;
}

#if !defined(__aarch64__)
static void bridge_hook_observer(uint32_t hook_id,
                                 const KomodoX64HookFrameV1 *frame,
                                 void *opaque) {
  KomodoBridge *bridge = opaque;
  if (!frame)
    return;
  bridge_queue_hook_event(bridge, hook_id, (const uint8_t *)frame,
                          sizeof(*frame));
}
#endif

#if defined(__aarch64__)
static void bridge_aarch64_hook_observer(
    uint32_t hook_id, const KomodoAarch64HookFrameV1 *frame, void *opaque) {
  KomodoBridge *bridge = opaque;
  if (!frame) return;
  bridge_queue_hook_event(bridge, hook_id, (const uint8_t *)frame,
                          sizeof(*frame));
}
#endif

#if !defined(__aarch64__)
static size_t bridge_format_hook_frame(const KomodoX64HookFrameV1 *frame,
                                       char payload[KOMODO_HOOK_EVENT_PAYLOAD]) {
  int length = snprintf(
      payload, KOMODO_HOOK_EVENT_PAYLOAD,
      "{\"registers\":{\"rdi\":\"0x%llx\",\"rsi\":\"0x%llx\","
      "\"rdx\":\"0x%llx\",\"rcx\":\"0x%llx\",\"r8\":\"0x%llx\","
      "\"r9\":\"0x%llx\"},\"stack\":[\"0x%llx\",\"0x%llx\","
      "\"0x%llx\",\"0x%llx\",\"0x%llx\",\"0x%llx\",\"0x%llx\","
      "\"0x%llx\"],\"returnAddress\":\"0x%llx\",\"rflags\":\"0x%llx\"}",
      (unsigned long long)frame->rdi, (unsigned long long)frame->rsi,
      (unsigned long long)frame->rdx, (unsigned long long)frame->rcx,
      (unsigned long long)frame->r8, (unsigned long long)frame->r9,
      (unsigned long long)frame->stack[0], (unsigned long long)frame->stack[1],
      (unsigned long long)frame->stack[2], (unsigned long long)frame->stack[3],
      (unsigned long long)frame->stack[4], (unsigned long long)frame->stack[5],
      (unsigned long long)frame->stack[6], (unsigned long long)frame->stack[7],
      (unsigned long long)frame->return_address,
      (unsigned long long)frame->rflags);
  return length > 0 && (size_t)length < KOMODO_HOOK_EVENT_PAYLOAD
             ? (size_t)length
             : 0;
}
#endif

#if defined(__aarch64__)
static size_t bridge_format_aarch64_hook_frame(
    const KomodoAarch64HookFrameV1 *frame,
    char payload[KOMODO_HOOK_EVENT_PAYLOAD]) {
  int length = snprintf(
      payload, KOMODO_HOOK_EVENT_PAYLOAD,
      "{\"registers\":{\"x0\":\"0x%llx\",\"x1\":\"0x%llx\","
      "\"x2\":\"0x%llx\",\"x3\":\"0x%llx\",\"x4\":\"0x%llx\","
      "\"x5\":\"0x%llx\",\"x6\":\"0x%llx\",\"x7\":\"0x%llx\"},"
      "\"stack\":[\"0x%llx\",\"0x%llx\",\"0x%llx\",\"0x%llx\","
      "\"0x%llx\",\"0x%llx\",\"0x%llx\",\"0x%llx\"],"
      "\"linkRegister\":\"0x%llx\",\"nzcv\":\"0x%llx\"}",
      (unsigned long long)frame->x[0], (unsigned long long)frame->x[1],
      (unsigned long long)frame->x[2], (unsigned long long)frame->x[3],
      (unsigned long long)frame->x[4], (unsigned long long)frame->x[5],
      (unsigned long long)frame->x[6], (unsigned long long)frame->x[7],
      (unsigned long long)frame->stack[0],
      (unsigned long long)frame->stack[1],
      (unsigned long long)frame->stack[2],
      (unsigned long long)frame->stack[3],
      (unsigned long long)frame->stack[4],
      (unsigned long long)frame->stack[5],
      (unsigned long long)frame->stack[6],
      (unsigned long long)frame->stack[7],
      (unsigned long long)frame->link_register,
      (unsigned long long)frame->nzcv);
  return length > 0 && (size_t)length < KOMODO_HOOK_EVENT_PAYLOAD
             ? (size_t)length
             : 0;
}
#endif

static char *bridge_strdup(KomodoBridge *bridge, const char *text) {
  size_t length = text ? strlen(text) : 0;
  char *copy = calloc(length + 1, 1);
  if (!copy)
    return NULL;
  if (length)
    memcpy(copy, text, length);
  char **strings =
      realloc(bridge->strings, (bridge->string_count + 1) * sizeof(*strings));
  if (!strings) {
    free(copy);
    return NULL;
  }
  bridge->strings = strings;
  bridge->strings[bridge->string_count++] = copy;
  return copy;
}

static KomodoStatus bridge_hook_dispatch(uint32_t hook_id, KomodoSlice payload,
                                         KomodoMutableSlice *response) {
  KomodoBridge *bridge = g_active_bridge;
  if (!bridge)
    return KOMODO_NOT_READY;
  const char *hook_name = NULL;
  for (size_t i = 0; i < bridge->config.binding_count; i++) {
    if (bridge->bindings[i].hook_id == hook_id) {
      hook_name = bridge->bindings[i].id;
      break;
    }
  }
  if (!hook_name)
    return KOMODO_NOT_FOUND;
  if (!response || (payload.length && !payload.data))
    return KOMODO_BAD_ARGUMENT;
  response->length = 0;
  if (bridge->config.hook_handler) {
    return bridge->config.hook_handler(hook_id, hook_name, payload, response,
                                       bridge->config.hook_opaque);
  }
  /*
   * API calls are dispatched to in-process QuickJS subscribers. Native entry
   * observers use the queued path below, so this call path must stay separate
   * from the trampoline and must never wait for JavaScript from a hooked
   * Phoenix thread.
   */
  KomodoStatus status = komodo_hooks_emit(hook_id, payload);
  if (status == KOMODO_NOT_FOUND)
    return KOMODO_OK;
  if (status != KOMODO_OK)
    return status;
  return KOMODO_OK;
}

static KomodoStatus bridge_ipc_send(const char *name, KomodoSlice payload,
                                    KomodoMutableSlice *response) {
  KomodoBridge *bridge = g_active_bridge;
  if (!bridge || !name || !name[0] || !response)
    return KOMODO_BAD_ARGUMENT;
  if (payload.length && !payload.data)
    return KOMODO_BAD_ARGUMENT;
  if (!bridge->config.ipc_send)
    return KOMODO_NOT_FOUND;
  response->length = 0;
  return bridge->config.ipc_send(name, payload, response,
                                 bridge->config.ipc_opaque);
}

static KomodoStatus bridge_ipc_subscribe(const char *name,
                                         KomodoEventFn callback, void *opaque,
                                         uint64_t *token_out) {
  KomodoBridge *bridge = g_active_bridge;
  if (!bridge || !name || !name[0] || !callback || !token_out)
    return KOMODO_BAD_ARGUMENT;
  KomodoBridgeSubscription *slot = calloc(1, sizeof(*slot));
  if (!slot)
    return KOMODO_INTERNAL_ERROR;
  if (!bridge_strdup(bridge, name)) {
    free(slot);
    return KOMODO_INTERNAL_ERROR;
  }
  slot->name = bridge->strings[bridge->string_count - 1];
  slot->callback = callback;
  slot->opaque = opaque;
  slot->token = bridge->next_token++;
  if (bridge->config.ipc_subscribe &&
      bridge->config.ipc_subscribe(name, bridge->config.ipc_opaque) !=
          KOMODO_OK) {
    free(slot);
    return KOMODO_INTERNAL_ERROR;
  }
  slot->next = bridge->subscriptions;
  bridge->subscriptions = slot;
  *token_out = slot->token;
  return KOMODO_OK;
}

static KomodoStatus bridge_ipc_unsubscribe(uint64_t token) {
  KomodoBridge *bridge = g_active_bridge;
  if (!bridge)
    return KOMODO_NOT_READY;
  KomodoBridgeSubscription **cursor = &bridge->subscriptions;
  while (*cursor && (*cursor)->token != token)
    cursor = &(*cursor)->next;
  if (!*cursor)
    return KOMODO_NOT_FOUND;
  KomodoBridgeSubscription *slot = *cursor;
  *cursor = slot->next;
  KomodoStatus status = KOMODO_OK;
  if (bridge->config.ipc_unsubscribe) {
    status =
        bridge->config.ipc_unsubscribe(slot->name, bridge->config.ipc_opaque);
    if (status == KOMODO_NOT_FOUND)
      status = KOMODO_OK;
  }
  free(slot);
  return status;
}

KomodoStatus komodo_bridge_create(const KomodoBridgeConfig *config,
                                  KomodoBridge **out) {
  if (!config || !out || !config->profile_sha256 ||
      !config->bindings_binary_sha256 || !config->running_binary_sha256 ||
      !config->bindings || !config->binding_count || config->binding_count > 64)
    return KOMODO_BAD_ARGUMENT;
  if (g_active_bridge)
    return KOMODO_DENIED;

  KomodoBridge *bridge = calloc(1, sizeof(*bridge));
  if (!bridge)
    return KOMODO_INTERNAL_ERROR;
  atomic_flag_clear(&bridge->event_lock);
  bridge->config = *config;
  bridge->next_token = 1;

  size_t string_slots = config->binding_count * 5;
  bridge->strings = calloc(string_slots, sizeof(*bridge->strings));
  if (!bridge->strings)
    goto fail;
  bridge->bindings = calloc(config->binding_count, sizeof(*bridge->bindings));
  bridge->native_bindings =
      calloc(config->binding_count, sizeof(*bridge->native_bindings));
  if (!bridge->bindings || !bridge->native_bindings)
    goto fail;

  for (size_t i = 0; i < config->binding_count; i++) {
    const KomodoBridgeBinding *source = &config->bindings[i];
    if (!source->id || !source->id[0] || !source->api || !source->api[0] ||
        !source->label || !source->label[0] || !source->hook_id ||
        !source->address)
      goto fail;
    for (size_t j = 0; j < i; j++) {
      if (strcmp(bridge->bindings[j].id, source->id) == 0 ||
          bridge->bindings[j].hook_id == source->hook_id ||
          bridge->bindings[j].address == source->address)
        goto fail;
    }
    char *id = bridge_strdup(bridge, source->id);
    char *api = bridge_strdup(bridge, source->api);
    char *label = bridge_strdup(bridge, source->label);
    char *symbol = source->binary_symbol
                       ? bridge_strdup(bridge, source->binary_symbol)
                       : NULL;
    char *abi =
        source->abi_json ? bridge_strdup(bridge, source->abi_json) : NULL;
    if (!id || !api || !label || (source->binary_symbol && !symbol) ||
        (source->abi_json && !abi))
      goto fail;
    bridge->bindings[i] = (KomodoBridgeBinding){
        .id = id,
        .api = api,
        .label = label,
        .binary_symbol = symbol,
        .abi_json = abi,
        .hook_id = source->hook_id,
        .address = source->address,
    };
    bridge->native_bindings[i] = (KomodoHookBindingV1){
        .id = id,
        .api = api,
        .label = label,
        .binary_symbol = symbol,
        .abi_json = abi,
        .hook_id = source->hook_id,
        .address = source->address,
        .confidence = KOMODO_HOOK_CONFIDENCE_UNIQUE,
    };
  }

  KomodoStatus status = komodo_hooks_set_profile(config->profile_sha256);
  if (status != KOMODO_OK)
    goto fail;
  size_t existing_count = 0;
  const KomodoHookBindingV1 *existing = komodo_hooks_bindings(&existing_count);
  for (size_t i = 0; i < config->binding_count; i++) {
    const KomodoBridgeBinding *binding = &bridge->bindings[i];
    int already_registered = 0;
    for (size_t j = 0; j < existing_count; j++) {
      if (existing[j].hook_id == binding->hook_id &&
          strcmp(existing[j].id, binding->id) == 0 &&
          existing[j].address == binding->address) {
        already_registered = 1;
        break;
      }
    }
    if (!already_registered) {
      status = komodo_hooks_register(binding->hook_id, binding->id,
                                     binding->api, binding->label,
                                     binding->binary_symbol, binding->abi_json,
                                     binding->address, bridge_hook_dispatch);
      if (status != KOMODO_OK)
        goto fail;
    }
#if defined(__aarch64__)
    status = komodo_hooks_set_aarch64_entry_observer(
        binding->hook_id, bridge_aarch64_hook_observer, bridge);
#else
    status = komodo_hooks_set_entry_observer(binding->hook_id,
                                             bridge_hook_observer, bridge);
#endif
    if (status != KOMODO_OK)
      goto fail;
    status = komodo_hooks_bind(binding->hook_id);
    if (status != KOMODO_OK)
      goto fail;
  }

  bridge->hooks = (KomodoHooksV1){
      KOMODO_HOOKS_ABI_VERSION,
      sizeof(KomodoHooksV1),
      {0},
      komodo_hooks_v1()->call,
      komodo_hooks_v1()->subscribe,
      komodo_hooks_v1()->unsubscribe,
  };
  memcpy(bridge->hooks.profile_sha256, config->profile_sha256, 32);
  bridge->ipc = (KomodoIpcV1){
      KOMODO_HOOKS_ABI_VERSION, sizeof(KomodoIpcV1),    bridge_ipc_send,
      bridge_ipc_subscribe,     bridge_ipc_unsubscribe,
  };
  bridge->host = (KomodoSidecarHostV1){
      KOMODO_HOOKS_ABI_VERSION,
      sizeof(KomodoSidecarHostV1),
      {0},
      {0},
      {0},
      &bridge->hooks,
      &bridge->ipc,
      bridge->native_bindings,
      config->binding_count,
  };
  memcpy(bridge->host.expected_profile_sha256, config->profile_sha256, 32);
  memcpy(bridge->host.running_binary_sha256, config->running_binary_sha256, 32);
  memcpy(bridge->host.bindings_binary_sha256, config->bindings_binary_sha256,
         32);

  g_active_bridge = bridge;
  *out = bridge;
  return KOMODO_OK;
fail:
  komodo_bridge_destroy(bridge);
  return KOMODO_INTERNAL_ERROR;
}

const KomodoSidecarHostV1 *komodo_bridge_host(KomodoBridge *bridge) {
  return bridge ? &bridge->host : NULL;
}

size_t komodo_bridge_binding_count(KomodoBridge *bridge) {
  return bridge ? bridge->config.binding_count : 0;
}

KomodoStatus komodo_bridge_deliver_ipc_event(KomodoBridge *bridge,
                                             const char *name,
                                             KomodoSlice payload) {
  if (!bridge || !name || !name[0] || (payload.length && !payload.data))
    return KOMODO_BAD_ARGUMENT;
  int delivered = 0;
  for (KomodoBridgeSubscription *slot = bridge->subscriptions; slot;
       slot = slot->next) {
    if (strcmp(slot->name, name) == 0) {
      slot->callback(slot->token, payload, slot->opaque);
      delivered++;
    }
  }
  return delivered ? KOMODO_OK : KOMODO_NOT_FOUND;
}

KomodoStatus komodo_bridge_deliver_event(KomodoBridge *bridge, const char *name,
                                         KomodoSlice payload) {
  if (!bridge || !name || !name[0] || (payload.length && !payload.data))
    return KOMODO_BAD_ARGUMENT;
  KomodoStatus status = komodo_bridge_deliver_ipc_event(bridge, name, payload);
  for (size_t i = 0; i < bridge->config.binding_count; i++) {
    if (strcmp(bridge->bindings[i].id, name) == 0) {
      KomodoStatus hook_status =
          komodo_hooks_emit(bridge->bindings[i].hook_id, payload);
      if (hook_status == KOMODO_OK)
        status = KOMODO_OK;
      break;
    }
  }
  return status;
}

KomodoStatus komodo_bridge_pump(KomodoBridge *bridge, size_t maximum_events,
                                size_t *delivered) {
  if (!bridge || !maximum_events || !delivered)
    return KOMODO_BAD_ARGUMENT;
  *delivered = 0;
  while (*delivered < maximum_events) {
    KomodoQueuedHookEvent event;
    while (atomic_flag_test_and_set_explicit(&bridge->event_lock,
                                             memory_order_acquire)) {
    }
    if (!bridge->event_count) {
      atomic_flag_clear_explicit(&bridge->event_lock, memory_order_release);
      break;
    }
    event = bridge->hook_events[bridge->event_head];
    bridge->event_head = (bridge->event_head + 1) % KOMODO_HOOK_EVENT_CAPACITY;
    bridge->event_count--;
    atomic_flag_clear_explicit(&bridge->event_lock, memory_order_release);
    char formatted[KOMODO_HOOK_EVENT_PAYLOAD];
    const uint8_t *payload = event.payload;
    size_t payload_length = event.length;
 #if defined(__aarch64__)
    if (event.length == sizeof(KomodoAarch64HookFrameV1)) {
      KomodoAarch64HookFrameV1 frame;
      memcpy(&frame, event.payload, sizeof(frame));
      payload_length = bridge_format_aarch64_hook_frame(&frame, formatted);
      payload = (const uint8_t *)formatted;
    }
 #else
    if (event.length == sizeof(KomodoX64HookFrameV1)) {
      KomodoX64HookFrameV1 frame;
      memcpy(&frame, event.payload, sizeof(frame));
      payload_length = bridge_format_hook_frame(&frame, formatted);
      payload = (const uint8_t *)formatted;
    }
 #endif
    if (payload_length &&
        komodo_hooks_emit(event.hook_id,
                          (KomodoSlice){payload, payload_length}) == KOMODO_OK)
      (*delivered)++;
  }
  return KOMODO_OK;
}

void komodo_bridge_destroy(KomodoBridge *bridge) {
  if (!bridge)
    return;
  if (g_active_bridge == bridge)
    g_active_bridge = NULL;
  while (bridge->subscriptions) {
    KomodoBridgeSubscription *slot = bridge->subscriptions;
    bridge->subscriptions = slot->next;
    if (bridge->config.ipc_unsubscribe) {
      bridge->config.ipc_unsubscribe(slot->name, bridge->config.ipc_opaque);
    }
    free(slot);
  }
  komodo_hooks_uninstall();
  for (size_t i = 0; i < bridge->string_count; i++)
    free(bridge->strings[i]);
  free(bridge->strings);
  free(bridge->bindings);
  free(bridge->native_bindings);
  free(bridge);
}
