#ifndef KOMODO_BRIDGE_H
#define KOMODO_BRIDGE_H

#include "hooks.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef KomodoStatus (*KomodoBridgeHookHandlerFn)(uint32_t hook_id,
                                                  const char *hook_id_text,
                                                  KomodoSlice payload,
                                                  KomodoMutableSlice *response,
                                                  void *opaque);
typedef KomodoStatus (*KomodoBridgeIpcSendFn)(const char *name,
                                              KomodoSlice payload,
                                              KomodoMutableSlice *response,
                                              void *opaque);
typedef KomodoStatus (*KomodoBridgeIpcSubscribeFn)(const char *name,
                                                   void *opaque);
typedef KomodoStatus (*KomodoBridgeIpcUnsubscribeFn)(const char *name,
                                                     void *opaque);

typedef struct KomodoBridgeBinding {
  const char *id;
  const char *api;
  const char *label;
  const char *binary_symbol;
  const char *abi_json;
  uint32_t hook_id;
  uintptr_t address;
} KomodoBridgeBinding;

typedef struct KomodoBridgeConfig {
  const uint8_t *profile_sha256;
  const uint8_t *bindings_binary_sha256;
  const uint8_t *running_binary_sha256;
  const KomodoBridgeBinding *bindings;
  size_t binding_count;
  KomodoBridgeHookHandlerFn hook_handler;
  void *hook_opaque;
  KomodoBridgeIpcSendFn ipc_send;
  KomodoBridgeIpcSubscribeFn ipc_subscribe;
  KomodoBridgeIpcUnsubscribeFn ipc_unsubscribe;
  void *ipc_opaque;
} KomodoBridgeConfig;

typedef struct KomodoBridge KomodoBridge;

KomodoStatus komodo_bridge_create(const KomodoBridgeConfig *config,
                                  KomodoBridge **out);
const KomodoSidecarHostV1 *komodo_bridge_host(KomodoBridge *bridge);
size_t komodo_bridge_binding_count(KomodoBridge *bridge);
KomodoStatus komodo_bridge_deliver_ipc_event(KomodoBridge *bridge,
                                             const char *name,
                                             KomodoSlice payload);
KomodoStatus komodo_bridge_deliver_event(KomodoBridge *bridge, const char *name,
                                         KomodoSlice payload);
KomodoStatus komodo_bridge_pump(KomodoBridge *bridge, size_t maximum_events,
                                size_t *delivered);
void komodo_bridge_destroy(KomodoBridge *bridge);

#ifdef __cplusplus
}
#endif
#endif
