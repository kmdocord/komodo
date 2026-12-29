#ifndef KOMODO_PHOENIX_HOOKS_H
#define KOMODO_PHOENIX_HOOKS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KOMODO_HOOKS_ABI_VERSION 3u

typedef enum KomodoStatus {
  KOMODO_OK = 0,
  KOMODO_NOT_READY = 1,
  KOMODO_DENIED = 2,
  KOMODO_NOT_FOUND = 3,
  KOMODO_BAD_ARGUMENT = 4,
  KOMODO_INTERNAL_ERROR = 5
} KomodoStatus;

typedef struct KomodoSlice {
  const uint8_t *data;
  size_t length;
} KomodoSlice;
typedef struct KomodoMutableSlice {
  uint8_t *data;
  size_t capacity;
  size_t length;
} KomodoMutableSlice;
typedef KomodoStatus (*KomodoCallFn)(uint32_t, KomodoSlice,
                                     KomodoMutableSlice *);
typedef void (*KomodoEventFn)(uint32_t, KomodoSlice, void *);
typedef KomodoStatus (*KomodoSubscribeFn)(uint32_t, KomodoEventFn, void *,
                                          uint64_t *);
typedef KomodoStatus (*KomodoUnsubscribeFn)(uint64_t);

typedef struct KomodoHooksV1 {
  uint32_t abi_version;
  uint32_t struct_size;
  uint8_t profile_sha256[32];
  KomodoCallFn call;
  KomodoSubscribeFn subscribe;
  KomodoUnsubscribeFn unsubscribe;
} KomodoHooksV1;

typedef struct KomodoHookBindingV1 {
  const char *id;
  const char *api;
  const char *label;
  const char *binary_symbol;
  const char *abi_json;
  uint32_t hook_id;
  uintptr_t address;
  uint32_t confidence;
} KomodoHookBindingV1;

#define KOMODO_HOOK_CONFIDENCE_UNIQUE 1u

typedef struct KomodoIpcV1 {
  uint32_t abi_version;
  uint32_t struct_size;
  KomodoStatus (*send)(const char *, KomodoSlice, KomodoMutableSlice *);
  KomodoStatus (*subscribe)(const char *, KomodoEventFn, void *, uint64_t *);
  KomodoStatus (*unsubscribe)(uint64_t);
} KomodoIpcV1;

typedef struct KomodoSidecarHostV1 {
  uint32_t abi_version;
  uint32_t struct_size;
  uint8_t expected_profile_sha256[32];
  uint8_t running_binary_sha256[32];
  uint8_t bindings_binary_sha256[32];
  const KomodoHooksV1 *hooks;
  const KomodoIpcV1 *ipc;
  const KomodoHookBindingV1 *bindings;
  size_t binding_count;
} KomodoSidecarHostV1;

typedef struct KomodoRelocationV1 {
  uint16_t offset;
  uint8_t width;
  uint8_t kind;
  uint64_t target;
} KomodoRelocationV1;

#define KOMODO_RELOCATION_RIP_RELATIVE 0u
#define KOMODO_RELOCATION_REL32 1u
#define KOMODO_RELOCATION_INTERNAL_REL32 2u
#define KOMODO_RELOCATION_AARCH64_BRANCH26 3u
#define KOMODO_RELOCATION_AARCH64_CONDITIONAL_EXPAND 4u
#define KOMODO_RELOCATION_AARCH64_TEST_EXPAND 5u
#define KOMODO_RELOCATION_AARCH64_ADR21 6u
#define KOMODO_RELOCATION_AARCH64_ADRP21 7u
#define KOMODO_RELOCATION_AARCH64_LITERAL19 8u

typedef struct KomodoTrampolineSpecV1 {
  uint32_t hook_id;
  uintptr_t hook_address;
  uint16_t stolen_length;
  const uint8_t *stolen_bytes;
  const uint8_t *expected_current_bytes;
  uint16_t trampoline_length;
  const uint8_t *trampoline_bytes;
  uint16_t relocation_count;
  const KomodoRelocationV1 *relocations;
} KomodoTrampolineSpecV1;

typedef struct KomodoX64HookFrameV1 {
  uint64_t rdi;
  uint64_t rsi;
  uint64_t rdx;
  uint64_t rcx;
  uint64_t r8;
  uint64_t r9;
  uint8_t xmm[16][16];
  uint64_t stack[8];
  uint64_t return_address;
  uint64_t rflags;
} KomodoX64HookFrameV1;

typedef struct KomodoAarch64HookFrameV1 {
  uint64_t x[19];
  uint64_t link_register;
  uint64_t nzcv;
  uintptr_t stack_pointer;
  uint8_t q[8][16];
  uint64_t stack[8];
} KomodoAarch64HookFrameV1;

typedef KomodoStatus (*KomodoHookHandlerFn)(uint32_t, KomodoSlice,
                                            KomodoMutableSlice *);
typedef void (*KomodoHookEntryObserverFn)(uint32_t,
                                          const KomodoX64HookFrameV1 *, void *);
typedef void (*KomodoAarch64HookEntryObserverFn)(
    uint32_t, const KomodoAarch64HookFrameV1 *, void *);
typedef void (*KomodoEventEmitterFn)(uint32_t, KomodoSlice, void *);

KomodoStatus komodo_hooks_set_profile(const uint8_t sha256[32]);
KomodoStatus komodo_hooks_register(uint32_t hook_id, const char *id,
                                   const char *api, const char *label,
                                   const char *binary_symbol,
                                   const char *abi_json, uintptr_t address,
                                   KomodoHookHandlerFn handler);
KomodoStatus komodo_hooks_set_entry_observer(uint32_t hook_id,
                                             KomodoHookEntryObserverFn observer,
                                             void *opaque);
KomodoStatus komodo_hooks_set_aarch64_entry_observer(
    uint32_t hook_id, KomodoAarch64HookEntryObserverFn observer, void *opaque);
KomodoStatus komodo_hooks_bind(uint32_t hook_id);
const KomodoHookBindingV1 *komodo_hooks_bindings(size_t *count);
KomodoStatus komodo_hooks_install(const KomodoTrampolineSpecV1 *specs,
                                  size_t count);
KomodoStatus komodo_hooks_uninstall(void);
void *komodo_hooks_original(uint32_t hook_id);
KomodoStatus komodo_hooks_emit(uint32_t hook_id, KomodoSlice payload);
void komodo_hooks_set_event_emitter(KomodoEventEmitterFn emitter, void *opaque);

struct JSContext;
KomodoStatus komodo_qjs_attach(struct JSContext *, const KomodoSidecarHostV1 *);
void komodo_qjs_detach(struct JSContext *);

const KomodoHooksV1 *komodo_hooks_v1(void);

#ifdef __cplusplus
}
#endif
#endif
