#include "hooks.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint32_t g_handler_calls = 0;
static uint32_t g_event_calls = 0;
static uint32_t g_native_entries = 0;
static const char g_response[] = "{\"ok\":true}";

typedef int64_t (*TargetFn)(int64_t, int64_t);

/* The target here is entered with RSP % 16 == 0. A mid-function hook has no
 * promise that the stack follows normal function-entry alignment. */
__attribute__((naked)) static int64_t
call_target_with_unaligned_stack(TargetFn, int64_t, int64_t) {
  __asm__ volatile("mov %rdi, %rax\n\t"
                   "mov %rsi, %rdi\n\t"
                   "mov %rdx, %rsi\n\t"
                   "call *%rax\n\t"
                   "ret\n\t");
}

static KomodoStatus test_handler(uint32_t hook_id, KomodoSlice payload,
                                 KomodoMutableSlice *response) {
  assert(hook_id == 0x12345678u);
  assert(payload.length == 2 && memcmp(payload.data, "[]", 2) == 0);
  assert(response->capacity >= sizeof(g_response));
  memcpy(response->data, g_response, sizeof(g_response) - 1);
  response->length = sizeof(g_response) - 1;
  g_handler_calls++;
  return KOMODO_OK;
}

static void test_observer(uint32_t hook_id, const KomodoX64HookFrameV1 *frame,
                          void *opaque) {
  (void)opaque;
  assert(hook_id == 0x12345678u);
  assert(frame->rdi == 3 || frame->rdi == 10);
  assert(frame->rsi == 4 || frame->rsi == 20);
  assert(frame->return_address != 0);
  g_native_entries++;
}

static void test_event(uint32_t event_id, KomodoSlice payload, void *opaque) {
  (void)event_id;
  assert(opaque == &g_event_calls);
  assert(payload.length == 4 && memcmp(payload.data, "ping", 4) == 0);
  g_event_calls++;
}

static void write_le32(uint8_t *out, int32_t value) {
  uint32_t bits = (uint32_t)value;
  for (unsigned i = 0; i < 4; i++)
    out[i] = (uint8_t)((bits >> (8 * i)) & 0xffu);
}

int main(void) {
  size_t granularity = (size_t)sysconf(_SC_PAGESIZE);
  uint8_t *region =
      mmap(NULL, granularity * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert(region != MAP_FAILED);
  uint8_t *code = region;
  uintptr_t target = (uintptr_t)code;
  int64_t *bias = (int64_t *)(region + granularity);
  *bias = 1000;
  /* mov rax, [rip + disp32]; add rax, rdi; add rax, rsi; nop; ret */
  uint8_t bytes[15] = {0x48, 0x8b, 0x05, 0,    0,    0,    0,   0x48,
                       0x01, 0xf8, 0x48, 0x01, 0xf0, 0x90, 0xc3};
  int32_t disp = (int32_t)((int64_t)bias - (int64_t)(target + 7));
  write_le32(bytes + 3, disp);
  memcpy(code, bytes, sizeof(bytes));
  TargetFn fn = (TargetFn)target;
  assert(fn(3, 4) == 1007);

  uint8_t profile[32];
  memset(profile, 0xab, sizeof(profile));
  assert(komodo_hooks_set_profile(profile) == KOMODO_OK);
  assert(komodo_hooks_register(0x12345678u, "test.hook", "TestAPI", "target",
                               NULL, NULL, target, test_handler) == KOMODO_OK);
  assert(komodo_hooks_set_entry_observer(0x12345678u, test_observer, NULL) ==
         KOMODO_OK);
  assert(memcmp(komodo_hooks_v1()->profile_sha256, profile, 32) == 0);

  size_t binding_count = 0;
  const KomodoHookBindingV1 *bindings = komodo_hooks_bindings(&binding_count);
  assert(binding_count == 1 && bindings[0].hook_id == 0x12345678u);

  KomodoRelocationV1 relocation = {3, 4, KOMODO_RELOCATION_RIP_RELATIVE,
                                   (uint64_t)bias};
  uint8_t stolen[14];
  memcpy(stolen, bytes, sizeof(stolen));
  KomodoTrampolineSpecV1 spec = {
      .hook_id = 0x12345678u,
      .hook_address = target,
      .stolen_length = sizeof(stolen),
      .stolen_bytes = stolen,
      .trampoline_length = sizeof(stolen),
      .trampoline_bytes = stolen,
      .relocation_count = 1,
      .relocations = &relocation,
  };
  assert(komodo_hooks_install(&spec, 1) == KOMODO_OK);
  assert(fn(3, 4) == 1007);
  assert(call_target_with_unaligned_stack(fn, 10, 20) == 1030);
  assert(g_native_entries == 2);

  uint8_t buffer[64];
  KomodoMutableSlice response = {buffer, sizeof(buffer), 0};
  assert(komodo_hooks_v1()->call(0x12345678u,
                                 (KomodoSlice){(const uint8_t *)"[]", 2},
                                 &response) == KOMODO_OK);
  assert(response.length == sizeof(g_response) - 1);
  assert(memcmp(buffer, g_response, response.length) == 0);
  assert(g_handler_calls == 1);

  uint64_t token = 0;
  assert(komodo_hooks_v1()->subscribe(0x12345678u, test_event, &g_event_calls,
                                      &token) == KOMODO_OK);
  assert(token != 0);
  assert(komodo_hooks_emit(0x12345678u, (KomodoSlice){(const uint8_t *)"ping",
                                                      4}) == KOMODO_OK);
  assert(g_event_calls == 1);
  assert(komodo_hooks_v1()->unsubscribe(token) == KOMODO_OK);
  assert(komodo_hooks_emit(0x12345678u, (KomodoSlice){(const uint8_t *)"ping",
                                                      4}) == KOMODO_NOT_FOUND);
  assert(g_event_calls == 1);

  assert(komodo_hooks_uninstall() == KOMODO_OK);
  assert(memcmp(code, bytes, sizeof(bytes)) == 0);
  assert(fn(3, 4) == 1007);
  assert(komodo_hooks_v1()->call(0x12345678u,
                                 (KomodoSlice){(const uint8_t *)"[]", 2},
                                 &response) == KOMODO_NOT_READY);

  munmap(region, granularity * 2);
  puts("hooks.c: real detour, register capture, relocation, call, event, "
       "uninstall OK");
  return 0;
}
