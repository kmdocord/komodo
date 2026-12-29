#include "hooks.h"

#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#elif defined(__linux__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#else
#error "Komodo native hooks currently support Windows, Linux, and macOS"
#endif

#define KOMODO_MAX_BINDINGS 64
#define KOMODO_MAX_SUBSCRIPTIONS 256
#define KOMODO_DETOUR_SIZE 14u
#define KOMODO_MAX_STOLEN 96u
#define KOMODO_MAX_TRAMPOLINE_CODE 384u
#define KOMODO_PAGE_SIZE 4096u
#define KOMODO_X64_ENTRY_STUB_MAX 160u

typedef struct KomodoHookEntry {
  uint32_t hook_id;
  uintptr_t address;
  const char *id;
  const char *api;
  const char *label;
  const char *binary_symbol;
  const char *abi_json;
  KomodoHookHandlerFn handler;
  KomodoHookEntryObserverFn observer;
  KomodoAarch64HookEntryObserverFn aarch64_observer;
  void *observer_opaque;
  uint8_t original[KOMODO_MAX_STOLEN];
  uint16_t stolen_length;
  uintptr_t trampoline_address;
  int installed;
  int bound;
} KomodoHookEntry;

typedef struct KomodoHookSubscription {
  uint32_t hook_id;
  KomodoEventFn callback;
  void *opaque;
  uint64_t token;
  int active;
} KomodoHookSubscription;

static uint8_t g_profile_sha256[32];
static KomodoHookEntry g_entries[KOMODO_MAX_BINDINGS];
static KomodoHookBindingV1 g_bindings[KOMODO_MAX_BINDINGS];
static size_t g_entry_count = 0;
static KomodoHookSubscription g_subscriptions[KOMODO_MAX_SUBSCRIPTIONS];
static uint64_t g_next_token = 1;
static void *g_trampoline_page = NULL;
static size_t g_trampoline_page_size = 0;
static KomodoEventEmitterFn g_event_emitter = NULL;
static void *g_event_emitter_opaque = NULL;

static void write_le32(uint8_t *out, int32_t value) {
  uint32_t bits = (uint32_t)value;
  out[0] = (uint8_t)(bits & 0xffu);
  out[1] = (uint8_t)((bits >> 8) & 0xffu);
  out[2] = (uint8_t)((bits >> 16) & 0xffu);
  out[3] = (uint8_t)((bits >> 24) & 0xffu);
}

static void write_le64(uint8_t *out, uint64_t value) {
  for (unsigned i = 0; i < 8; i++)
    out[i] = (uint8_t)((value >> (8 * i)) & 0xffu);
}

static size_t page_size(void) {
#if defined(_WIN32)
  SYSTEM_INFO info;
  GetSystemInfo(&info);
  return (size_t)info.dwPageSize;
#else
  long value = sysconf(_SC_PAGESIZE);
  return value > 0 ? (size_t)value : KOMODO_PAGE_SIZE;
#endif
}

static int set_memory_protection(uintptr_t address, size_t length, int writable,
                                 int executable) {
#if defined(_WIN32)
  DWORD protection =
      executable ? (writable ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ)
                 : (writable ? PAGE_READWRITE : PAGE_READONLY);
  DWORD previous;
  return VirtualProtect((void *)address, length, protection, &previous) ? 0
                                                                        : -1;
#else
  int protection =
      PROT_READ | (writable ? PROT_WRITE : 0) | (executable ? PROT_EXEC : 0);
  return mprotect((void *)address, length, protection);
#endif
}

static void *allocate_rw_page(uintptr_t hint, size_t length) {
#if defined(_WIN32)
  return VirtualAlloc((void *)hint, length, MEM_RESERVE | MEM_COMMIT,
                      PAGE_READWRITE);
#else
  int flags = MAP_PRIVATE;
#if defined(MAP_ANONYMOUS)
  flags |= MAP_ANONYMOUS;
#else
  flags |= MAP_ANON;
#endif
  void *page = mmap((void *)hint, length, PROT_READ | PROT_WRITE, flags, -1, 0);
  return page == MAP_FAILED ? NULL : page;
#endif
}

static void free_page(void *page, size_t length) {
#if defined(_WIN32)
  (void)length;
  if (page)
    VirtualFree(page, 0, MEM_RELEASE);
#else
  if (page)
    munmap(page, length);
#endif
}

static void flush_code(uintptr_t address, size_t length) {
#if defined(_WIN32)
  FlushInstructionCache(GetCurrentProcess(), (const void *)address, length);
#else
  __builtin___clear_cache((char *)address, (char *)(address + length));
#endif
}

static int make_code_writable(uintptr_t address) {
  size_t granularity = page_size();
  uintptr_t page = address & ~(uintptr_t)(granularity - 1);
  size_t length = (address - page + KOMODO_DETOUR_SIZE > granularity)
                      ? granularity * 2
                      : granularity;
  return set_memory_protection(page, length, 1, 1);
}

static int restore_code_protection(uintptr_t address) {
  size_t granularity = page_size();
  uintptr_t page = address & ~(uintptr_t)(granularity - 1);
  size_t length = (address - page + KOMODO_DETOUR_SIZE > granularity)
                      ? granularity * 2
                      : granularity;
  return set_memory_protection(page, length, 0, 1);
}

static KomodoHookEntry *find_entry(uint32_t hook_id) {
  for (size_t i = 0; i < g_entry_count; i++) {
    if (g_entries[i].hook_id == hook_id)
      return &g_entries[i];
  }
  return NULL;
}

static void komodo_hooks_dispatch_x64(uint32_t hook_id, const uint64_t *saved,
                                      const uint8_t *fxsave,
                                      const uint64_t *stack_args) {
  KomodoHookEntry *entry = find_entry(hook_id);
  if (!entry || !entry->observer || !saved || !fxsave || !stack_args)
    return;
  KomodoX64HookFrameV1 frame;
  memset(&frame, 0, sizeof(frame));
  frame.r9 = saved[6];
  frame.r8 = saved[7];
  frame.rdi = saved[9];
  frame.rsi = saved[10];
  frame.rdx = saved[11];
  frame.rcx = saved[12];
  frame.rflags = saved[15];
  frame.return_address = saved[16];
  memcpy(frame.xmm, fxsave + 160, sizeof(frame.xmm));
  memcpy(frame.stack, stack_args, sizeof(frame.stack));
  entry->observer(hook_id, &frame, entry->observer_opaque);
}

static void emit_u64(uint8_t **cursor, uint64_t value) {
  memcpy(*cursor, &value, sizeof(value));
  *cursor += sizeof(value);
}

static void emit_u32(uint8_t **cursor, uint32_t value) {
  memcpy(*cursor, &value, sizeof(value));
  *cursor += sizeof(value);
}

static size_t emit_x64_entry_stub(uint8_t *out, uint32_t hook_id,
                                  uintptr_t trampoline) {
  uint8_t *cursor = out;
  static const uint8_t prologue[] = {
      0x9c,                   /* pushfq */
      0x50, 0x53, 0x51, 0x52, /* rax, rbx, rcx, rdx */
      0x56, 0x57, 0x55,       /* rsi, rdi, rbp */
      0x41, 0x50, 0x41, 0x51, /* r8, r9 */
      0x41, 0x52, 0x41, 0x53, /* r10, r11 */
      0x41, 0x54, 0x41, 0x55, /* r12, r13 */
      0x41, 0x56, 0x41, 0x57, /* r14, r15 */
  };
  memcpy(cursor, prologue, sizeof(prologue));
  cursor += sizeof(prologue);
  /* Hook sites may be mid-function, so their incoming stack alignment is
   * not the ABI function-entry alignment. Keep the saved-register frame in
   * r12, then build an independently aligned scratch frame below it. r12 is
   * callee-saved by both supported x64 ABIs and its original value is already
   * on the saved-register frame. */
  static const uint8_t frame_setup[] = {
      0x49, 0x89, 0xe4,       /* mov r12, rsp */
      0x48, 0x83, 0xe4, 0xf0, /* and rsp, -16 */
  };
  memcpy(cursor, frame_setup, sizeof(frame_setup));
  cursor += sizeof(frame_setup);
#if defined(_WIN32)
  static const uint8_t reserve_shadow_and_fxsave[] = {
      0x48, 0x81, 0xec, 0x20, 0x02, 0x00, 0x00, /* sub rsp, 0x220 */
      0x48, 0x0f, 0xae, 0x44, 0x24, 0x20,       /* fxsave64 [rsp+0x20] */
      0xb9,                                     /* mov ecx, hook id */
  };
#else
  static const uint8_t reserve_shadow_and_fxsave[] = {
      0x48, 0x81, 0xec, 0x00, 0x02, 0x00, 0x00, /* sub rsp, 0x200 */
      0x48, 0x0f, 0xae, 0x04, 0x24,             /* fxsave64 [rsp] */
      0xbf,                                     /* mov edi, hook id */
  };
#endif
  memcpy(cursor, reserve_shadow_and_fxsave, sizeof(reserve_shadow_and_fxsave));
  cursor += sizeof(reserve_shadow_and_fxsave);
  emit_u32(&cursor, hook_id);
#if defined(_WIN32)
  static const uint8_t arguments[] = {
      0x4c, 0x89, 0xe2,                               /* mov rdx, r12 */
      0x4c, 0x8d, 0x44, 0x24, 0x20,                   /* lea r8, [rsp+0x20] */
      0x4d, 0x8d, 0x8c, 0x24, 0xa8, 0x00, 0x00, 0x00, /* lea r9, [r12+0xa8] */
      0x48, 0xb8,                                     /* mov rax, helper */
  };
#else
  static const uint8_t arguments[] = {
      0x4c, 0x89, 0xe6,                               /* mov rsi, r12 */
      0x48, 0x89, 0xe2,                               /* mov rdx, rsp */
      0x49, 0x8d, 0x8c, 0x24, 0x88, 0x00, 0x00, 0x00, /* lea rcx, [r12+0x88] */
      0x48, 0xb8,                                     /* mov rax, helper */
  };
#endif
  memcpy(cursor, arguments, sizeof(arguments));
  cursor += sizeof(arguments);
  emit_u64(&cursor, (uint64_t)(uintptr_t)komodo_hooks_dispatch_x64);
  static const uint8_t call_and_restore[] = {
      0xff, 0xd0, /* call rax */
#if defined(_WIN32)
      0x48, 0x0f, 0xae, 0x4c, 0x24, 0x20, /* fxrstor64 [rsp+0x20] */
      0x4c, 0x89, 0xe4,                   /* mov rsp, r12 */
#else
      0x48, 0x0f, 0xae, 0x0c, 0x24, /* fxrstor64 [rsp] */
      0x4c, 0x89, 0xe4,             /* mov rsp, r12 */
#endif
      0x41, 0x5f, 0x41, 0x5e, 0x41, 0x5d, 0x41, 0x5c, /* r15-r12 */
      0x41, 0x5b, 0x41, 0x5a, 0x41, 0x59, 0x41, 0x58, /* r11-r8 */
      0x5d, 0x5f, 0x5e, 0x5a, 0x59, 0x5b, 0x58, /* rbp,rdi,rsi,rdx,rcx,rbx,rax
                                                 */
      0x9d,                                     /* popfq */
      0xff, 0x25, 0x00, 0x00, 0x00, 0x00,       /* jmp [rip] */
  };
  memcpy(cursor, call_and_restore, sizeof(call_and_restore));
  cursor += sizeof(call_and_restore);
  emit_u64(&cursor, (uint64_t)trampoline);
  size_t emitted = (size_t)(cursor - out);
  return emitted <= KOMODO_X64_ENTRY_STUB_MAX ? emitted : 0;
}

static size_t x64_entry_stub_size(void) {
  uint8_t buffer[KOMODO_X64_ENTRY_STUB_MAX];
  return emit_x64_entry_stub(buffer, 0, 0);
}

#if defined(__aarch64__)
extern void komodo_hooks_aarch64_entry(void);

uintptr_t komodo_hooks_dispatch_aarch64(
    uint32_t hook_id, const KomodoAarch64HookFrameV1 *frame) {
  KomodoHookEntry *entry = find_entry(hook_id);
  if (entry && entry->aarch64_observer && frame)
    entry->aarch64_observer(hook_id, frame, entry->observer_opaque);
  return entry ? entry->trampoline_address : 0;
}

static uint32_t aarch64_movz_x17(uint16_t value) {
  return 0xd2800000u | ((uint32_t)value << 5) | 17u;
}

static uint32_t aarch64_movk_x17(uint16_t value) {
  return 0xf2a00000u | ((uint32_t)value << 5) | 17u;
}

static size_t emit_aarch64_entry_stub(uint8_t *out, uint32_t hook_id) {
  uint32_t low = aarch64_movz_x17((uint16_t)hook_id);
  uint32_t high = aarch64_movk_x17((uint16_t)(hook_id >> 16));
  uint32_t load_common = 0x58000050u;
  uint32_t branch_common = 0xd61f0200u;
  uintptr_t common = (uintptr_t)komodo_hooks_aarch64_entry;
  memcpy(out, &low, sizeof(low));
  memcpy(out + 4, &high, sizeof(high));
  memcpy(out + 8, &load_common, sizeof(load_common));
  memcpy(out + 12, &branch_common, sizeof(branch_common));
  memcpy(out + 16, &common, sizeof(common));
  return 24;
}

static int aarch64_branch(uintptr_t from, uintptr_t to, uint32_t *encoded) {
  int64_t delta = (int64_t)to - (int64_t)from;
  if ((delta & 3) != 0 || delta < -(1LL << 27) || delta >= (1LL << 27))
    return 0;
  *encoded = 0x14000000u | ((uint32_t)(delta >> 2) & 0x03ffffffu);
  return 1;
}

static int aarch64_page_fits(uintptr_t base,
                             const KomodoTrampolineSpecV1 *specs,
                             size_t count) {
  uintptr_t cursor = base;
  for (size_t i = 0; i < count; i++) {
    uintptr_t entry_stub = cursor;
    uintptr_t trampoline = entry_stub + 24;
    uintptr_t continuation = specs[i].hook_address + specs[i].stolen_length;
    uint32_t branch = 0;
    if (!aarch64_branch(specs[i].hook_address, entry_stub, &branch) ||
        !aarch64_branch(trampoline + specs[i].trampoline_length, continuation,
                        &branch))
      return 0;
    cursor = trampoline + specs[i].trampoline_length + 4;
  }
  return 1;
}

static void *allocate_aarch64_page(const KomodoTrampolineSpecV1 *specs,
                                   size_t count, size_t page_bytes) {
  uintptr_t anchor = specs[0].hook_address;
  size_t page_bytes_size = page_size();
  const uintptr_t step = (uintptr_t)8u * 1024u * 1024u;
  for (unsigned attempt = 0; attempt < 31; attempt++) {
    uintptr_t distance = (uintptr_t)(attempt / 2 + 1) * step;
    uintptr_t hint = 0;
    if ((attempt & 1u) == 0) {
      if (anchor > UINTPTR_MAX - distance) continue;
      hint = anchor + distance;
    } else {
      if (anchor <= distance) continue;
      hint = anchor - distance;
    }
    hint &= ~(uintptr_t)(page_bytes_size - 1);
    void *page = allocate_rw_page(hint, page_bytes);
    if (!page) continue;
    if (aarch64_page_fits((uintptr_t)page, specs, count)) return page;
    free_page(page, page_bytes);
  }
  return NULL;
}

static int aarch64_encode_immediate(uint32_t word, uintptr_t target,
                                    uintptr_t pc, uint8_t kind,
                                    uint32_t *encoded) {
  int64_t delta = (int64_t)target - (int64_t)pc;
  uint32_t immediate = 0;
  if (kind == KOMODO_RELOCATION_AARCH64_BRANCH26) {
    if ((delta & 3) != 0 || delta < -(1LL << 27) || delta >= (1LL << 27))
      return 0;
    *encoded = (word & ~0x03ffffffu) |
               ((uint32_t)(delta >> 2) & 0x03ffffffu);
    return 1;
  }
  if (kind == KOMODO_RELOCATION_AARCH64_LITERAL19) {
    unsigned bits = 19u;
    int64_t shifted = delta >> 2;
    int64_t minimum = -(1LL << (bits - 1));
    int64_t maximum = (1LL << (bits - 1)) - 1;
    if ((delta & 3) != 0 || shifted < minimum || shifted > maximum)
      return 0;
    immediate = (uint32_t)shifted & ((1u << bits) - 1u);
    uint32_t mask = 0x7ffffu << 5;
    *encoded = (word & ~mask) | (immediate << 5);
    return 1;
  }
  if (kind == KOMODO_RELOCATION_AARCH64_ADR21 ||
      kind == KOMODO_RELOCATION_AARCH64_ADRP21) {
    unsigned bits = 21u;
    if (kind == KOMODO_RELOCATION_AARCH64_ADR21) {
      delta = (int64_t)target - (int64_t)pc;
      if (delta < -(1LL << 20) || delta >= (1LL << 20)) return 0;
      immediate = (uint32_t)delta & 0x1fffffu;
      *encoded = (word & ~((3u << 29) | (0x7ffffu << 5))) |
                 ((immediate & 3u) << 29) | (((immediate >> 2) & 0x7ffffu) << 5);
      return 1;
    }
    uintptr_t page_target = target & ~(uintptr_t)0xfff;
    uintptr_t page_pc = pc & ~(uintptr_t)0xfff;
    int64_t pages = ((int64_t)page_target - (int64_t)page_pc) >> 12;
    if (pages < -(1LL << (bits - 1)) || pages >= (1LL << (bits - 1)))
      return 0;
    immediate = (uint32_t)pages & 0x1fffffu;
    *encoded = (word & ~((3u << 29) | (0x7ffffu << 5))) |
               ((immediate & 3u) << 29) | (((immediate >> 2) & 0x7ffffu) << 5);
    return 1;
  }
  return 0;
}

static int write_aarch64_trampoline(uint8_t *out, uintptr_t trampoline,
                                    uintptr_t continuation,
                                    const KomodoTrampolineSpecV1 *spec) {
  size_t source = 0;
  size_t destination = 0;
  while (source < spec->trampoline_length) {
    uint32_t word = 0;
    memcpy(&word, spec->trampoline_bytes + source, sizeof(word));
    const KomodoRelocationV1 *relocation = NULL;
    for (uint16_t i = 0; i < spec->relocation_count; i++) {
      if (spec->relocations[i].offset == source) {
        relocation = &spec->relocations[i];
        break;
      }
    }
    uintptr_t pc = trampoline + destination;
    if (relocation &&
        (relocation->kind == KOMODO_RELOCATION_AARCH64_CONDITIONAL_EXPAND ||
         relocation->kind == KOMODO_RELOCATION_AARCH64_TEST_EXPAND)) {
      uint32_t skip = word;
      if (relocation->kind == KOMODO_RELOCATION_AARCH64_CONDITIONAL_EXPAND) {
        if ((word & 0xff000010u) == 0x54000000u)
          skip = (word & 0xff000010u) | (2u << 5) | ((word ^ 1u) & 0xfu);
        else if ((word & 0x7e000000u) == 0x34000000u)
          skip = ((word ^ (1u << 24)) & ~(0x7ffffu << 5)) | (2u << 5);
        else
          return 0;
      } else {
        if ((word & 0x7e000000u) != 0x36000000u) return 0;
        skip = ((word ^ (1u << 24)) & ~(0x3fffu << 5)) | (2u << 5);
      }
      uint32_t branch = 0;
      if (!aarch64_branch(pc + 4, (uintptr_t)relocation->target, &branch))
        return 0;
      memcpy(out + destination, &skip, sizeof(skip));
      memcpy(out + destination + 4, &branch, sizeof(branch));
      destination += 8;
    } else {
      if (relocation &&
          !aarch64_encode_immediate(word, (uintptr_t)relocation->target, pc,
                                    relocation->kind, &word))
        return 0;
      memcpy(out + destination, &word, sizeof(word));
      destination += sizeof(word);
    }
    source += sizeof(word);
  }
  uint32_t back = 0;
  if (!aarch64_branch(trampoline + destination, continuation, &back)) return 0;
  memcpy(out + destination, &back, sizeof(back));
  return 1;
}
#endif

static void emit_detour(uint8_t *out, uintptr_t target) {
  out[0] = 0xff;
  out[1] = 0x25;
  memset(out + 2, 0, 4);
  write_le64(out + 6, (uint64_t)target);
}

static int relocations_fit(uintptr_t base, const KomodoTrampolineSpecV1 *specs,
                           size_t count) {
  uintptr_t cursor = base;
  for (size_t i = 0; i < count; i++) {
    const KomodoTrampolineSpecV1 *spec = &specs[i];
    uintptr_t trampoline = cursor + x64_entry_stub_size();
    for (uint16_t r = 0; r < spec->relocation_count; r++) {
      const KomodoRelocationV1 *rel = &spec->relocations[r];
      int64_t next = (int64_t)(trampoline + rel->offset + rel->width);
      uintptr_t target_address = rel->kind == KOMODO_RELOCATION_INTERNAL_REL32
                                     ? trampoline + (uintptr_t)rel->target
                                     : (uintptr_t)rel->target;
      int64_t displacement = (int64_t)target_address - next;
      if (displacement < -2147483648LL || displacement > 2147483647LL)
        return 0;
    }
    cursor += (uintptr_t)x64_entry_stub_size() + spec->trampoline_length +
              KOMODO_DETOUR_SIZE;
  }
  return 1;
}

static void *allocate_trampoline_page(const KomodoTrampolineSpecV1 *specs,
                                      size_t count, size_t page_bytes) {
  const uintptr_t anchor = specs[0].hook_address;
  const uintptr_t step = (uintptr_t)64u * 1024u * 1024u;
  for (unsigned attempt = 0; attempt < 32; attempt++) {
    uintptr_t distance = (uintptr_t)(attempt / 2 + 1) * step;
    uintptr_t hint = 0;
    if ((attempt & 1u) == 0) {
      if (anchor > UINTPTR_MAX - distance)
        continue;
      hint = anchor + distance;
    } else {
      if (anchor <= distance)
        continue;
      hint = anchor - distance;
    }
    hint &= ~(uintptr_t)(page_size() - 1);
    void *page = allocate_rw_page(hint, page_bytes);
    if (!page)
      continue;
    if (relocations_fit((uintptr_t)page, specs, count))
      return page;
    free_page(page, page_bytes);
  }
  return NULL;
}

KomodoStatus komodo_hooks_set_profile(const uint8_t sha256[32]) {
  if (!sha256)
    return KOMODO_BAD_ARGUMENT;
  memcpy(g_profile_sha256, sha256, 32);
  return KOMODO_OK;
}

KomodoStatus komodo_hooks_register(uint32_t hook_id, const char *id,
                                   const char *api, const char *label,
                                   const char *binary_symbol,
                                   const char *abi_json, uintptr_t address,
                                   KomodoHookHandlerFn handler) {
  if (!hook_id || !id || !id[0] || !api || !api[0] || !label || !label[0] ||
      !address || !handler)
    return KOMODO_BAD_ARGUMENT;
  if (g_entry_count >= KOMODO_MAX_BINDINGS)
    return KOMODO_INTERNAL_ERROR;
  if (find_entry(hook_id))
    return KOMODO_DENIED;
  for (size_t i = 0; i < g_entry_count; i++) {
    if (strcmp(g_entries[i].id, id) == 0)
      return KOMODO_DENIED;
    if (g_entries[i].address == address)
      return KOMODO_DENIED;
  }
  KomodoHookEntry *entry = &g_entries[g_entry_count];
  memset(entry, 0, sizeof(*entry));
  entry->hook_id = hook_id;
  entry->address = address;
  entry->id = id;
  entry->api = api;
  entry->label = label;
  entry->binary_symbol = binary_symbol;
  entry->abi_json = abi_json;
  entry->handler = handler;
  g_bindings[g_entry_count].id = id;
  g_bindings[g_entry_count].api = api;
  g_bindings[g_entry_count].label = label;
  g_bindings[g_entry_count].binary_symbol = binary_symbol;
  g_bindings[g_entry_count].abi_json = abi_json;
  g_bindings[g_entry_count].hook_id = hook_id;
  g_bindings[g_entry_count].address = address;
  g_bindings[g_entry_count].confidence = KOMODO_HOOK_CONFIDENCE_UNIQUE;
  g_entry_count++;
  return KOMODO_OK;
}

KomodoStatus komodo_hooks_set_entry_observer(uint32_t hook_id,
                                             KomodoHookEntryObserverFn observer,
                                             void *opaque) {
  KomodoHookEntry *entry = find_entry(hook_id);
  if (!entry || !observer)
    return KOMODO_BAD_ARGUMENT;
  if (entry->installed)
    return KOMODO_DENIED;
  entry->observer = observer;
  entry->observer_opaque = opaque;
  return KOMODO_OK;
}

KomodoStatus komodo_hooks_set_aarch64_entry_observer(
    uint32_t hook_id, KomodoAarch64HookEntryObserverFn observer, void *opaque) {
  KomodoHookEntry *entry = find_entry(hook_id);
  if (!entry || !observer) return KOMODO_BAD_ARGUMENT;
  if (entry->installed) return KOMODO_DENIED;
  entry->aarch64_observer = observer;
  entry->observer_opaque = opaque;
  return KOMODO_OK;
}

KomodoStatus komodo_hooks_bind(uint32_t hook_id) {
  KomodoHookEntry *entry = find_entry(hook_id);
  if (!entry)
    return KOMODO_NOT_FOUND;
  entry->bound = 1;
  return KOMODO_OK;
}

const KomodoHookBindingV1 *komodo_hooks_bindings(size_t *count) {
  if (count)
    *count = g_entry_count;
  return g_bindings;
}

static void uninstall_locked(void) {
  for (size_t i = 0; i < g_entry_count; i++) {
    KomodoHookEntry *entry = &g_entries[i];
    entry->bound = 0;
    if (!entry->installed)
      continue;
    if (make_code_writable(entry->address) == 0) {
      memcpy((void *)entry->address, entry->original, entry->stolen_length);
      restore_code_protection(entry->address);
      flush_code(entry->address, entry->stolen_length);
    }
    entry->installed = 0;
    entry->trampoline_address = 0;
  }
  if (g_trampoline_page) {
    free_page(g_trampoline_page, g_trampoline_page_size);
    g_trampoline_page = NULL;
    g_trampoline_page_size = 0;
  }
}

#if defined(__aarch64__)
static size_t aarch64_trampoline_size(const KomodoTrampolineSpecV1 *spec) {
  size_t size = spec->trampoline_length + sizeof(uint32_t);
  for (uint16_t i = 0; i < spec->relocation_count; i++) {
    uint8_t kind = spec->relocations[i].kind;
    if (kind == KOMODO_RELOCATION_AARCH64_CONDITIONAL_EXPAND ||
        kind == KOMODO_RELOCATION_AARCH64_TEST_EXPAND)
      size += sizeof(uint32_t);
  }
  return size;
}

static KomodoStatus install_aarch64(const KomodoTrampolineSpecV1 *specs,
                                    size_t count) {
  size_t total = 0;
  for (size_t i = 0; i < count; i++) {
    const KomodoTrampolineSpecV1 *spec = &specs[i];
    KomodoHookEntry *entry = find_entry(spec->hook_id);
    if (!spec->stolen_bytes || !spec->trampoline_bytes ||
        spec->stolen_length < sizeof(uint32_t) ||
        (spec->stolen_length & 3u) ||
        spec->trampoline_length != spec->stolen_length ||
        spec->trampoline_length > KOMODO_MAX_TRAMPOLINE_CODE ||
        (spec->relocation_count && !spec->relocations) || !entry ||
        entry->address != spec->hook_address || entry->installed ||
        !entry->aarch64_observer)
      return KOMODO_BAD_ARGUMENT;
    if (spec->hook_address > UINTPTR_MAX - spec->stolen_length)
      return KOMODO_NOT_READY;
    const uint8_t *expected = spec->expected_current_bytes
                                  ? spec->expected_current_bytes
                                  : spec->stolen_bytes;
    if (memcmp((const void *)spec->hook_address, expected,
               spec->stolen_length) != 0)
      return KOMODO_NOT_READY;
    for (uint16_t r = 0; r < spec->relocation_count; r++) {
      const KomodoRelocationV1 *rel = &spec->relocations[r];
      if (rel->width != sizeof(uint32_t) || (rel->offset & 3u) ||
          (size_t)rel->offset + rel->width > spec->trampoline_length ||
          rel->kind < KOMODO_RELOCATION_AARCH64_BRANCH26 ||
          rel->kind > KOMODO_RELOCATION_AARCH64_LITERAL19)
        return KOMODO_BAD_ARGUMENT;
    }
    for (size_t j = 0; j < i; j++) {
      uintptr_t prior_end = specs[j].hook_address + specs[j].stolen_length;
      uintptr_t current_end = spec->hook_address + spec->stolen_length;
      if (specs[j].hook_id == spec->hook_id ||
          (spec->hook_address < prior_end && specs[j].hook_address < current_end))
        return KOMODO_DENIED;
    }
    size_t need = 24 + aarch64_trampoline_size(spec);
    if (total > SIZE_MAX - need) return KOMODO_BAD_ARGUMENT;
    total += need;
  }
  size_t granularity = page_size();
  size_t page_bytes = ((total + granularity - 1) / granularity) * granularity;
  void *page = allocate_aarch64_page(specs, count, page_bytes);
  if (!page) return KOMODO_INTERNAL_ERROR;
  g_trampoline_page = page;
  g_trampoline_page_size = page_bytes;
  uintptr_t cursor = (uintptr_t)page;
  for (size_t i = 0; i < count; i++) {
    const KomodoTrampolineSpecV1 *spec = &specs[i];
    KomodoHookEntry *entry = find_entry(spec->hook_id);
    uint8_t *stub = (uint8_t *)cursor;
    uintptr_t trampoline_address = cursor + 24;
    uint8_t *trampoline = (uint8_t *)trampoline_address;
    uint32_t branch = 0;
    emit_aarch64_entry_stub(stub, spec->hook_id);
    if (!write_aarch64_trampoline(
            trampoline, trampoline_address,
            spec->hook_address + spec->stolen_length, spec) ||
        !aarch64_branch(spec->hook_address, cursor, &branch))
      goto fail_aarch64;
    if (make_code_writable(entry->address) != 0) goto fail_aarch64;
    memcpy(entry->original,
           spec->expected_current_bytes ? spec->expected_current_bytes
                                        : spec->stolen_bytes,
           spec->stolen_length);
    for (uint16_t offset = 0; offset < spec->stolen_length; offset += 4) {
      uint32_t nop = 0xd503201fu;
      memcpy((void *)(entry->address + offset), &nop, sizeof(nop));
    }
    memcpy((void *)entry->address, &branch, sizeof(branch));
    entry->stolen_length = spec->stolen_length;
    entry->trampoline_address = trampoline_address;
    entry->installed = 1;
    flush_code(entry->address, spec->stolen_length);
    if (restore_code_protection(entry->address) != 0) goto fail_aarch64;
    flush_code(trampoline_address, aarch64_trampoline_size(spec));
    cursor += 24 + aarch64_trampoline_size(spec);
  }
  if (set_memory_protection((uintptr_t)page, page_bytes, 0, 1) != 0)
    goto fail_aarch64;
  return KOMODO_OK;
fail_aarch64:
  uninstall_locked();
  return KOMODO_INTERNAL_ERROR;
}
#endif

KomodoStatus komodo_hooks_install(const KomodoTrampolineSpecV1 *specs,
                                  size_t count) {
  if (!count || !specs)
    return KOMODO_BAD_ARGUMENT;
#if defined(__aarch64__)
  return install_aarch64(specs, count);
#elif !defined(__x86_64__)
  (void)specs;
  (void)count;
  return KOMODO_NOT_READY;
#endif
  size_t total = 0;
  for (size_t i = 0; i < count; i++) {
    const KomodoTrampolineSpecV1 *spec = &specs[i];
    if (!spec->stolen_bytes || !spec->trampoline_bytes ||
        spec->trampoline_length < spec->stolen_length ||
        spec->trampoline_length > KOMODO_MAX_TRAMPOLINE_CODE ||
        spec->stolen_length < KOMODO_DETOUR_SIZE ||
        spec->stolen_length > KOMODO_MAX_STOLEN ||
        (spec->relocation_count && !spec->relocations))
      return KOMODO_BAD_ARGUMENT;
    KomodoHookEntry *entry = find_entry(spec->hook_id);
    if (!entry || entry->address != spec->hook_address || entry->installed ||
        !entry->observer)
      return KOMODO_DENIED;
    if (spec->hook_address > UINTPTR_MAX - spec->stolen_length)
      return KOMODO_NOT_READY;
    const uint8_t *current = (const uint8_t *)spec->hook_address;
    if (memcmp(current, spec->stolen_bytes, spec->stolen_length) != 0 &&
        (!spec->expected_current_bytes ||
         memcmp(current, spec->expected_current_bytes, spec->stolen_length) !=
             0))
      return KOMODO_NOT_READY;
    for (uint16_t r = 0; r < spec->relocation_count; r++) {
      const KomodoRelocationV1 *rel = &spec->relocations[r];
      if (rel->width != 4 ||
          (size_t)rel->offset + rel->width > spec->trampoline_length ||
          (rel->kind != KOMODO_RELOCATION_RIP_RELATIVE &&
           rel->kind != KOMODO_RELOCATION_REL32 &&
           rel->kind != KOMODO_RELOCATION_INTERNAL_REL32) ||
          (rel->kind == KOMODO_RELOCATION_INTERNAL_REL32 &&
           rel->target >= spec->trampoline_length))
        return KOMODO_BAD_ARGUMENT;
    }
    for (size_t j = 0; j < i; j++) {
      const KomodoTrampolineSpecV1 *prior = &specs[j];
      uintptr_t prior_end = prior->hook_address + prior->stolen_length;
      uintptr_t spec_end = spec->hook_address + spec->stolen_length;
      if (prior->hook_id == spec->hook_id ||
          (spec->hook_address < prior_end && prior->hook_address < spec_end))
        return KOMODO_DENIED;
    }
    size_t stub_size = x64_entry_stub_size();
    if (stub_size > KOMODO_X64_ENTRY_STUB_MAX ||
        total > SIZE_MAX - stub_size - (size_t)spec->trampoline_length -
                    KOMODO_DETOUR_SIZE)
      return KOMODO_BAD_ARGUMENT;
    total += stub_size + (size_t)spec->trampoline_length + KOMODO_DETOUR_SIZE;
  }
  size_t granularity = page_size();
  size_t page_bytes = ((total + granularity - 1) / granularity) * granularity;
  void *page = allocate_trampoline_page(specs, count, page_bytes);
  if (!page)
    return KOMODO_INTERNAL_ERROR;
  g_trampoline_page = page;
  g_trampoline_page_size = page_bytes;
  uintptr_t cursor = (uintptr_t)page;
  for (size_t i = 0; i < count; i++) {
    const KomodoTrampolineSpecV1 *spec = &specs[i];
    KomodoHookEntry *entry = find_entry(spec->hook_id);
    uint8_t *entry_stub = (uint8_t *)cursor;
    uint8_t *trampoline = entry_stub + x64_entry_stub_size();
    memcpy(trampoline, spec->trampoline_bytes, spec->trampoline_length);
    for (uint16_t r = 0; r < spec->relocation_count; r++) {
      const KomodoRelocationV1 *rel = &spec->relocations[r];
      int64_t next =
          (int64_t)((uintptr_t)trampoline + rel->offset + rel->width);
      uintptr_t target_address =
          rel->kind == KOMODO_RELOCATION_INTERNAL_REL32
              ? (uintptr_t)trampoline + (uintptr_t)rel->target
              : (uintptr_t)rel->target;
      int64_t displacement = (int64_t)target_address - next;
      if (displacement < -2147483648LL || displacement > 2147483647LL)
        goto fail;
      write_le32(trampoline + rel->offset, (int32_t)displacement);
    }
    emit_detour(trampoline + spec->trampoline_length,
                entry->address + spec->stolen_length);
    if (emit_x64_entry_stub(entry_stub, spec->hook_id, (uintptr_t)trampoline) !=
        x64_entry_stub_size())
      goto fail;
    if (make_code_writable(entry->address) != 0)
      goto fail;
    memcpy(entry->original, spec->stolen_bytes, spec->stolen_length);
    emit_detour((uint8_t *)entry->address, (uintptr_t)entry_stub);
    entry->stolen_length = spec->stolen_length;
    entry->trampoline_address = (uintptr_t)trampoline;
    entry->installed = 1;
    flush_code(entry->address, spec->stolen_length);
    if (restore_code_protection(entry->address) != 0)
      goto fail;
    cursor += x64_entry_stub_size() + (size_t)spec->trampoline_length +
              KOMODO_DETOUR_SIZE;
  }
  if (set_memory_protection((uintptr_t)page, page_bytes, 0, 1) != 0)
    goto fail;
  return KOMODO_OK;
fail:
  uninstall_locked();
  return KOMODO_INTERNAL_ERROR;
}

KomodoStatus komodo_hooks_uninstall(void) {
  uninstall_locked();
  return KOMODO_OK;
}

void *komodo_hooks_original(uint32_t hook_id) {
  KomodoHookEntry *entry = find_entry(hook_id);
  if (!entry || !entry->installed || !entry->trampoline_address)
    return NULL;
  return (void *)entry->trampoline_address;
}

static KomodoStatus hooks_call(uint32_t hook_id, KomodoSlice payload,
                               KomodoMutableSlice *response) {
  if (!response || (payload.length && !payload.data) ||
      (response->length && !response->data))
    return KOMODO_BAD_ARGUMENT;
  KomodoHookEntry *entry = find_entry(hook_id);
  if (!entry)
    return KOMODO_NOT_FOUND;
  if ((!entry->installed && !entry->bound) || !entry->handler)
    return KOMODO_NOT_READY;
  response->length = 0;
  return entry->handler(hook_id, payload, response);
}

static KomodoStatus hooks_subscribe(uint32_t hook_id, KomodoEventFn callback,
                                    void *opaque, uint64_t *token_out) {
  if (!callback || !token_out)
    return KOMODO_BAD_ARGUMENT;
  if (!find_entry(hook_id))
    return KOMODO_NOT_FOUND;
  for (size_t i = 0; i < KOMODO_MAX_SUBSCRIPTIONS; i++) {
    KomodoHookSubscription *slot = &g_subscriptions[i];
    if (slot->active)
      continue;
    slot->active = 1;
    slot->hook_id = hook_id;
    slot->callback = callback;
    slot->opaque = opaque;
    slot->token = g_next_token++;
    *token_out = slot->token;
    return KOMODO_OK;
  }
  return KOMODO_INTERNAL_ERROR;
}

static KomodoStatus hooks_unsubscribe(uint64_t token) {
  for (size_t i = 0; i < KOMODO_MAX_SUBSCRIPTIONS; i++) {
    if (g_subscriptions[i].active && g_subscriptions[i].token == token) {
      g_subscriptions[i].active = 0;
      g_subscriptions[i].callback = NULL;
      g_subscriptions[i].opaque = NULL;
      return KOMODO_OK;
    }
  }
  return KOMODO_NOT_FOUND;
}

KomodoStatus komodo_hooks_emit(uint32_t hook_id, KomodoSlice payload) {
  if (payload.length && !payload.data)
    return KOMODO_BAD_ARGUMENT;
  if (g_event_emitter)
    g_event_emitter(hook_id, payload, g_event_emitter_opaque);
  int delivered = 0;
  for (size_t i = 0; i < KOMODO_MAX_SUBSCRIPTIONS; i++) {
    KomodoHookSubscription *slot = &g_subscriptions[i];
    if (slot->active && slot->hook_id == hook_id) {
      slot->callback(slot->token, payload, slot->opaque);
      delivered++;
    }
  }
  return delivered ? KOMODO_OK : KOMODO_NOT_FOUND;
}

void komodo_hooks_set_event_emitter(KomodoEventEmitterFn emitter,
                                    void *opaque) {
  g_event_emitter = emitter;
  g_event_emitter_opaque = opaque;
}

static const KomodoHooksV1 g_hooks_v1 = {
    KOMODO_HOOKS_ABI_VERSION, sizeof(KomodoHooksV1), {0}, hooks_call,
    hooks_subscribe,          hooks_unsubscribe,
};

const KomodoHooksV1 *komodo_hooks_v1(void) {
  static KomodoHooksV1 table;
  table = g_hooks_v1;
  memcpy(table.profile_sha256, g_profile_sha256, 32);
  return &table;
}
