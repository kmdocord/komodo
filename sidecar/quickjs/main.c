#include "bridge.h"
#include "sha256.h"

#include "quickjs-libc.h"
#include "quickjs.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <sys/types.h>
#else
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#else
#include <link.h>
#endif
#include <poll.h>
#include <pthread.h>
#include <unistd.h>
#endif
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define close _close
#define dup _dup
#define dup2 _dup2
#define read _read
#define write _write
#define STDIN_FILENO 0
#define STDOUT_FILENO 1
#endif

#define KOMODO_MAX_FRAME (8u * 1024u * 1024u)
#define KOMODO_IPC_BUFFER 65536u

typedef struct KomodoPendingResponse {
  uint32_t id;
  int ok;
  uint8_t *data;
  size_t length;
  struct KomodoPendingResponse *next;
} KomodoPendingResponse;

typedef struct KomodoIpcStream {
  int fd_in;
  int fd_out;
  KomodoBridge *bridge;
  uint32_t next_id;
  KomodoPendingResponse *pending;
  uint8_t buffer[KOMODO_IPC_BUFFER];
  size_t head;
  size_t tail;
  int closed;
  int shutdown;
} KomodoIpcStream;

static KomodoIpcStream *g_ipc = NULL;
static KomodoBridge *g_runtime_bridge = NULL;
static int g_loaded_main_found = 0;
static JSValue json_get(JSContext *ctx, JSValueConst object, const char *key);
void komodo_embedded_signal_ready(int status) __attribute__((weak));
void komodo_embedded_set_hook_count(int count) __attribute__((weak));
void komodo_embedded_set_generation(long long generation)
    __attribute__((weak));

#if defined(_WIN32)
static uintptr_t loaded_main_bias(void) {
  uint8_t *base = (uint8_t *)GetModuleHandleW(NULL);
  if (!base) return 0;
  const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)base;
  if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return 0;
  const IMAGE_NT_HEADERS64 *nt =
      (const IMAGE_NT_HEADERS64 *)(base + (size_t)dos->e_lfanew);
  if (nt->Signature != IMAGE_NT_SIGNATURE ||
      nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    return 0;
  g_loaded_main_found = 1;
  return (uintptr_t)base - (uintptr_t)nt->OptionalHeader.ImageBase;
}
#elif defined(__linux__) || defined(__ANDROID__)
typedef struct KomodoLoadedMain {
  uintptr_t bias;
  int found;
} KomodoLoadedMain;

static int find_loaded_main(struct dl_phdr_info *info, size_t size,
                            void *opaque) {
  (void)size;
  KomodoLoadedMain *result = opaque;
  if (!info->dlpi_name || !info->dlpi_name[0]) {
    result->bias = (uintptr_t)info->dlpi_addr;
    result->found = 1;
    return 1;
  }
  return 0;
}

static uintptr_t loaded_main_bias(void) {
  KomodoLoadedMain result = {0, 0};
  dl_iterate_phdr(find_loaded_main, &result);
  g_loaded_main_found = result.found;
  return result.found ? result.bias : 0;
}
#elif defined(__APPLE__)
static uintptr_t loaded_main_bias(void) {
  g_loaded_main_found = 1;
  return (uintptr_t)_dyld_get_image_vmaddr_slide(0);
}
#endif

static KomodoStatus embedded_ipc_send(const char *name, KomodoSlice payload,
                                      KomodoMutableSlice *response,
                                      void *opaque) {
  (void)opaque;
  if (!g_runtime_bridge || !response) return KOMODO_NOT_READY;
  response->length = 0;
  return komodo_bridge_deliver_ipc_event(g_runtime_bridge, name, payload);
}

static uint64_t invoke_sysv(uintptr_t target, const uint64_t args[6],
                            size_t count) {
  switch (count) {
  case 0: return ((uint64_t (*)(void))target)();
  case 1: return ((uint64_t (*)(uint64_t))target)(args[0]);
  case 2: return ((uint64_t (*)(uint64_t, uint64_t))target)(args[0], args[1]);
  case 3: return ((uint64_t (*)(uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2]);
  case 4: return ((uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3]);
  case 5: return ((uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4]);
  case 6: return ((uint64_t (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4], args[5]);
  default: return 0;
  }
}

static void invoke_sysv_void(uintptr_t target, const uint64_t args[6],
                             size_t count) {
  switch (count) {
  case 0: ((void (*)(void))target)(); break;
  case 1: ((void (*)(uint64_t))target)(args[0]); break;
  case 2: ((void (*)(uint64_t, uint64_t))target)(args[0], args[1]); break;
  case 3: ((void (*)(uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2]); break;
  case 4: ((void (*)(uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3]); break;
  case 5: ((void (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4]); break;
  case 6: ((void (*)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4], args[5]); break;
  default: break;
  }
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define KOMODO_MS_ABI __attribute__((ms_abi))
#else
#define KOMODO_MS_ABI
#endif

static uint64_t invoke_win64(uintptr_t target, const uint64_t args[6],
                             size_t count) {
  switch (count) {
  case 0: return ((uint64_t(KOMODO_MS_ABI *)(void))target)();
  case 1: return ((uint64_t(KOMODO_MS_ABI *)(uint64_t))target)(args[0]);
  case 2: return ((uint64_t(KOMODO_MS_ABI *)(uint64_t, uint64_t))target)(args[0], args[1]);
  case 3: return ((uint64_t(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2]);
  case 4: return ((uint64_t(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3]);
  case 5: return ((uint64_t(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4]);
  case 6: return ((uint64_t(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4], args[5]);
  default: return 0;
  }
}

static void invoke_win64_void(uintptr_t target, const uint64_t args[6],
                              size_t count) {
  switch (count) {
  case 0: ((void(KOMODO_MS_ABI *)(void))target)(); break;
  case 1: ((void(KOMODO_MS_ABI *)(uint64_t))target)(args[0]); break;
  case 2: ((void(KOMODO_MS_ABI *)(uint64_t, uint64_t))target)(args[0], args[1]); break;
  case 3: ((void(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2]); break;
  case 4: ((void(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3]); break;
  case 5: ((void(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4]); break;
  case 6: ((void(KOMODO_MS_ABI *)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t))target)(args[0], args[1], args[2], args[3], args[4], args[5]); break;
  default: break;
  }
}

static int abi_integer(JSContext *ctx, JSValueConst value, const char *type,
                       uint64_t *out) {
  if (strcmp(type, "bool") == 0) {
    if (!JS_IsBool(value)) return -1;
    *out = (uint64_t)(JS_ToBool(ctx, value) == 1);
    return 0;
  }
  if (strcmp(type, "pointer") == 0) {
    if (!JS_IsString(value)) return -1;
    const char *text = JS_ToCString(ctx, value);
    if (!text) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(text, &end, 0);
    int valid = errno == 0 && end && *end == '\0' &&
                (text[0] == '0' && (text[1] == 'x' || text[1] == 'X'));
    JS_FreeCString(ctx, text);
    if (!valid) return -1;
    *out = (uint64_t)parsed;
    return 0;
  }
  if (strcmp(type, "u64") == 0 || strcmp(type, "i64") == 0) {
    if (!JS_IsString(value)) return -1;
    const char *text = JS_ToCString(ctx, value);
    if (!text) return -1;
    errno = 0;
    char *end = NULL;
    int valid = 0;
    int base = text[0] == '0' && (text[1] == 'x' || text[1] == 'X') ? 0 : 10;
    if (strcmp(type, "u64") == 0) {
      if (text[0] == '-' || text[0] == '+' || text[0] == '\0') {
        JS_FreeCString(ctx, text);
        return -1;
      }
      unsigned long long parsed = strtoull(text, &end, base);
      valid = errno == 0 && end && end != text && *end == '\0';
      if (valid) *out = (uint64_t)parsed;
    } else {
      long long parsed = strtoll(text, &end, base);
      valid = errno == 0 && end && end != text && *end == '\0';
      if (valid) *out = (uint64_t)(int64_t)parsed;
    }
    JS_FreeCString(ctx, text);
    return valid ? 0 : -1;
  }
  double numeric = 0;
  if (!JS_IsNumber(value) || JS_ToFloat64(ctx, &numeric, value) < 0 ||
      !isfinite(numeric) ||
      trunc(numeric) != numeric)
    return -1;
  int64_t parsed = 0;
  if (JS_ToInt64(ctx, &parsed, value) < 0) return -1;
  if (strcmp(type, "u32") == 0) {
    if (parsed < 0 || (uint64_t)parsed > UINT32_MAX) return -1;
    *out = (uint32_t)parsed;
    return 0;
  }
  if (strcmp(type, "i32") == 0) {
    if (parsed < INT32_MIN || parsed > INT32_MAX) return -1;
    *out = (uint64_t)(int64_t)(int32_t)parsed;
    return 0;
  }
  return -1;
}

static KomodoStatus runtime_hook_handler(uint32_t hook_id,
                                         const char *hook_name,
                                         KomodoSlice payload,
                                         KomodoMutableSlice *response,
                                         void *opaque) {
  JSContext *ctx = opaque;
  if (!ctx || !hook_name || !response || (payload.length && !payload.data))
    return KOMODO_BAD_ARGUMENT;
  size_t binding_count = 0;
  const KomodoHookBindingV1 *bindings = komodo_hooks_bindings(&binding_count);
  const KomodoHookBindingV1 *binding = NULL;
  for (size_t i = 0; i < binding_count; i++) {
    if (bindings[i].hook_id == hook_id) {
      binding = &bindings[i];
      break;
    }
  }
  if (!binding || !binding->abi_json)
    return KOMODO_NOT_FOUND;
  JSValue abi = JS_ParseJSON(ctx, binding->abi_json, strlen(binding->abi_json),
                             "<komodo-hook-abi>");
  if (JS_IsException(abi)) return KOMODO_BAD_ARGUMENT;
  JSValue callable = json_get(ctx, abi, "callable");
  int can_call = JS_ToBool(ctx, callable) == 1;
  JS_FreeValue(ctx, callable);
  if (!can_call) {
    JS_FreeValue(ctx, abi);
    KomodoStatus emitted = komodo_hooks_emit(hook_id, payload);
    return emitted == KOMODO_NOT_FOUND ? KOMODO_OK : emitted;
  }
  JSValue entry_value = json_get(ctx, abi, "entry");
  int is_entry = JS_ToBool(ctx, entry_value) == 1;
  JS_FreeValue(ctx, entry_value);
  if (!is_entry) {
    JS_FreeValue(ctx, abi);
    return KOMODO_DENIED;
  }

  JSValue convention_value = json_get(ctx, abi, "convention");
  const char *convention = JS_ToCString(ctx, convention_value);
  int is_sysv = convention && strcmp(convention, "sysv64") == 0;
  int is_win64 = convention && strcmp(convention, "win64") == 0;
  JS_FreeCString(ctx, convention);
  JS_FreeValue(ctx, convention_value);
  JSValue types = json_get(ctx, abi, "arguments");
  int64_t count = 0;
  JSValue input = JS_ParseJSON(ctx, (const char *)payload.data, payload.length,
                               "<komodo-hook-arguments>");
  if ((!is_sysv && !is_win64) || !JS_IsArray(types) ||
      JS_GetLength(ctx, types, &count) < 0 || count < 0 || count > 6 ||
      !JS_IsArray(input)) {
    JS_FreeValue(ctx, input);
    JS_FreeValue(ctx, types);
    JS_FreeValue(ctx, abi);
    return KOMODO_BAD_ARGUMENT;
  }
  int64_t input_count = 0;
  if (JS_GetLength(ctx, input, &input_count) < 0 || input_count != count) {
    JS_FreeValue(ctx, input);
    JS_FreeValue(ctx, types);
    JS_FreeValue(ctx, abi);
    return KOMODO_BAD_ARGUMENT;
  }
  uint64_t args[6] = {0};
  for (int64_t i = 0; i < count; i++) {
    JSValue type_value = JS_GetPropertyUint32(ctx, types, (uint32_t)i);
    const char *type = JS_ToCString(ctx, type_value);
    JSValue argument = JS_GetPropertyUint32(ctx, input, (uint32_t)i);
    int valid = type && abi_integer(ctx, argument, type, &args[i]) == 0;
    JS_FreeValue(ctx, argument);
    JS_FreeCString(ctx, type);
    JS_FreeValue(ctx, type_value);
    if (!valid) {
      JS_FreeValue(ctx, input);
      JS_FreeValue(ctx, types);
      JS_FreeValue(ctx, abi);
      return KOMODO_BAD_ARGUMENT;
    }
  }
  JSValue return_type_value = json_get(ctx, abi, "returns");
  const char *return_type = JS_ToCString(ctx, return_type_value);
  int valid_return = return_type &&
                     (strcmp(return_type, "void") == 0 ||
                      strcmp(return_type, "bool") == 0 ||
                      strcmp(return_type, "i32") == 0 ||
                      strcmp(return_type, "u32") == 0 ||
                      strcmp(return_type, "i64") == 0 ||
                      strcmp(return_type, "u64") == 0 ||
                      strcmp(return_type, "pointer") == 0);
  if (!valid_return) {
    JS_FreeCString(ctx, return_type);
    JS_FreeValue(ctx, input);
    JS_FreeValue(ctx, types);
    JS_FreeValue(ctx, return_type_value);
    JS_FreeValue(ctx, abi);
    return KOMODO_BAD_ARGUMENT;
  }
  void *original = komodo_hooks_original(hook_id);
  if (!original) {
    JS_FreeCString(ctx, return_type);
    JS_FreeValue(ctx, input);
    JS_FreeValue(ctx, types);
    JS_FreeValue(ctx, return_type_value);
    JS_FreeValue(ctx, abi);
    return KOMODO_NOT_READY;
  }
  int is_void = strcmp(return_type, "void") == 0;
  uint64_t result = 0;
  if (is_void) {
    if (is_win64) invoke_win64_void((uintptr_t)original, args, (size_t)count);
    else invoke_sysv_void((uintptr_t)original, args, (size_t)count);
  } else {
    result = is_win64
                 ? invoke_win64((uintptr_t)original, args, (size_t)count)
                 : invoke_sysv((uintptr_t)original, args, (size_t)count);
  }
  JS_FreeValue(ctx, input);
  JS_FreeValue(ctx, types);
  JSValue output = JS_UNDEFINED;
  if (return_type && strcmp(return_type, "void") == 0) {
    output = JS_NULL;
  } else if (return_type && strcmp(return_type, "bool") == 0) {
    output = JS_NewBool(ctx, result != 0);
  } else if (return_type && strcmp(return_type, "i32") == 0) {
    output = JS_NewInt32(ctx, (int32_t)result);
  } else if (return_type && strcmp(return_type, "u32") == 0) {
    output = JS_NewUint32(ctx, (uint32_t)result);
  } else if (return_type && strcmp(return_type, "pointer") == 0) {
    char pointer[2 + sizeof(uintptr_t) * 2 + 1];
    snprintf(pointer, sizeof(pointer), "0x%" PRIx64, result);
    output = JS_NewString(ctx, pointer);
  } else if (return_type && strcmp(return_type, "u64") == 0) {
    char integer[32];
    snprintf(integer, sizeof(integer), "%" PRIu64, result);
    output = JS_NewString(ctx, integer);
  } else if (return_type && strcmp(return_type, "i64") == 0) {
    char integer[32];
    snprintf(integer, sizeof(integer), "%" PRId64, (int64_t)result);
    output = JS_NewString(ctx, integer);
  } else {
    JS_FreeCString(ctx, return_type);
    JS_FreeValue(ctx, return_type_value);
    JS_FreeValue(ctx, abi);
    return KOMODO_BAD_ARGUMENT;
  }
  JS_FreeCString(ctx, return_type);
  JS_FreeValue(ctx, return_type_value);
  JS_FreeValue(ctx, abi);
  JSValue encoded = JS_JSONStringify(ctx, output, JS_UNDEFINED, JS_UNDEFINED);
  JS_FreeValue(ctx, output);
  if (JS_IsException(encoded)) return KOMODO_INTERNAL_ERROR;
  size_t encoded_length = 0;
  const char *encoded_text = JS_ToCStringLen(ctx, &encoded_length, encoded);
  if (!encoded_text || encoded_length > response->capacity) {
    JS_FreeCString(ctx, encoded_text);
    JS_FreeValue(ctx, encoded);
    return KOMODO_INTERNAL_ERROR;
  }
  memcpy(response->data, encoded_text, encoded_length);
  response->length = encoded_length;
  JS_FreeCString(ctx, encoded_text);
  JS_FreeValue(ctx, encoded);
  return KOMODO_OK;
}

static void hex_format(const uint8_t bytes[32], char out[65]) {
  static const char digits[] = "0123456789abcdef";
  for (unsigned i = 0; i < 32; i++) {
    out[i * 2] = digits[bytes[i] >> 4];
    out[i * 2 + 1] = digits[bytes[i] & 0x0fu];
  }
  out[64] = '\0';
}

static int hex_decode(const char *hex, size_t length, uint8_t *out,
                      size_t out_length) {
  if (length != out_length * 2)
    return -1;
  for (size_t i = 0; i < out_length; i++) {
    int high = -1;
    int low = -1;
    for (unsigned n = 0; n < 2; n++) {
      char c = hex[i * 2 + n];
      int value = c >= '0' && c <= '9'   ? c - '0'
                  : c >= 'a' && c <= 'f' ? c - 'a' + 10
                  : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                         : -1;
      if (value < 0)
        return -1;
      if (n == 0)
        high = value;
      else
        low = value;
    }
    out[i] = (uint8_t)((high << 4) | low);
  }
  return 0;
}

static JSValue json_get(JSContext *ctx, JSValueConst object, const char *key) {
  if (!JS_IsObject(object))
    return JS_UNDEFINED;
  return JS_GetPropertyStr(ctx, object, key);
}

static int json_hex32(JSContext *ctx, JSValueConst root, const char *key,
                      uint8_t out[32]) {
  JSValue value = json_get(ctx, root, key);
  const char *text = JS_ToCString(ctx, value);
  JS_FreeValue(ctx, value);
  if (!text)
    return -1;
  int ok = hex_decode(text, strlen(text), out, 32) == 0;
  JS_FreeCString(ctx, text);
  return ok ? 0 : -1;
}

static int json_uint32(JSContext *ctx, JSValueConst object, const char *key,
                       uint32_t *out) {
  JSValue value = json_get(ctx, object, key);
  uint32_t parsed = 0;
  int ok = !JS_IsUndefined(value) && JS_ToUint32(ctx, &parsed, value) == 0;
  JS_FreeValue(ctx, value);
  if (!ok)
    return -1;
  *out = parsed;
  return 0;
}

static int json_uintptr_hex(JSContext *ctx, JSValueConst object,
                            const char *key, uintptr_t *out) {
  JSValue value = json_get(ctx, object, key);
  const char *text = JS_ToCString(ctx, value);
  JS_FreeValue(ctx, value);
  if (!text)
    return -1;
  errno = 0;
  char *end = NULL;
  unsigned long long parsed = strtoull(text, &end, 16);
  int ok = text[0] == '0' && (text[1] == 'x' || text[1] == 'X') && end &&
           *end == '\0' && errno == 0 && parsed != 0;
  JS_FreeCString(ctx, text);
  if (!ok)
    return -1;
  *out = (uintptr_t)parsed;
  return 0;
}

static char *json_string_dup(JSContext *ctx, JSValueConst object,
                             const char *key) {
  JSValue value = json_get(ctx, object, key);
  if (JS_IsUndefined(value) || JS_IsNull(value)) {
    JS_FreeValue(ctx, value);
    return NULL;
  }
  const char *text = JS_ToCString(ctx, value);
  JS_FreeValue(ctx, value);
  if (!text)
    return NULL;
  char *copy = strdup(text);
  JS_FreeCString(ctx, text);
  return copy;
}

static char *json_value_stringify(JSContext *ctx, JSValueConst value) {
  if (JS_IsUndefined(value) || JS_IsNull(value))
    return NULL;
  JSValue encoded = JS_JSONStringify(ctx, value, JS_UNDEFINED, JS_UNDEFINED);
  if (JS_IsException(encoded))
    return NULL;
  const char *text = JS_ToCString(ctx, encoded);
  JS_FreeValue(ctx, encoded);
  if (!text)
    return NULL;
  char *copy = strdup(text);
  JS_FreeCString(ctx, text);
  return copy;
}

static JSValue parse_json_file(JSContext *ctx, const char *path,
                               size_t *length_out) {
  size_t length = 0;
  uint8_t *buffer = js_load_file(ctx, &length, path);
  if (!buffer)
    return JS_EXCEPTION;
  JSValue value = JS_ParseJSON(ctx, (const char *)buffer, length, path);
  js_free(ctx, buffer);
  if (length_out)
    *length_out = length;
  return value;
}

static int fill_bindings(JSContext *ctx, JSValueConst root,
                         KomodoBridgeBinding **out, size_t *count_out) {
  JSValue list = json_get(ctx, root, "bindings");
  if (!JS_IsArray(list)) {
    JS_FreeValue(ctx, list);
    return -1;
  }
  int64_t array_length = 0;
  if (JS_GetLength(ctx, list, &array_length) < 0 || array_length <= 0 ||
      array_length > 64) {
    JS_FreeValue(ctx, list);
    return -1;
  }
  uint32_t length = (uint32_t)array_length;
  KomodoBridgeBinding *bindings = calloc(length, sizeof(*bindings));
  if (!bindings) {
    JS_FreeValue(ctx, list);
    return -1;
  }
  for (uint32_t i = 0; i < length; i++) {
    JSValue entry = JS_GetPropertyUint32(ctx, list, i);
    KomodoBridgeBinding *binding = &bindings[i];
    binding->id = json_string_dup(ctx, entry, "id");
    binding->api = json_string_dup(ctx, entry, "api");
    binding->label = json_string_dup(ctx, entry, "label");
    binding->binary_symbol = json_string_dup(ctx, entry, "binarySymbol");
    binding->abi_json = json_value_stringify(ctx, json_get(ctx, entry, "abi"));
    JSValue confidence = json_get(ctx, entry, "confidence");
    const char *confidence_text = JS_ToCString(ctx, confidence);
    JS_FreeValue(ctx, confidence);
    int unique = confidence_text && strcmp(confidence_text, "unique") == 0;
    JS_FreeCString(ctx, confidence_text);
    int ok = unique && binding->id && binding->api && binding->label &&
             json_uint32(ctx, entry, "hookId", &binding->hook_id) == 0 &&
             json_uintptr_hex(ctx, entry, "address", &binding->address) == 0;
    JS_FreeValue(ctx, entry);
    if (!ok) {
      for (uint32_t j = 0; j <= i; j++) {
        free((void *)bindings[j].id);
        free((void *)bindings[j].api);
        free((void *)bindings[j].label);
        free((void *)bindings[j].binary_symbol);
        free((void *)bindings[j].abi_json);
      }
      free(bindings);
      JS_FreeValue(ctx, list);
      return -1;
    }
  }
  JS_FreeValue(ctx, list);
  *out = bindings;
  *count_out = length;
  return 0;
}

static void free_bindings(KomodoBridgeBinding *bindings, size_t count) {
  if (!bindings)
    return;
  for (size_t i = 0; i < count; i++) {
    free((void *)bindings[i].id);
    free((void *)bindings[i].api);
    free((void *)bindings[i].label);
    free((void *)bindings[i].binary_symbol);
    free((void *)bindings[i].abi_json);
  }
  free(bindings);
}

typedef struct KomodoRuntimeHookSet {
  KomodoTrampolineSpecV1 *specs;
  uint8_t **owned_bytes;
  KomodoRelocationV1 **owned_relocations;
  size_t count;
} KomodoRuntimeHookSet;

static int json_array_length(JSContext *ctx, JSValueConst array,
                             uint32_t *length) {
  int64_t parsed = 0;
  if (!JS_IsArray(array) || JS_GetLength(ctx, array, &parsed) < 0 || parsed < 0 ||
      parsed > 64)
    return -1;
  *length = (uint32_t)parsed;
  return 0;
}

static int decode_hex_field(JSContext *ctx, JSValueConst object,
                            const char *key, uint8_t **bytes,
                            size_t *byte_length, size_t maximum) {
  char *hex = json_string_dup(ctx, object, key);
  if (!hex) return -1;
  size_t length = strlen(hex);
  if ((length & 1u) || length / 2 > maximum) {
    free(hex);
    return -1;
  }
  uint8_t *output = malloc(length / 2 ? length / 2 : 1);
  if (!output || hex_decode(hex, length, output, length / 2) != 0) {
    free(output);
    free(hex);
    return -1;
  }
  free(hex);
  *bytes = output;
  *byte_length = length / 2;
  return 0;
}

static int json_uint16(JSContext *ctx, JSValueConst object, const char *key,
                       uint16_t *out) {
  uint32_t value = 0;
  if (json_uint32(ctx, object, key, &value) != 0 || value > UINT16_MAX)
    return -1;
  *out = (uint16_t)value;
  return 0;
}

static int parse_relocations(JSContext *ctx, JSValueConst patch,
                             KomodoRelocationV1 **out, uint16_t *count_out,
                             uintptr_t bias) {
  JSValue list = json_get(ctx, patch, "relocations");
  uint32_t count = 0;
  if (json_array_length(ctx, list, &count) != 0) {
    JS_FreeValue(ctx, list);
    return -1;
  }
  KomodoRelocationV1 *items = calloc(count ? count : 1, sizeof(*items));
  if (!items) {
    JS_FreeValue(ctx, list);
    return -1;
  }
  for (uint32_t i = 0; i < count; i++) {
    JSValue item = JS_GetPropertyUint32(ctx, list, i);
    uint32_t offset = 0;
    uint32_t width = 0;
    char *kind = json_string_dup(ctx, item, "kind");
    char *target = json_string_dup(ctx, item, "target");
    if (!kind || !target || json_uint32(ctx, item, "offset", &offset) != 0 ||
        json_uint32(ctx, item, "width", &width) != 0 || offset > UINT16_MAX ||
        width > UINT8_MAX) {
      free(kind);
      free(target);
      JS_FreeValue(ctx, item);
      free(items);
      JS_FreeValue(ctx, list);
      return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long parsed = strtoull(target, &end, 0);
    int target_ok = errno == 0 && end && *end == '\0';
    items[i].offset = (uint16_t)offset;
    items[i].width = (uint8_t)width;
    if (strcmp(kind, "rip-relative") == 0) {
      items[i].kind = KOMODO_RELOCATION_RIP_RELATIVE;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "rel32") == 0) {
      items[i].kind = KOMODO_RELOCATION_REL32;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "internal-rel32") == 0) {
      items[i].kind = KOMODO_RELOCATION_INTERNAL_REL32;
      items[i].target = (uint64_t)parsed;
    } else if (strcmp(kind, "aarch64-branch26") == 0) {
      items[i].kind = KOMODO_RELOCATION_AARCH64_BRANCH26;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "aarch64-conditional-expand") == 0) {
      items[i].kind = KOMODO_RELOCATION_AARCH64_CONDITIONAL_EXPAND;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "aarch64-test-expand") == 0) {
      items[i].kind = KOMODO_RELOCATION_AARCH64_TEST_EXPAND;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "aarch64-adr21") == 0) {
      items[i].kind = KOMODO_RELOCATION_AARCH64_ADR21;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "aarch64-adrp21") == 0) {
      items[i].kind = KOMODO_RELOCATION_AARCH64_ADRP21;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else if (strcmp(kind, "aarch64-literal19") == 0) {
      items[i].kind = KOMODO_RELOCATION_AARCH64_LITERAL19;
      items[i].target = (uint64_t)(uintptr_t)parsed + bias;
    } else {
      target_ok = 0;
    }
    free(kind);
    free(target);
    JS_FreeValue(ctx, item);
    if (!target_ok) {
      free(items);
      JS_FreeValue(ctx, list);
      return -1;
    }
  }
  JS_FreeValue(ctx, list);
  *out = items;
  *count_out = (uint16_t)count;
  return 0;
}

static void free_runtime_hooks(KomodoRuntimeHookSet *set) {
  if (!set) return;
  for (size_t i = 0; i < set->count; i++) {
    if (set->owned_bytes) {
      free(set->owned_bytes[i]);
      free(set->owned_bytes[set->count + i]);
      free(set->owned_bytes[set->count * 2 + i]);
    }
    if (set->owned_relocations) free(set->owned_relocations[i]);
  }
  free(set->owned_bytes);
  free(set->owned_relocations);
  free(set->specs);
  memset(set, 0, sizeof(*set));
}

static int load_runtime_hooks(JSContext *ctx, const char *path, uintptr_t bias,
                              KomodoRuntimeHookSet *out) {
  JSValue root = parse_json_file(ctx, path, NULL);
  if (JS_IsException(root)) return -1;
  JSValue format_value = json_get(ctx, root, "format");
  const char *format = JS_ToCString(ctx, format_value);
  int format_ok = format && strcmp(format, "komodo-native-hooks") == 0;
  JS_FreeCString(ctx, format);
  JS_FreeValue(ctx, format_value);
  JSValue list = json_get(ctx, root, "hooks");
  uint32_t count = 0;
  if (!format_ok || json_array_length(ctx, list, &count) != 0 || count == 0) {
    JS_FreeValue(ctx, list);
    JS_FreeValue(ctx, root);
    return -1;
  }
  out->specs = calloc(count, sizeof(*out->specs));
  out->owned_bytes = calloc(count * 3, sizeof(*out->owned_bytes));
  out->owned_relocations = calloc(count, sizeof(*out->owned_relocations));
  if (!out->specs || !out->owned_bytes || !out->owned_relocations) {
    JS_FreeValue(ctx, list);
    JS_FreeValue(ctx, root);
    free_runtime_hooks(out);
    return -1;
  }
  out->count = count;
  for (uint32_t i = 0; i < count; i++) {
    JSValue item = JS_GetPropertyUint32(ctx, list, i);
    KomodoTrampolineSpecV1 *spec = &out->specs[i];
    uint32_t hook_id = 0;
    uint32_t stolen_length = 0;
    uintptr_t address = 0;
    size_t original_length = 0;
    size_t expected_length = 0;
    size_t trampoline_length = 0;
    if (json_uint32(ctx, item, "hookId", &hook_id) != 0 ||
        json_uintptr_hex(ctx, item, "address", &address) != 0 ||
        json_uint32(ctx, item, "stolenLength", &stolen_length) != 0 ||
        stolen_length > UINT16_MAX ||
        decode_hex_field(ctx, item, "originalBytes", &out->owned_bytes[i],
                         &original_length, 96) != 0 ||
        decode_hex_field(ctx, item, "expectedCurrentBytes",
                         &out->owned_bytes[count + i], &expected_length,
                         96) != 0 ||
        decode_hex_field(ctx, item, "relocatedBytes",
                         &out->owned_bytes[count * 2 + i], &trampoline_length,
                         384) != 0) {
      JS_FreeValue(ctx, item);
      JS_FreeValue(ctx, list);
      JS_FreeValue(ctx, root);
      free_runtime_hooks(out);
      return -1;
    }
    if (original_length != stolen_length || expected_length != stolen_length ||
        !trampoline_length || trampoline_length > UINT16_MAX ||
        address > UINTPTR_MAX - bias) {
      JS_FreeValue(ctx, item);
      JS_FreeValue(ctx, list);
      JS_FreeValue(ctx, root);
      free_runtime_hooks(out);
      return -1;
    }
    spec->hook_id = hook_id;
    spec->hook_address = address + bias;
    spec->stolen_length = (uint16_t)stolen_length;
    spec->stolen_bytes = out->owned_bytes[i];
    spec->expected_current_bytes = out->owned_bytes[count + i];
    spec->trampoline_length = (uint16_t)trampoline_length;
    spec->trampoline_bytes = out->owned_bytes[count * 2 + i];
    if (parse_relocations(ctx, item, &out->owned_relocations[i],
                          &spec->relocation_count, bias) != 0) {
      JS_FreeValue(ctx, item);
      JS_FreeValue(ctx, list);
      JS_FreeValue(ctx, root);
      free_runtime_hooks(out);
      return -1;
    }
    spec->relocations = out->owned_relocations[i];
    JS_FreeValue(ctx, item);
  }
  JS_FreeValue(ctx, list);
  JS_FreeValue(ctx, root);
  return 0;
}

static int write_all(int fd, const uint8_t *data, size_t length) {
  size_t written = 0;
  while (written < length) {
    ssize_t count = write(fd, data + written, length - written);
    if (count < 0) {
      if (errno == EINTR)
        continue;
      return -1;
    }
    if (count == 0)
      return -1;
    written += (size_t)count;
  }
  return 0;
}

static int ipc_write_frame(KomodoIpcStream *ipc, const uint8_t *data,
                           size_t length) {
  if (length > KOMODO_MAX_FRAME)
    return -1;
  uint8_t header[4] = {(uint8_t)(length >> 24), (uint8_t)(length >> 16),
                       (uint8_t)(length >> 8), (uint8_t)length};
  return write_all(ipc->fd_out, header, sizeof(header)) == 0 &&
                 write_all(ipc->fd_out, data, length) == 0
             ? 0
             : -1;
}

static int ipc_fill(KomodoIpcStream *ipc) {
  if (ipc->closed)
    return -1;
  if (ipc->head > 0) {
    size_t remaining = ipc->tail - ipc->head;
    memmove(ipc->buffer, ipc->buffer + ipc->head, remaining);
    ipc->head = 0;
    ipc->tail = remaining;
  }
  if (ipc->tail == sizeof(ipc->buffer))
    return -1;
  ssize_t count = read(ipc->fd_in, ipc->buffer + ipc->tail,
                       sizeof(ipc->buffer) - ipc->tail);
  if (count > 0) {
    ipc->tail += (size_t)count;
    return 1;
  }
  if (count == 0 ||
      (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
    ipc->closed = 1;
    return -1;
  }
  return 0;
}

static int ipc_wait_readable(int fd, int timeout_ms) {
#if defined(_WIN32)
  intptr_t raw = _get_osfhandle(fd);
  if (raw == -1) return -1;
  DWORD timeout = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
  return WaitForSingleObject((HANDLE)raw, timeout) == WAIT_OBJECT_0 ? 0 : -1;
#else
  struct pollfd pfd = {.fd = fd, .events = POLLIN};
  for (;;) {
    int result = poll(&pfd, 1, timeout_ms);
    if (result > 0)
      return 0;
    if (result == 0)
      return -1;
    if (errno != EINTR)
      return -1;
  }
#endif
}

/* Returns 1 when one complete frame is ready, 0 when more input is needed, -1
 * on EOF/error. */
static int ipc_next_frame(KomodoIpcStream *ipc, const uint8_t **data,
                          size_t *length) {
  for (;;) {
    size_t available = ipc->tail - ipc->head;
    if (available >= 4) {
      const uint8_t *p = ipc->buffer + ipc->head;
      uint32_t frame = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
      if (frame > KOMODO_MAX_FRAME)
        return -1;
      if (available >= (size_t)frame + 4) {
        *data = p + 4;
        *length = frame;
        ipc->head += (size_t)frame + 4;
        return 1;
      }
    }
    int filled = ipc_fill(ipc);
    if (filled < 0)
      return -1;
    if (filled == 0)
      return 0;
  }
}

static void json_append_escaped(char **buffer, size_t *length, size_t *capacity,
                                const char *text, size_t text_length) {
  size_t needed = *length + text_length * 6 + 4;
  if (needed > *capacity) {
    size_t next = *capacity ? *capacity : 512;
    while (next < needed)
      next *= 2;
    *buffer = realloc(*buffer, next);
    *capacity = next;
  }
  for (size_t i = 0; i < text_length; i++) {
    unsigned char c = (unsigned char)text[i];
    if (c == '"' || c == '\\')
      (*buffer)[(*length)++] = '\\';
    (*buffer)[(*length)++] = (char)c;
  }
}

static const uint8_t *json_find_raw_field(const uint8_t *json, size_t length,
                                          const char *field,
                                          size_t *value_length) {
  size_t field_length = strlen(field);
  size_t i = 0;
  if (length < 2 || json[0] != '{')
    return NULL;
  i = 1;
  while (i < length) {
    while (i < length && (json[i] == ' ' || json[i] == '\n' ||
                          json[i] == '\r' || json[i] == '\t'))
      i++;
    if (i >= length)
      break;
    if (json[i] == '}')
      break;
    if (json[i] != '"')
      return NULL;
    i++;
    size_t key_start = i;
    while (i < length && json[i] != '"') {
      if (json[i] == '\\')
        i++;
      i++;
    }
    if (i >= length)
      return NULL;
    size_t key_length = i - key_start;
    i++;
    while (i < length && (json[i] == ' ' || json[i] == '\t'))
      i++;
    if (i >= length || json[i] != ':')
      return NULL;
    i++;
    while (i < length && (json[i] == ' ' || json[i] == '\t' ||
                          json[i] == '\n' || json[i] == '\r'))
      i++;
    if (i >= length)
      return NULL;
    size_t value_start = i;
    int depth = 0;
    int in_string = 0;
    while (i < length) {
      unsigned char c = json[i];
      if (in_string) {
        if (c == '\\')
          i += 2;
        else if (c == '"') {
          in_string = 0;
          i++;
        } else
          i++;
      } else {
        if (c == '"') {
          in_string = 1;
          i++;
        } else if (c == '{' || c == '[')
          depth++;
        else if (c == '}' || c == ']') {
          if (depth == 0)
            break;
          depth--;
        } else if (c == ',' && depth == 0)
          break;
        i++;
      }
    }
    if (key_length == field_length &&
        memcmp(json + key_start, field, field_length) == 0) {
      *value_length = i - value_start;
      return json + value_start;
    }
    if (i < length && json[i] == ',')
      i++;
  }
  return NULL;
}

static int json_copy_string_field(const uint8_t *json, size_t length,
                                  const char *field, char **out) {
  size_t value_length = 0;
  const uint8_t *value =
      json_find_raw_field(json, length, field, &value_length);
  if (!value || value_length < 2 || value[0] != '"' ||
      value[value_length - 1] != '"')
    return -1;
  size_t buffer_size = value_length + 1;
  char *decoded = malloc(buffer_size);
  if (!decoded)
    return -1;
  size_t out_length = 0;
  for (size_t i = 1; i + 1 < value_length; i++) {
    if (value[i] == '\\' && i + 2 < value_length) {
      i++;
      switch (value[i]) {
      case 'n':
        decoded[out_length++] = '\n';
        break;
      case 'r':
        decoded[out_length++] = '\r';
        break;
      case 't':
        decoded[out_length++] = '\t';
        break;
      case 'b':
        decoded[out_length++] = '\b';
        break;
      case 'f':
        decoded[out_length++] = '\f';
        break;
      case 'u': {
        if (i + 5 >= value_length)
          goto fail;
        unsigned code = 0;
        for (unsigned n = 0; n < 4; n++) {
          char c = (char)value[i + 1 + n];
          int digit = c >= '0' && c <= '9'   ? c - '0'
                      : c >= 'a' && c <= 'f' ? c - 'a' + 10
                      : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                             : -1;
          if (digit < 0)
            goto fail;
          code = (code << 4) | (unsigned)digit;
        }
        i += 4;
        if (code < 0x80)
          decoded[out_length++] = (char)code;
        else if (code < 0x800) {
          decoded[out_length++] = (char)(0xc0 | (code >> 6));
          decoded[out_length++] = (char)(0x80 | (code & 0x3f));
        } else {
          decoded[out_length++] = (char)(0xe0 | (code >> 12));
          decoded[out_length++] = (char)(0x80 | ((code >> 6) & 0x3f));
          decoded[out_length++] = (char)(0x80 | (code & 0x3f));
        }
        break;
      }
      default:
        decoded[out_length++] = (char)value[i];
        break;
      }
    } else {
      decoded[out_length++] = (char)value[i];
    }
  }
  decoded[out_length] = '\0';
  *out = decoded;
  return 0;
fail:
  free(decoded);
  return -1;
}

static int json_is_true(const uint8_t *json, size_t length, const char *field) {
  size_t value_length = 0;
  const uint8_t *value =
      json_find_raw_field(json, length, field, &value_length);
  return value && value_length == 4 && memcmp(value, "true", 4) == 0;
}

static int json_copy_uint32_field(const uint8_t *json, size_t length,
                                  const char *field, uint32_t *out) {
  size_t value_length = 0;
  const uint8_t *value = json_find_raw_field(json, length, field, &value_length);
  if (!value || !value_length)
    return -1;
  uint64_t number = 0;
  for (size_t i = 0; i < value_length; i++) {
    if (value[i] < '0' || value[i] > '9')
      return -1;
    number = number * 10u + (uint64_t)(value[i] - '0');
    if (number > UINT32_MAX)
      return -1;
  }
  *out = (uint32_t)number;
  return 0;
}

static void json_append_raw(char **buffer, size_t *length, size_t *capacity,
                            const char *text, size_t text_length) {
  size_t needed = *length + text_length + 1;
  if (needed > *capacity) {
    size_t next = *capacity ? *capacity : 512;
    while (next < needed)
      next *= 2;
    *buffer = realloc(*buffer, next);
    *capacity = next;
  }
  if (*buffer && text_length)
    memcpy(*buffer + *length, text, text_length);
  *length += text_length;
  (*buffer)[*length] = '\0';
}

static void ipc_stash_response(KomodoIpcStream *ipc, uint32_t id, int ok,
                               const uint8_t *value, size_t length) {
  if (!value || length + 1 > KOMODO_MAX_FRAME)
    return;
  KomodoPendingResponse **cursor = &ipc->pending;
  while (*cursor)
    cursor = &(*cursor)->next;
  KomodoPendingResponse *slot = calloc(1, sizeof(*slot));
  if (!slot)
    return;
  slot->id = id;
  slot->ok = ok;
  slot->data = malloc(length + 1);
  if (!slot->data) {
    free(slot);
    return;
  }
  memcpy(slot->data, value, length);
  slot->data[length] = '\0';
  slot->length = length;
  *cursor = slot;
}

static KomodoStatus ipc_take_pending(KomodoIpcStream *ipc, uint32_t id,
                                     KomodoMutableSlice *response) {
  KomodoPendingResponse **cursor = &ipc->pending;
  while (*cursor) {
    KomodoPendingResponse *slot = *cursor;
    if (slot->id != id) {
      cursor = &slot->next;
      continue;
    }
    *cursor = slot->next;
    KomodoStatus status = KOMODO_NOT_READY;
    if (slot->ok) {
      if (slot->length > response->capacity)
        status = KOMODO_INTERNAL_ERROR;
      else {
        memcpy(response->data, slot->data, slot->length);
        response->length = slot->length;
        status = KOMODO_OK;
      }
    } else {
      status = KOMODO_DENIED;
    }
    free(slot->data);
    free(slot);
    return status;
  }
  return KOMODO_NOT_READY;
}

static int ipc_process_frame(KomodoIpcStream *ipc, const uint8_t *frame,
                             size_t frame_length, uint32_t expected_id,
                             KomodoMutableSlice *response, KomodoStatus *status) {
  char *op = NULL;
  if (json_copy_string_field(frame, frame_length, "op", &op) != 0)
    return 0;
  int handled = 0;
  if (strcmp(op, "shutdown") == 0) {
    ipc->shutdown = 1;
    free(op);
    return 1;
  }
  if (getenv("KMDO_PROOF_DEBUG")) fprintf(stderr, "C frame op=%s expected=%u\n", op, expected_id);
  if (strcmp(op, "event") == 0) {
    char *name = NULL;
    size_t payload_length = 0;
    const uint8_t *payload =
        json_find_raw_field(frame, frame_length, "payload", &payload_length);
    if (json_copy_string_field(frame, frame_length, "name", &name) == 0 &&
        payload && ipc->bridge) {
      komodo_bridge_deliver_event(ipc->bridge, name,
                                  (KomodoSlice){payload, payload_length});
    }
    free(name);
    handled = 1;
  } else if (strcmp(op, "response") == 0) {
    uint32_t id = 0;
    size_t value_length = 0;
    const uint8_t *value =
        json_find_raw_field(frame, frame_length, "response", &value_length);
    int ok = json_is_true(frame, frame_length, "ok");
    if (json_copy_uint32_field(frame, frame_length, "id", &id) == 0) {
      if (expected_id && id == expected_id && response) {
        if (ok && value) {
          if (value_length > response->capacity)
            *status = KOMODO_INTERNAL_ERROR;
          else {
            memcpy(response->data, value, value_length);
            response->length = value_length;
            *status = KOMODO_OK;
          }
        } else {
          *status = KOMODO_DENIED;
        }
        handled = 2;
      } else {
        ipc_stash_response(ipc, id, ok, value, value_length);
        handled = 1;
      }
    }
  }
  free(op);
  return handled;
}

static KomodoStatus ipc_send_fn(const char *name, KomodoSlice payload,
                                KomodoMutableSlice *response, void *opaque) {
  KomodoIpcStream *ipc = opaque;
  uint32_t id = ipc->next_id++;
  if (getenv("KMDO_PROOF_DEBUG")) fprintf(stderr, "C send id=%u name=%s\n", id, name);
  char *request = NULL;
  size_t length = 0;
  size_t capacity = 0;
  const char prefix[] = "{\"op\":\"send\",\"id\":";
  json_append_raw(&request, &length, &capacity, prefix, sizeof(prefix) - 1);
  char id_text[16];
  snprintf(id_text, sizeof(id_text), "%u", id);
  json_append_raw(&request, &length, &capacity, id_text, strlen(id_text));
  const char name_prefix[] = ",\"name\":\"";
  json_append_raw(&request, &length, &capacity, name_prefix,
                  sizeof(name_prefix) - 1);
  json_append_escaped(&request, &length, &capacity, name, strlen(name));
  const char middle[] = "\",\"payload\":";
  json_append_raw(&request, &length, &capacity, middle, sizeof(middle) - 1);
  if (payload.length && payload.data) {
    json_append_raw(&request, &length, &capacity, (const char *)payload.data,
                    payload.length);
  } else {
    json_append_raw(&request, &length, &capacity, "null", 4);
  }
  json_append_raw(&request, &length, &capacity, "}", 1);
  if (!request || ipc_write_frame(ipc, (const uint8_t *)request, length) != 0) {
    free(request);
    return KOMODO_INTERNAL_ERROR;
  }
  free(request);

  KomodoStatus status = ipc_take_pending(ipc, id, response);
  if (status != KOMODO_NOT_READY)
    return status;

  for (;;) {
    status = ipc_take_pending(ipc, id, response);
    if (status != KOMODO_NOT_READY)
      return status;
    const uint8_t *frame = NULL;
    size_t frame_length = 0;
    int ready = ipc_next_frame(ipc, &frame, &frame_length);
    if (ready == 0) {
      if (ipc_wait_readable(ipc->fd_in, -1) != 0)
        return KOMODO_NOT_READY;
      continue;
    }
    if (ready < 0)
      return KOMODO_NOT_READY;
    if (ipc_process_frame(ipc, frame, frame_length, id, response, &status) == 2)
      return status;
  }
}

static JSValue js_ipc_pump(JSContext *ctx, JSValueConst this_val, int argc,
                           JSValueConst *argv) {
  (void)this_val;
  (void)argc;
  (void)argv;
  KomodoIpcStream *ipc = g_ipc;
  if (!ipc || ipc->fd_in < 0 || ipc->shutdown)
    return JS_NewInt32(ctx, -2);
  int processed = 0;
  for (;;) {
    const uint8_t *frame = NULL;
    size_t frame_length = 0;
    int ready = ipc_next_frame(ipc, &frame, &frame_length);
    if (ready == 0) {
      if (ipc_wait_readable(ipc->fd_in, 0) != 0)
        break;
      if (ipc_fill(ipc) <= 0)
        break;
      continue;
    }
    if (ready < 0)
      return JS_NewInt32(ctx, -1);
    KomodoStatus status = KOMODO_OK;
    ipc_process_frame(ipc, frame, frame_length, 0, NULL, &status);
    processed++;
    if (ipc->shutdown)
      return JS_NewInt32(ctx, -2);
  }
  return JS_NewInt32(ctx, processed);
}

static JSValue js_bridge_pump(JSContext *ctx, JSValueConst this_val, int argc,
                              JSValueConst *argv) {
  (void)this_val;
  (void)argc;
  (void)argv;
  KomodoBridge *bridge = g_runtime_bridge;
  if (!bridge && g_ipc) bridge = g_ipc->bridge;
  if (!bridge)
    return JS_NewInt32(ctx, 0);
  size_t delivered = 0;
  KomodoStatus status = komodo_bridge_pump(bridge, 64, &delivered);
  if (status != KOMODO_OK)
    return JS_ThrowInternalError(ctx,
                                 "Komodo hook event queue could not be pumped");
  return JS_NewInt32(ctx, (int32_t)delivered);
}

static JSValue js_embedded_mark_ready(JSContext *ctx, JSValueConst this_val,
                                      int argc, JSValueConst *argv) {
  (void)this_val;
  int status = 0;
  if (argc > 0 && JS_ToBool(ctx, argv[0]) == 0) status = 1;
  if (komodo_embedded_signal_ready)
    komodo_embedded_signal_ready(status);
  return JS_UNDEFINED;
}

static JSValue js_embedded_set_generation(JSContext *ctx,
                                          JSValueConst this_val, int argc,
                                          JSValueConst *argv) {
  (void)this_val;
  if (argc < 1) return JS_ThrowTypeError(ctx, "generation is required");
  int64_t generation = 0;
  if (JS_ToInt64(ctx, &generation, argv[0]) < 0 || generation < 0)
    return JS_ThrowTypeError(ctx, "generation must be a nonnegative integer");
  if (komodo_embedded_set_generation)
    komodo_embedded_set_generation((long long)generation);
  return JS_UNDEFINED;
}

static void js_dynamic_import(JSContext *ctx, const char *basename,
                              const char *filename, JSValue token,
                              JSValueConst attributes, void *opaque) {
  (void)opaque;
  JSValue exception = JS_UNDEFINED;
  JSValue promise = JS_LoadModule(ctx, basename, filename, attributes);
  if (JS_IsException(promise))
    exception = JS_GetException(ctx);
  if (JS_FinishDynamicImport(ctx, token, promise, exception))
    js_std_dump_error(ctx);
}

static void usage(void) {
  fprintf(
      stderr,
      "usage: kmdo-runtime --bindings <native-bindings.json> --registry "
      "<custom-modules.json> --root <project-root> --binary <patched-binary> "
      "[--patch-report <patch-report.json>] [--loader <loader.mjs>] "
      "[--stdio-ipc]\n");
}

int komodo_runtime_main(int argc, char **argv) {
  const char *bindings_path = NULL;
  const char *registry_path = NULL;
  const char *root = ".";
  const char *patched_binary = NULL;
  const char *patch_report = NULL;
  const char *native_hooks_path = NULL;
  const char *loader = NULL;
  int stdio_ipc = 0;
  int embedded = 0;

  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--bindings") == 0 && i + 1 < argc)
      bindings_path = argv[++i];
    else if (strcmp(argv[i], "--registry") == 0 && i + 1 < argc)
      registry_path = argv[++i];
    else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc)
      root = argv[++i];
    else if (strcmp(argv[i], "--binary") == 0 && i + 1 < argc)
      patched_binary = argv[++i];
    else if (strcmp(argv[i], "--patch-report") == 0 && i + 1 < argc)
      patch_report = argv[++i];
    else if (strcmp(argv[i], "--native-hooks") == 0 && i + 1 < argc)
      native_hooks_path = argv[++i];
    else if (strcmp(argv[i], "--loader") == 0 && i + 1 < argc)
      loader = argv[++i];
    else if (strcmp(argv[i], "--stdio-ipc") == 0)
      stdio_ipc = 1;
    else if (strcmp(argv[i], "--embedded") == 0)
      embedded = 1;
    else {
      usage();
      return 2;
    }
  }
  if (!bindings_path || !registry_path || !patched_binary) {
    usage();
    return 2;
  }
  char default_loader[4096];
  if (!loader) {
    snprintf(default_loader, sizeof(default_loader),
             "%s/sidecar/quickjs/loader.mjs", root);
    loader = default_loader;
  }

  KomodoIpcStream ipc = {.fd_in = -1, .fd_out = -1, .next_id = 1};
  g_ipc = stdio_ipc ? &ipc : NULL;
  if (stdio_ipc) {
    ipc.fd_out = dup(STDOUT_FILENO);
    if (ipc.fd_out < 0) {
      perror("dup(stdout)");
      return 1;
    }
    /* Keep stdout clean for framed IPC; JS console/puts goes to stderr. */
    if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) {
      perror("dup2(stderr, stdout)");
      return 1;
    }
    ipc.fd_in = STDIN_FILENO;
  }

  JSRuntime *rt = JS_NewRuntime();
  if (!rt)
    return 1;
  JSContext *ctx = JS_NewContext(rt);
  if (!ctx) {
    JS_FreeRuntime(rt);
    return 1;
  }
  js_std_init_handlers(rt);
  JS_SetModuleLoaderFunc2(rt, NULL, js_module_loader,
                          js_module_check_attributes, NULL);
  JS_SetDynamicImportFunc(rt, js_dynamic_import, NULL);
  JS_SetHostPromiseRejectionTracker(rt, js_std_promise_rejection_tracker, NULL);
  js_init_module_std(ctx, "qjs:std");
  js_init_module_os(ctx, "qjs:os");
  js_init_module_bjson(ctx, "qjs:bjson");

  char *script_args[3] = {"komodo-embedded", (char *)root,
                          (char *)registry_path};
  js_std_add_helpers(ctx, 3, script_args);

  JSValue manifest = parse_json_file(ctx, bindings_path, NULL);
  if (JS_IsException(manifest)) {
    fprintf(stderr, "kmdo runtime: cannot parse %s\n", bindings_path);
    js_std_dump_error(ctx);
    goto fail;
  }
  JSValue ready = json_get(ctx, manifest, "ready");
  int is_ready = JS_ToBool(ctx, ready) == 1;
  JS_FreeValue(ctx, ready);
  if (!is_ready) {
    fprintf(stderr, "kmdo runtime: patch bindings are not ready in %s\n",
            bindings_path);
    goto fail;
  }

  uint8_t profile[32];
  uint8_t bindings_binary[32];
  uint8_t running_binary[32];
  if (json_hex32(ctx, manifest, "matcherSetSha256", profile) != 0 ||
      json_hex32(ctx, manifest, "binarySha256", bindings_binary) != 0) {
    fprintf(stderr, "kmdo runtime: missing or invalid hashes in %s\n",
            bindings_path);
    goto fail;
  }
  KomodoBridgeBinding *bindings = NULL;
  size_t binding_count = 0;
  if (fill_bindings(ctx, manifest, &bindings, &binding_count) != 0) {
    fprintf(stderr, "kmdo runtime: invalid hook bindings in %s\n",
            bindings_path);
    goto fail;
  }
  uintptr_t load_bias = embedded ? loaded_main_bias() : 0;
  if (embedded && !g_loaded_main_found) {
    fprintf(stderr, "komodo embedded runtime: could not resolve Phoenix load bias\n");
    free_bindings(bindings, binding_count);
    JS_FreeValue(ctx, manifest);
    goto fail;
  }
  if (embedded) {
    for (size_t i = 0; i < binding_count; i++) {
      if (bindings[i].address > UINTPTR_MAX - load_bias) {
        fprintf(stderr, "komodo embedded runtime: hook address overflow\n");
        free_bindings(bindings, binding_count);
        JS_FreeValue(ctx, manifest);
        goto fail;
      }
      bindings[i].address += load_bias;
    }
  }
  JS_FreeValue(ctx, manifest);
  manifest = JS_UNDEFINED;

  if (komodo_sha256_file(patched_binary, running_binary) != 0) {
    fprintf(stderr, "kmdo runtime: cannot hash running binary %s\n",
            patched_binary);
    goto fail;
  }
  if (patch_report) {
    size_t report_length = 0;
    JSValue report = parse_json_file(ctx, patch_report, &report_length);
    if (JS_IsException(report)) {
      fprintf(stderr, "kmdo runtime: cannot parse patch report %s\n",
              patch_report);
      goto fail;
    }
    JSValue result = json_get(ctx, report, "result");
    char *source_sha = json_string_dup(ctx, result, "sourceSha256");
    char *output_sha = json_string_dup(ctx, result, "outputSha256");
    char running_hex[65];
    char bindings_hex[65];
    hex_format(running_binary, running_hex);
    hex_format(bindings_binary, bindings_hex);
    int trusted = source_sha && output_sha &&
                  strcmp(source_sha, bindings_hex) == 0 &&
                  strcmp(output_sha, running_hex) == 0;
    free(source_sha);
    free(output_sha);
    JS_FreeValue(ctx, result);
    JS_FreeValue(ctx, report);
    if (!trusted) {
      fprintf(stderr, "kmdo runtime: patch report does not link %s to %s\n",
              bindings_path, patched_binary);
      goto fail;
    }
    memcpy(bindings_binary, running_binary, 32);
  } else if (memcmp(bindings_binary, running_binary, 32) != 0) {
    fprintf(stderr, "kmdo runtime: running binary hash differs from "
                    "bindings; pass --patch-report "
                    "for a verified patched image\n");
    goto fail;
  }

  KomodoBridgeConfig config = {
      .profile_sha256 = profile,
      .bindings_binary_sha256 = bindings_binary,
      .running_binary_sha256 = running_binary,
      .bindings = bindings,
      .binding_count = binding_count,
      .hook_handler = runtime_hook_handler,
      .hook_opaque = ctx,
      .ipc_send = embedded ? embedded_ipc_send
                           : (stdio_ipc ? ipc_send_fn : NULL),
      .ipc_opaque = stdio_ipc ? &ipc : NULL,
  };
  KomodoBridge *bridge = NULL;
  KomodoStatus status = komodo_bridge_create(&config, &bridge);
  free_bindings(bindings, binding_count);
  if (status != KOMODO_OK) {
    fprintf(stderr, "kmdo runtime: bridge creation failed (%d)\n",
            (int)status);
    goto fail;
  }

  ipc.bridge = bridge;
  g_runtime_bridge = bridge;
  KomodoRuntimeHookSet runtime_hooks = {0};
  if (embedded) {
    if (!native_hooks_path ||
        load_runtime_hooks(ctx, native_hooks_path, load_bias, &runtime_hooks) !=
            0) {
      fprintf(stderr, "komodo embedded runtime: invalid native hook plan\n");
      komodo_bridge_destroy(bridge);
      free_runtime_hooks(&runtime_hooks);
      goto fail;
    }
    status = komodo_hooks_install(runtime_hooks.specs, runtime_hooks.count);
    if (status == KOMODO_OK && komodo_embedded_set_hook_count)
      komodo_embedded_set_hook_count((int)runtime_hooks.count);
    free_runtime_hooks(&runtime_hooks);
    if (status != KOMODO_OK) {
      fprintf(stderr, "komodo embedded runtime: native hook install failed (%d)\n",
              (int)status);
      komodo_bridge_destroy(bridge);
      goto fail;
    }
  }
  status = komodo_qjs_attach(ctx, komodo_bridge_host(bridge));
  if (status != KOMODO_OK) {
    fprintf(stderr, "kmdo runtime: QuickJS adapter attach failed (%d)\n",
            (int)status);
    komodo_bridge_destroy(bridge);
    goto fail;
  }

  char profile_hex[65];
  hex_format(profile, profile_hex);
  fprintf(stderr, "kmdo runtime: attached %zu bindings, profile %s, ipc %s\n",
          binding_count, profile_hex, stdio_ipc ? "stdio" : "none");

  if (stdio_ipc || embedded) {
    JSValue global = JS_GetGlobalObject(ctx);
    if (stdio_ipc) {
      JS_DefinePropertyValueStr(
          ctx, global, "__kmdoPumpIpc",
          JS_NewCFunction(ctx, js_ipc_pump, "pumpIpc", 0), JS_PROP_C_W_E);
    }
    JS_DefinePropertyValueStr(
        ctx, global, "__kmdoPumpBridge",
        JS_NewCFunction(ctx, js_bridge_pump, "pumpBridge", 0), JS_PROP_C_W_E);
    if (embedded) {
      JS_DefinePropertyValueStr(
          ctx, global, "__KMDO_EMBEDDED", JS_NewBool(ctx, 1), JS_PROP_C_W_E);
      JS_DefinePropertyValueStr(
          ctx, global, "__kmdoMarkReady",
          JS_NewCFunction(ctx, js_embedded_mark_ready, "markReady", 0),
          JS_PROP_C_W_E);
      JS_DefinePropertyValueStr(
          ctx, global, "__kmdoSetGeneration",
          JS_NewCFunction(ctx, js_embedded_set_generation, "setGeneration", 1),
          JS_PROP_C_W_E);
    }
    JS_FreeValue(ctx, global);
    const char *ipc_bootstrap =
        "os.setReadHandler(0, () => {\n"
        "  for (;;) {\n"
        "    const r = globalThis.__kmdoPumpIpc();\n"
        "    if (r <= 0) { if (r < 0) os.setReadHandler(0, null); break; }\n"
        "  }\n"
        "});\n";
    const char *bootstrap_source =
        "import * as os from 'qjs:os';\n"
        ""
        "const pumpBridge = () => {\n"
        "  globalThis.__kmdoPumpBridge();\n"
        "  os.setTimeout(pumpBridge, 10);\n"
        "};\n"
        "os.setTimeout(pumpBridge, 10);\n";
    char *full_bootstrap = NULL;
    if (stdio_ipc) {
      size_t combined = strlen(ipc_bootstrap) + strlen(bootstrap_source) + 1;
      full_bootstrap = malloc(combined);
      if (!full_bootstrap) {
        komodo_bridge_destroy(bridge);
        goto fail;
      }
      snprintf(full_bootstrap, combined, "%s%s", bootstrap_source,
               ipc_bootstrap);
    }
    const char *source = stdio_ipc ? full_bootstrap : bootstrap_source;
    JSValue bootstrap = JS_Eval(ctx, source, strlen(source), "<komodo-bridge>",
                                JS_EVAL_TYPE_MODULE);
    free(full_bootstrap);
    if (JS_IsException(bootstrap)) {
      js_std_dump_error(ctx);
      komodo_bridge_destroy(bridge);
      goto fail;
    }
    JS_FreeValue(ctx, bootstrap);
  }

  size_t loader_length = 0;
  uint8_t *loader_code = js_load_file(ctx, &loader_length, loader);
  if (!loader_code) {
    fprintf(stderr, "kmdo runtime: cannot read loader %s\n", loader);
    komodo_bridge_destroy(bridge);
    goto fail;
  }
  JSValue loaded = JS_Eval(ctx, (const char *)loader_code, loader_length,
                           loader, JS_EVAL_TYPE_MODULE);
  js_free(ctx, loader_code);
  if (JS_IsException(loaded)) {
    js_std_dump_error(ctx);
    komodo_bridge_destroy(bridge);
    goto fail;
  }
  JS_FreeValue(ctx, loaded);

  int loop_result = js_std_loop(ctx);
  if (embedded && loop_result && komodo_embedded_signal_ready)
    komodo_embedded_signal_ready(1);
  if (loop_result)
    js_std_dump_error(ctx);
  komodo_qjs_detach(ctx);
  g_runtime_bridge = NULL;
  komodo_bridge_destroy(bridge);
  js_std_free_handlers(rt);
  JS_FreeContext(ctx);
  JS_FreeRuntime(rt);
  if (ipc.fd_out >= 0)
    close(ipc.fd_out);
  return loop_result ? 1 : 0;

fail:
  if (embedded && komodo_embedded_signal_ready)
    komodo_embedded_signal_ready(1);
  JS_FreeValue(ctx, manifest);
  js_std_free_handlers(rt);
  JS_FreeContext(ctx);
  JS_FreeRuntime(rt);
  if (ipc.fd_out >= 0)
    close(ipc.fd_out);
  return 1;
}

