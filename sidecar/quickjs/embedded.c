#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <process.h>
#define getpid GetCurrentProcessId
#define unlink _unlink
#define _exit(code) ExitProcess(code)
#else
#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern int komodo_runtime_main(int argc, char **argv);

#if defined(_WIN32)
static HANDLE g_ready_event = NULL;
static volatile LONG g_ready = 0;
static volatile LONG g_ready_status = 1;
#else
static pthread_mutex_t g_ready_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_ready_cond = PTHREAD_COND_INITIALIZER;
static int g_ready = 0;
static int g_ready_status = 1;
#endif
static int g_hook_count = 0;
static long long g_generation = 0;

void komodo_embedded_set_hook_count(int count) { g_hook_count = count; }

void komodo_embedded_set_generation(long long generation) {
  g_generation = generation;
#if defined(_WIN32)
  if (InterlockedCompareExchange(&g_ready, 0, 0) == 0) return;
#else
  if (!g_ready) return;
#endif
  const char *ready_file = getenv("KMDO_READY_FILE");
  if (!ready_file || !ready_file[0]) return;
  char temporary[4096];
  int written = snprintf(temporary, sizeof(temporary), "%s.%ld.tmp",
                         ready_file, (long)getpid());
  if (written <= 0 || (size_t)written >= sizeof(temporary)) return;
  FILE *file = fopen(temporary, "w");
  if (!file) return;
  fprintf(file,
          "{\"ok\":true,\"pid\":%ld,\"initializedAtUnix\":%ld,\"hookCount\":%d,\"integrationGeneration\":%lld}\n",
          (long)getpid(), (long)time(NULL), g_hook_count, g_generation);
  fclose(file);
  rename(temporary, ready_file);
}

void komodo_embedded_signal_ready(int status) {
#if defined(_WIN32)
  InterlockedExchange(&g_ready_status, status);
  InterlockedExchange(&g_ready, 1);
  if (g_ready_event) SetEvent(g_ready_event);
#else
  pthread_mutex_lock(&g_ready_mutex);
  g_ready_status = status;
  g_ready = 1;
  pthread_cond_broadcast(&g_ready_cond);
  pthread_mutex_unlock(&g_ready_mutex);
#endif
  const char *ready_file = getenv("KMDO_READY_FILE");
  if (ready_file && ready_file[0]) {
    char temporary[4096];
    int written = snprintf(temporary, sizeof(temporary), "%s.%ld.tmp",
                           ready_file, (long)getpid());
    if (written > 0 && (size_t)written < sizeof(temporary)) {
      FILE *file = fopen(temporary, "w");
      if (file) {
        fprintf(file, "{\"ok\":%s,\"pid\":%ld,\"initializedAtUnix\":%ld,\"hookCount\":%d,\"integrationGeneration\":%lld}\n",
                status == 0 ? "true" : "false", (long)getpid(),
                (long)time(NULL), g_hook_count, g_generation);
        fclose(file);
        rename(temporary, ready_file);
      }
    }
  }
}

static const char *required_env(const char *key) {
  const char *value = getenv(key);
  return value && value[0] ? value : NULL;
}

#if defined(_WIN32)
static DWORD WINAPI runtime_thread(LPVOID opaque) {
#else
static void *runtime_thread(void *opaque) {
#endif
  (void)opaque;
  const char *root = required_env("KMDO_ROOT");
  const char *bindings = required_env("KMDO_BINDINGS");
  const char *registry = required_env("KMDO_REGISTRY");
  const char *binary = required_env("KMDO_BINARY");
  const char *report = required_env("KMDO_PATCH_REPORT");
  const char *native_hooks = required_env("KMDO_NATIVE_HOOKS");
  const char *loader = required_env("KMDO_LOADER");
  if (!root || !bindings || !registry || !binary || !report || !native_hooks ||
      !loader) {
    fprintf(stderr, "komodo embedded runtime: incomplete launcher environment\n");
    komodo_embedded_signal_ready(1);
#if defined(_WIN32)
    return 0;
#else
    return NULL;
#endif
  }
  char *argv[] = {"komodo-embedded", "--bindings", (char *)bindings,
                  "--registry", (char *)registry, "--root", (char *)root,
                  "--binary", (char *)binary, "--patch-report", (char *)report,
                  "--native-hooks", (char *)native_hooks, "--loader", (char *)loader,
                  "--embedded", NULL};
  (void)komodo_runtime_main(16, argv);
#if defined(_WIN32)
  return 0;
#else
  return NULL;
#endif
}

#if defined(_WIN32)
__declspec(dllexport) int komodo_embedded_wait_ready(unsigned long timeout_ms) {
  if (!g_ready_event) return 1;
  if (WaitForSingleObject(g_ready_event, timeout_ms) != WAIT_OBJECT_0)
    return 1;
  return (int)InterlockedCompareExchange(&g_ready_status, 0, 0);
}

__attribute__((constructor)) static void komodo_embedded_start(void) {
  const char *enabled = getenv("KMDO_EMBEDDED");
  if (!enabled || strcmp(enabled, "1") != 0) return;
  g_ready_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!g_ready_event) return;
  const char *ready_file = getenv("KMDO_READY_FILE");
  if (ready_file && ready_file[0]) unlink(ready_file);
  HANDLE thread = CreateThread(NULL, 0, runtime_thread, NULL, 0, NULL);
  if (!thread) {
    InterlockedExchange(&g_ready_status, 1);
    InterlockedExchange(&g_ready, 1);
    SetEvent(g_ready_event);
    return;
  }
  CloseHandle(thread);
}
#else
__attribute__((constructor)) static void komodo_embedded_start(void) {
  const char *enabled = getenv("KMDO_EMBEDDED");
  if (!enabled || strcmp(enabled, "1") != 0) return;
  const char *ready_file = getenv("KMDO_READY_FILE");
  if (ready_file && ready_file[0]) unlink(ready_file);
  pthread_t thread;
  int result = pthread_create(&thread, NULL, runtime_thread, NULL);
  if (result != 0) {
    fprintf(stderr, "komodo embedded runtime: pthread_create failed (%d)\n",
            result);
    _exit(126);
  }
  pthread_detach(thread);
  struct timespec deadline;
  clock_gettime(CLOCK_REALTIME, &deadline);
  deadline.tv_sec += 30;
  pthread_mutex_lock(&g_ready_mutex);
  while (!g_ready) {
    result = pthread_cond_timedwait(&g_ready_cond, &g_ready_mutex, &deadline);
    if (result == ETIMEDOUT) break;
  }
  int ready = g_ready && g_ready_status == 0;
  pthread_mutex_unlock(&g_ready_mutex);
  if (!ready) {
    fprintf(stderr, "komodo embedded runtime: Phoenix hooks did not initialize\n");
    _exit(126);
  }
}
#endif
