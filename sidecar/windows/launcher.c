#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

static int join_path(wchar_t *out, size_t capacity, const wchar_t *root,
                     const wchar_t *tail) {
  int count = _snwprintf(out, capacity, L"%ls\\%ls", root, tail);
  return count > 0 && (size_t)count < capacity;
}

static int set_env_path(const wchar_t *name, const wchar_t *root,
                        const wchar_t *tail) {
  wchar_t value[32768];
  return join_path(value, sizeof(value) / sizeof(value[0]), root, tail) &&
         SetEnvironmentVariableW(name, value);
}

static int append_quoted(wchar_t *buffer, size_t capacity, size_t *used,
                         const wchar_t *argument) {
  size_t slashes = 0;
  if (*used >= capacity) return 0;
  buffer[(*used)++] = L'"';
  for (const wchar_t *cursor = argument;; cursor++) {
    wchar_t value = *cursor;
    if (value == L'\\') {
      slashes++;
      continue;
    }
    size_t copies = value == L'"' ? slashes * 2 + 1 : slashes;
    if (!value) copies = slashes * 2;
    if (copies > capacity - *used || (value && capacity - *used - copies < 1))
      return 0;
    while (copies--) buffer[(*used)++] = L'\\';
    slashes = 0;
    if (!value) break;
    buffer[(*used)++] = value;
  }
  if (*used >= capacity) return 0;
  buffer[(*used)++] = L'"';
  buffer[*used] = L'\0';
  return 1;
}

static uintptr_t remote_module_base(DWORD process_id, const wchar_t *module) {
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE |
                                                  TH32CS_SNAPMODULE32,
                                              process_id);
  if (snapshot == INVALID_HANDLE_VALUE) return 0;
  MODULEENTRY32W entry = {.dwSize = sizeof(entry)};
  uintptr_t result = 0;
  if (Module32FirstW(snapshot, &entry)) {
    do {
      if (_wcsicmp(entry.szModule, module) == 0) {
        result = (uintptr_t)entry.modBaseAddr;
        break;
      }
    } while (Module32NextW(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return result;
}

static int inject_agent(HANDLE process, DWORD process_id,
                        const wchar_t *agent_path) {
  HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
  FARPROC load_library = kernel ? GetProcAddress(kernel, "LoadLibraryW") : NULL;
  uintptr_t remote_kernel = remote_module_base(process_id, L"kernel32.dll");
  if (!load_library || !remote_kernel) return 0;

  size_t path_bytes = (wcslen(agent_path) + 1) * sizeof(wchar_t);
  void *remote_path = VirtualAllocEx(process, NULL, path_bytes,
                                     MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
  if (!remote_path) return 0;
  SIZE_T written = 0;
  int copied = WriteProcessMemory(process, remote_path, agent_path, path_bytes,
                                  &written) && written == path_bytes;
  uintptr_t load_rva = (uintptr_t)load_library - (uintptr_t)kernel;
  HANDLE load_thread = copied
                           ? CreateRemoteThread(process, NULL, 0,
                                                (LPTHREAD_START_ROUTINE)(remote_kernel + load_rva),
                                                remote_path, 0, NULL)
                           : NULL;
  int loaded = load_thread && WaitForSingleObject(load_thread, 30000) == WAIT_OBJECT_0;
  if (load_thread) CloseHandle(load_thread);
  VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
  if (!loaded || !remote_module_base(process_id, L"libkomodo-agent.dll"))
    return 0;

  uintptr_t remote_agent = remote_module_base(process_id, L"libkomodo-agent.dll");
  HMODULE local_agent = LoadLibraryExW(agent_path, NULL,
                                       DONT_RESOLVE_DLL_REFERENCES);
  FARPROC wait_ready = local_agent
                           ? GetProcAddress(local_agent,
                                            "komodo_embedded_wait_ready")
                           : NULL;
  if (!remote_agent || !wait_ready) {
    if (local_agent) FreeLibrary(local_agent);
    return 0;
  }
  uintptr_t wait_rva = (uintptr_t)wait_ready - (uintptr_t)local_agent;
  HANDLE ready_thread = CreateRemoteThread(
      process, NULL, 0,
      (LPTHREAD_START_ROUTINE)(remote_agent + wait_rva),
      (LPVOID)(uintptr_t)30000, 0, NULL);
  int ready = ready_thread &&
              WaitForSingleObject(ready_thread, 31000) == WAIT_OBJECT_0;
  DWORD ready_status = 1;
  if (ready) GetExitCodeThread(ready_thread, &ready_status);
  if (ready_thread) CloseHandle(ready_thread);
  FreeLibrary(local_agent);
  return ready && ready_status == 0;
}

int wmain(int argc, wchar_t **argv) {
  (void)argc;
  wchar_t launcher[32768];
  DWORD length = GetModuleFileNameW(NULL, launcher,
                                    (DWORD)(sizeof(launcher) / sizeof(launcher[0])));
  if (!length || length >= sizeof(launcher) / sizeof(launcher[0])) return 2;
  wchar_t *slash = wcsrchr(launcher, L'\\');
  if (!slash) return 2;
  *slash = L'\0';

  wchar_t executable[32768];
  wchar_t agent[32768];
  if (!join_path(executable, 32768, launcher, L"bin\\DiscordDevelopment.exe") ||
      !join_path(agent, 32768, launcher,
                 L"lib\\discord-phoenix\\libkomodo-agent.dll"))
    return 2;
  if (!set_env_path(L"KMDO_ROOT", launcher, L"") ||
      !set_env_path(L"KMDO_BINDINGS", launcher,
                    L".kmdo\\build\\native-bindings.json") ||
      !set_env_path(L"KMDO_REGISTRY", launcher,
                    L".kmdo\\build\\custom-modules.json") ||
      !set_env_path(L"KMDO_BINARY", launcher, L"bin\\DiscordDevelopment.exe") ||
      !set_env_path(L"KMDO_PATCH_REPORT", launcher,
                    L".kmdo\\build\\patch-report.json") ||
      !set_env_path(L"KMDO_NATIVE_HOOKS", launcher,
                    L".kmdo\\build\\native-hooks.json") ||
      !set_env_path(L"KMDO_LOADER", launcher, L".kmdo\\runtime\\loader.mjs") ||
      !set_env_path(L"KMDO_READY_FILE", launcher,
                    L".kmdo\\runtime-status.json") ||
      !SetEnvironmentVariableW(L"KMDO_EMBEDDED", L"1"))
    return 2;

  wchar_t command_line[32768] = {0};
  size_t used = 0;
  if (!append_quoted(command_line, 32768, &used, executable)) return 2;
  for (int i = 1; i < argc; i++) {
    if (used + 1 >= 32768) return 2;
    command_line[used++] = L' ';
    command_line[used] = L'\0';
    if (!append_quoted(command_line, 32768, &used, argv[i])) return 2;
  }

  STARTUPINFOW startup = {.cb = sizeof(startup)};
  PROCESS_INFORMATION child = {0};
  if (!CreateProcessW(executable, command_line, NULL, NULL, FALSE,
                      CREATE_SUSPENDED, NULL, launcher, &startup, &child)) {
    fwprintf(stderr, L"kmdo: Phoenix start failed with Windows error %lu\n",
             GetLastError());
    return 1;
  }
  if (!inject_agent(child.hProcess, child.dwProcessId, agent)) {
    fwprintf(stderr, L"kmdo: could not load or initialize the Phoenix sidecar\n");
    TerminateProcess(child.hProcess, 126);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    return 126;
  }
  ResumeThread(child.hThread);
  CloseHandle(child.hThread);
  WaitForSingleObject(child.hProcess, INFINITE);
  DWORD status = 1;
  GetExitCodeProcess(child.hProcess, &status);
  CloseHandle(child.hProcess);
  return (int)status;
}
