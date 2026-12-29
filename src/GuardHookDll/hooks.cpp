#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <dxgi1_2.h>

#include <MinHook.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "pipe_protocol.h"

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "d3d11.lib")

namespace guard_hook {
namespace {

thread_local uint32_t tls_session_id = 0;
thread_local uint32_t tls_req_id = 0;
thread_local uint64_t tls_root_version = 0;
thread_local int tls_bypass_depth = 0;
thread_local uint32_t tls_last_decision = 0xFFFFFFFFu;

std::atomic<bool> g_installed{false};
std::atomic<uint32_t> g_mode{0};
std::mutex g_init_mtx;

class BypassScope {
public:
    BypassScope() { ++tls_bypass_depth; }
    ~BypassScope() { --tls_bypass_depth; }
};

bool MayIntercept() {
    return tls_bypass_depth == 0 && tls_session_id != 0;
}

std::string WideToUtf8(const wchar_t* text) {
    if (!text || !*text) return {};
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) return {};
    std::string result(static_cast<size_t>(size - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, result.data(), size - 1, nullptr, nullptr);
    return result;
}

std::string WideToUtf8(const std::wstring& text) {
    return WideToUtf8(text.c_str());
}

bool WaitOverlappedIo(HANDLE pipe, OVERLAPPED& ov, DWORD timeout_ms,
                      DWORD& transferred) {
    const DWORD wait = WaitForSingleObject(ov.hEvent, timeout_ms);
    if (wait == WAIT_OBJECT_0) {
        return GetOverlappedResult(pipe, &ov, &transferred, FALSE) != FALSE;
    }
    CancelIoEx(pipe, &ov);
    WaitForSingleObject(ov.hEvent, 1000);
    SetLastError(wait == WAIT_TIMEOUT ? WAIT_TIMEOUT : GetLastError());
    return false;
}

bool WritePipe(HANDLE pipe, const void* data, DWORD size, std::string& why) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) { why = "CreateEvent(write)失败"; return false; }
    DWORD transferred = 0;
    BOOL ok = WriteFile(pipe, data, size, &transferred, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        ok = WaitOverlappedIo(pipe, ov, 3000, transferred);
    }
    CloseHandle(ov.hEvent);
    if (!ok || transferred != size) {
        why = "Guard 管道写入超时或断开";
        return false;
    }
    return true;
}

bool ReadPipe(HANDLE pipe, void* data, DWORD size, DWORD timeout_ms, std::string& why) {
    OVERLAPPED ov{};
    ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ov.hEvent) { why = "CreateEvent(read)失败"; return false; }
    DWORD transferred = 0;
    BOOL ok = ReadFile(pipe, data, size, &transferred, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        ok = WaitOverlappedIo(pipe, ov, timeout_ms, transferred);
    }
    CloseHandle(ov.hEvent);
    if (!ok || transferred != size) {
        why = "Guard 管道等待裁决超时或断开";
        return false;
    }
    return true;
}

bool AskGuard(uint32_t op_type, const std::wstring& target, const std::string& detail) {
    tls_last_decision = 0xFFFFFFFFu;
    if (!MayIntercept()) return true;
    BypassScope bypass;
    sec::GuardRequest req{};
    req.magic = sec::GUARD_PIPE_MAGIC;
    req.pid = GetCurrentProcessId();
    req.tid = GetCurrentThreadId();
    req.session_id = tls_session_id;
    req.req_id = tls_req_id;
    req.op_type = op_type;
    req.root_version = tls_root_version;
    const std::string target_utf8 = WideToUtf8(target);
    if (target_utf8.size() >= sizeof(req.target_path) || detail.size() >= sizeof(req.detail)) {
        tls_last_decision = sec::GUARD_DECISION_UNAVAILABLE;
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return false;
    }
    std::snprintf(req.target_path, sizeof(req.target_path), "%s", target_utf8.c_str());
    std::snprintf(req.detail, sizeof(req.detail), "%s", detail.c_str());

    DWORD open_error = ERROR_SUCCESS;
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3; ++attempt) {
        pipe = CreateFileW(sec::GUARD_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        open_error = GetLastError();
        if (open_error != ERROR_PIPE_BUSY) break;
        WaitNamedPipeW(sec::GUARD_PIPE_NAME, 100);
    }
    if (pipe == INVALID_HANDLE_VALUE) {
        tls_last_decision = sec::GUARD_DECISION_UNAVAILABLE;
        SetLastError(open_error == ERROR_SUCCESS ? ERROR_ACCESS_DENIED : open_error);
        return false;
    }
    std::string why;
    if (!WritePipe(pipe, &req, sizeof(req), why)) {
        CloseHandle(pipe);
        tls_last_decision = sec::GUARD_DECISION_UNAVAILABLE;
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    sec::GuardResponse resp{};
    if (!ReadPipe(pipe, &resp, sizeof(resp), 33000, why) ||
        resp.magic != sec::GUARD_PIPE_MAGIC ||
        resp.session_id != req.session_id || resp.req_id != req.req_id || resp.decision > 4) {
        CloseHandle(pipe);
        tls_last_decision = sec::GUARD_DECISION_UNAVAILABLE;
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    CloseHandle(pipe);
    tls_last_decision = resp.decision;
    if (resp.decision != sec::GUARD_DECISION_ALLOW) {
        SetLastError(ERROR_ACCESS_DENIED);
        return false;
    }
    return true;
}

std::wstring UnicodeTarget(POBJECT_ATTRIBUTES attributes) {
    if (!attributes || !attributes->ObjectName ||
        !attributes->ObjectName->Buffer || attributes->ObjectName->Length == 0) return L"<native-object>";
    const size_t chars = attributes->ObjectName->Length / sizeof(wchar_t);
    return std::wstring(attributes->ObjectName->Buffer, chars);
}

uint32_t FileOpFromAccess(ACCESS_MASK access, bool* is_write = nullptr) {
    const bool write = (access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA |
                                  FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA |
                                  DELETE | WRITE_DAC | WRITE_OWNER | STANDARD_RIGHTS_WRITE)) != 0;
    if (is_write) *is_write = write;
    return write ? sec::GUARD_OP_FILE_WRITE : sec::GUARD_OP_FILE_READ;
}

// ---------------------------------------------------------------------------
// V1: high-level Win32 API hooks.
// ---------------------------------------------------------------------------

using CreateFileWFn = HANDLE (WINAPI *)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
                                        DWORD, DWORD, HANDLE);
CreateFileWFn g_original_CreateFileW = nullptr;
HANDLE WINAPI Hook_CreateFileW(LPCWSTR file_name, DWORD access, DWORD share,
                               LPSECURITY_ATTRIBUTES sa, DWORD disposition,
                               DWORD flags, HANDLE template_file) {
    constexpr DWORD kDataOrMutateMask =
        GENERIC_READ | GENERIC_WRITE | GENERIC_ALL | GENERIC_EXECUTE |
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_APPEND_DATA |
        FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA |
        DELETE | WRITE_DAC | WRITE_OWNER | STANDARD_RIGHTS_WRITE;
    if (MayIntercept() && (access & kDataOrMutateMask) != 0) {
        const uint32_t op = FileOpFromAccess(access);
        if (!AskGuard(op, file_name ? file_name : L"<null>",
                      std::string("desired_access=0x") + [&] {
                          char b[32]{}; std::snprintf(b, sizeof(b), "%08lX", access); return std::string(b);
                      }())) {
            SetLastError(ERROR_ACCESS_DENIED);
            return INVALID_HANDLE_VALUE;
        }
    }
    BypassScope b;
    return g_original_CreateFileW(file_name, access, share, sa, disposition, flags, template_file);
}

using FindFirstFileWFn = HANDLE (WINAPI *)(LPCWSTR, LPWIN32_FIND_DATAW);
FindFirstFileWFn g_original_FindFirstFileW = nullptr;
HANDLE WINAPI Hook_FindFirstFileW(LPCWSTR pattern, LPWIN32_FIND_DATAW data) {
    if (MayIntercept() && !AskGuard(sec::GUARD_OP_FILE_LIST,
                                    pattern ? pattern : L"<null>", "FindFirstFileW 目录枚举")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    BypassScope b;
    return g_original_FindFirstFileW(pattern, data);
}

using CreateProcessWFn = BOOL (WINAPI *)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                        LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID,
                                        LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
CreateProcessWFn g_original_CreateProcessW = nullptr;
BOOL WINAPI Hook_CreateProcessW(LPCWSTR app, LPWSTR cmdline, LPSECURITY_ATTRIBUTES pa,
                                LPSECURITY_ATTRIBUTES ta, BOOL inherit, DWORD flags,
                                LPVOID env, LPCWSTR cwd, LPSTARTUPINFOW startup,
                                LPPROCESS_INFORMATION info) {
    if (MayIntercept() && !AskGuard(sec::GUARD_OP_FILE_EXEC,
                                    app ? app : (cmdline ? cmdline : L"<process>"),
                                    "CreateProcessW 进程启动/远程执行")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    BypassScope b;
    return g_original_CreateProcessW(app, cmdline, pa, ta, inherit, flags, env, cwd, startup, info);
}

using TerminateProcessFn = BOOL (WINAPI *)(HANDLE, UINT);
TerminateProcessFn g_original_TerminateProcess = nullptr;
BOOL WINAPI Hook_TerminateProcess(HANDLE process, UINT code) {
    if (MayIntercept() && !AskGuard(sec::GUARD_OP_PROC_KILL,
                                    L"process-handle:" + std::to_wstring(reinterpret_cast<uintptr_t>(process)),
                                    "TerminateProcess 结束进程")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    BypassScope b;
    return g_original_TerminateProcess(process, code);
}

using CreateToolhelpFn = HANDLE (WINAPI *)(DWORD, DWORD);
CreateToolhelpFn g_original_CreateToolhelp = nullptr;
HANDLE WINAPI Hook_CreateToolhelp(DWORD flags, DWORD pid) {
    if (MayIntercept() && (flags & TH32CS_SNAPPROCESS) &&
        !AskGuard(sec::GUARD_OP_PROC_LIST, L"process://snapshot", "CreateToolhelp32Snapshot 进程枚举")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    BypassScope b;
    return g_original_CreateToolhelp(flags, pid);
}

using BitBltFn = BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, DWORD);
BitBltFn g_original_BitBlt = nullptr;
BOOL WINAPI Hook_BitBlt(HDC dest, int x, int y, int width, int height, HDC source,
                        int sx, int sy, DWORD rop) {
    if (MayIntercept() && width > 1 && height > 1 &&
        !AskGuard(sec::GUARD_OP_SCREEN_CAPTURE, L"desktop://primary", "GDI BitBlt 截屏")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    BypassScope b;
    return g_original_BitBlt(dest, x, y, width, height, source, sx, sy, rop);
}

using SendInputFn = UINT (WINAPI *)(UINT, LPINPUT, int);
SendInputFn g_original_SendInput = nullptr;
UINT WINAPI Hook_SendInput(UINT count, LPINPUT inputs, int size) {
    if (MayIntercept() && inputs && count > 0 && inputs[0].type == INPUT_MOUSE &&
        !AskGuard(sec::GUARD_OP_MOUSE_INPUT, L"desktop://primary", "SendInput 远程鼠标输入")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return 0;
    }
    BypassScope b;
    return g_original_SendInput(count, inputs, size);
}

using SetWindowsHookExWFn = HHOOK (WINAPI *)(int, HOOKPROC, HINSTANCE, DWORD);
SetWindowsHookExWFn g_original_SetWindowsHookExW = nullptr;
HHOOK WINAPI Hook_SetWindowsHookExW(int id, HOOKPROC proc, HINSTANCE instance, DWORD tid) {
    if (MayIntercept() && id == WH_KEYBOARD_LL &&
        !AskGuard(sec::GUARD_OP_KEYLOG, L"input://keyboard", "SetWindowsHookExW(WH_KEYBOARD_LL)")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    }
    BypassScope b;
    return g_original_SetWindowsHookExW(id, proc, instance, tid);
}

using RegisterRawInputDevicesFn = BOOL (WINAPI *)(PCRAWINPUTDEVICE, UINT, UINT);
RegisterRawInputDevicesFn g_original_RegisterRawInputDevices = nullptr;
BOOL WINAPI Hook_RegisterRawInputDevices(PCRAWINPUTDEVICE devices, UINT count, UINT size) {
    bool keyboard = false;
    if (devices) {
        for (UINT i = 0; i < count; ++i) {
            if (devices[i].usUsagePage == 0x01 && devices[i].usUsage == 0x06) {
                keyboard = true;
                break;
            }
        }
    }
    if (MayIntercept() && keyboard &&
        !AskGuard(sec::GUARD_OP_KEYLOG, L"input://keyboard", "RegisterRawInputDevices 键盘原始输入")) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    BypassScope b;
    return g_original_RegisterRawInputDevices(devices, count, size);
}

// ---------------------------------------------------------------------------
// V2: native ntdll hooks and COM/DXGI vtable hook.
// ---------------------------------------------------------------------------

using NtCreateFileFn = NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                         PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG,
                                         ULONG, ULONG, PVOID, ULONG);
NtCreateFileFn g_original_NtCreateFile = nullptr;
NTSTATUS NTAPI Hook_NtCreateFile(PHANDLE handle, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
                                 PIO_STATUS_BLOCK iosb, PLARGE_INTEGER alloc_size,
                                 ULONG attributes, ULONG share, ULONG disposition,
                                 ULONG options, PVOID ea, ULONG ea_len) {
    if (MayIntercept()) {
        bool write = false;
        const uint32_t op = FileOpFromAccess(access, &write);
        const std::string detail = write ? "NtCreateFile 写入/覆盖" : "NtCreateFile 读取";
        if (!AskGuard(op, UnicodeTarget(oa), detail)) return static_cast<NTSTATUS>(0xC0000022L);
    }
    BypassScope b;
    return g_original_NtCreateFile(handle, access, oa, iosb, alloc_size, attributes,
                                   share, disposition, options, ea, ea_len);
}

using NtOpenFileFn = NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                       PIO_STATUS_BLOCK, ULONG, ULONG);
NtOpenFileFn g_original_NtOpenFile = nullptr;
NTSTATUS NTAPI Hook_NtOpenFile(PHANDLE handle, ACCESS_MASK access, POBJECT_ATTRIBUTES oa,
                               PIO_STATUS_BLOCK iosb, ULONG share, ULONG options) {
    if (MayIntercept() && !AskGuard(FileOpFromAccess(access), UnicodeTarget(oa), "NtOpenFile")) {
        return static_cast<NTSTATUS>(0xC0000022L);
    }
    BypassScope b;
    return g_original_NtOpenFile(handle, access, oa, iosb, share, options);
}

using NtQueryDirectoryFileFn = NTSTATUS (NTAPI *)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                                 PIO_STATUS_BLOCK, PVOID, ULONG, FILE_INFORMATION_CLASS,
                                                 BOOLEAN, PUNICODE_STRING, BOOLEAN);
NtQueryDirectoryFileFn g_original_NtQueryDirectoryFile = nullptr;
NTSTATUS NTAPI Hook_NtQueryDirectoryFile(HANDLE file, HANDLE event, PIO_APC_ROUTINE apc,
                                         PVOID apc_context, PIO_STATUS_BLOCK iosb, PVOID buffer,
                                         ULONG length, FILE_INFORMATION_CLASS info_class,
                                         BOOLEAN return_single, PUNICODE_STRING name, BOOLEAN restart) {
    if (MayIntercept() && !AskGuard(sec::GUARD_OP_FILE_LIST, L"directory://native",
                                    "NtQueryDirectoryFile 目录枚举")) {
        return static_cast<NTSTATUS>(0xC0000022L);
    }
    BypassScope b;
    return g_original_NtQueryDirectoryFile(file, event, apc, apc_context, iosb, buffer, length,
                                           info_class, return_single, name, restart);
}

using NtTerminateProcessFn = NTSTATUS (NTAPI *)(HANDLE, NTSTATUS);
NtTerminateProcessFn g_original_NtTerminateProcess = nullptr;
NTSTATUS NTAPI Hook_NtTerminateProcess(HANDLE process, NTSTATUS status) {
    if (MayIntercept() && !AskGuard(sec::GUARD_OP_PROC_KILL,
                                    L"process-handle:" + std::to_wstring(reinterpret_cast<uintptr_t>(process)),
                                    "NtTerminateProcess 结束进程")) {
        return static_cast<NTSTATUS>(0xC0000022L);
    }
    BypassScope b;
    return g_original_NtTerminateProcess(process, status);
}

using NtQuerySystemInformationFn = NTSTATUS (NTAPI *)(ULONG, PVOID, ULONG, PULONG);
NtQuerySystemInformationFn g_original_NtQuerySystemInformation = nullptr;
NTSTATUS NTAPI Hook_NtQuerySystemInformation(ULONG info_class, PVOID info, ULONG length, PULONG ret) {
    if (MayIntercept() && info_class == 5 &&
        !AskGuard(sec::GUARD_OP_PROC_LIST, L"process://native", "NtQuerySystemInformation 进程枚举")) {
        return static_cast<NTSTATUS>(0xC0000022L);
    }
    BypassScope b;
    return g_original_NtQuerySystemInformation(info_class, info, length, ret);
}

using DuplicateOutputFn = HRESULT (STDMETHODCALLTYPE *)(IDXGIOutput1*, IUnknown*,
                                                         IDXGIOutputDuplication**);
DuplicateOutputFn g_original_DuplicateOutput = nullptr;
HRESULT STDMETHODCALLTYPE Hook_DuplicateOutput(IDXGIOutput1* self, IUnknown* device,
                                                IDXGIOutputDuplication** duplication) {
    if (MayIntercept() && !AskGuard(sec::GUARD_OP_SCREEN_CAPTURE, L"desktop://primary",
                                    "IDXGIOutput1::DuplicateOutput 桌面复制")) {
        return E_ACCESSDENIED;
    }
    BypassScope b;
    return g_original_DuplicateOutput(self, device, duplication);
}

struct HookEntry {
    const char* name;
    HMODULE module;
    LPVOID* original;
    LPVOID detour;
    bool v2_only;
    bool optional;
};

bool InstallOne(const HookEntry& entry) {
    if (!entry.module) return false;
    LPVOID target = reinterpret_cast<LPVOID>(GetProcAddress(entry.module, entry.name));
    if (!target) return entry.optional;
    const MH_STATUS status = MH_CreateHook(target, entry.detour, entry.original);
    if (status != MH_OK && status != MH_ERROR_ALREADY_CREATED) {
        if (entry.optional) return true;
        return false;
    }
    return true;
}

bool InstallDxgiHook() {
    IDXGIFactory1* factory = nullptr;
    IDXGIAdapter1* adapter = nullptr;
    IDXGIOutput* output = nullptr;
    IDXGIOutput1* output1 = nullptr;
    bool ok = false;
    if (SUCCEEDED(CreateDXGIFactory1(__uuidof(IDXGIFactory1), reinterpret_cast<void**>(&factory))) &&
        factory) {
        for (UINT i = 0; SUCCEEDED(factory->EnumAdapters1(i, &adapter)); ++i) {
            if (SUCCEEDED(adapter->EnumOutputs(0, &output)) && output) {
                if (SUCCEEDED(output->QueryInterface(__uuidof(IDXGIOutput1),
                                                     reinterpret_cast<void**>(&output1))) && output1) {
                    // C++ 接口没有公开 lpVtbl 成员。IUnknown 起第 22 个槽位是
                    // IDXGIOutput1::DuplicateOutput（前面依次是 IUnknown、IDXGIObject、
                    // IDXGIOutput 与 IDXGIOutput1 的其余方法）。
                    void** vtable = *reinterpret_cast<void***>(output1);
                    LPVOID target = vtable ? vtable[22] : nullptr;
                    if (target &&
                        MH_CreateHook(target, reinterpret_cast<LPVOID>(Hook_DuplicateOutput),
                                      reinterpret_cast<LPVOID*>(&g_original_DuplicateOutput)) == MH_OK) {
                        ok = true;
                    }
                    output1->Release();
                    output1 = nullptr;
                }
                output->Release();
                output = nullptr;
            }
            adapter->Release();
            adapter = nullptr;
            if (ok) break;
        }
        factory->Release();
    }
    return ok;
}

} // namespace

bool Install(uint32_t mode) {
    std::lock_guard<std::mutex> lk(g_init_mtx);
    if (g_installed.load()) return true;
    if (mode < 1 || mode > 2) return false;
    if (MH_Initialize() != MH_OK) return false;

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    HMODULE gdi32 = GetModuleHandleW(L"gdi32.dll");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    std::vector<HookEntry> entries = {
        {"CreateFileW", kernel32, reinterpret_cast<LPVOID*>(&g_original_CreateFileW),
         reinterpret_cast<LPVOID>(Hook_CreateFileW), false, false},
        {"FindFirstFileW", kernel32, reinterpret_cast<LPVOID*>(&g_original_FindFirstFileW),
         reinterpret_cast<LPVOID>(Hook_FindFirstFileW), false, false},
        {"CreateProcessW", kernel32, reinterpret_cast<LPVOID*>(&g_original_CreateProcessW),
         reinterpret_cast<LPVOID>(Hook_CreateProcessW), false, false},
        {"TerminateProcess", kernel32, reinterpret_cast<LPVOID*>(&g_original_TerminateProcess),
         reinterpret_cast<LPVOID>(Hook_TerminateProcess), false, false},
        {"CreateToolhelp32Snapshot", kernel32, reinterpret_cast<LPVOID*>(&g_original_CreateToolhelp),
         reinterpret_cast<LPVOID>(Hook_CreateToolhelp), false, false},
        {"BitBlt", gdi32, reinterpret_cast<LPVOID*>(&g_original_BitBlt),
         reinterpret_cast<LPVOID>(Hook_BitBlt), false, false},
        {"SendInput", user32, reinterpret_cast<LPVOID*>(&g_original_SendInput),
         reinterpret_cast<LPVOID>(Hook_SendInput), false, false},
        {"SetWindowsHookExW", user32, reinterpret_cast<LPVOID*>(&g_original_SetWindowsHookExW),
         reinterpret_cast<LPVOID>(Hook_SetWindowsHookExW), false, false},
        {"RegisterRawInputDevices", user32,
         reinterpret_cast<LPVOID*>(&g_original_RegisterRawInputDevices),
         reinterpret_cast<LPVOID>(Hook_RegisterRawInputDevices), true, true},
        {"NtCreateFile", ntdll, reinterpret_cast<LPVOID*>(&g_original_NtCreateFile),
         reinterpret_cast<LPVOID>(Hook_NtCreateFile), true, true},
        {"NtOpenFile", ntdll, reinterpret_cast<LPVOID*>(&g_original_NtOpenFile),
         reinterpret_cast<LPVOID>(Hook_NtOpenFile), true, true},
        {"NtQueryDirectoryFile", ntdll, reinterpret_cast<LPVOID*>(&g_original_NtQueryDirectoryFile),
         reinterpret_cast<LPVOID>(Hook_NtQueryDirectoryFile), true, true},
        {"NtTerminateProcess", ntdll, reinterpret_cast<LPVOID*>(&g_original_NtTerminateProcess),
         reinterpret_cast<LPVOID>(Hook_NtTerminateProcess), true, true},
        {"NtQuerySystemInformation", ntdll,
         reinterpret_cast<LPVOID*>(&g_original_NtQuerySystemInformation),
         reinterpret_cast<LPVOID>(Hook_NtQuerySystemInformation), true, true},
    };
    bool ok = true;
    for (const auto& entry : entries) {
        if (entry.v2_only && mode < 2) continue;
        if (!InstallOne(entry) && !entry.optional) { ok = false; break; }
    }
    if (ok && mode >= 2) InstallDxgiHook(); // DXGI 在无显示设备的虚拟机中允许缺失
    if (ok) ok = (MH_EnableHook(MH_ALL_HOOKS) == MH_OK);
    if (!ok) {
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
        return false;
    }
    g_mode.store(mode);
    g_installed.store(true);
    return true;
}

void Uninstall() {
    std::lock_guard<std::mutex> lk(g_init_mtx);
    if (!g_installed.exchange(false)) return;
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
}

void SetContext(uint32_t session_id, uint32_t req_id, uint64_t root_version) {
    tls_session_id = session_id;
    tls_req_id = req_id;
    tls_root_version = root_version;
    tls_last_decision = 0xFFFFFFFFu;
}

void SetRequestId(uint32_t req_id) { tls_req_id = req_id; tls_last_decision = 0xFFFFFFFFu; }
void ClearContext() { tls_session_id = 0; tls_req_id = 0; tls_root_version = 0; }
void SetBypass(int bypass) { tls_bypass_depth = bypass ? tls_bypass_depth + 1 : std::max(0, tls_bypass_depth - 1); }
uint32_t GetLastDecision() { return tls_last_decision; }

} // namespace guard_hook
