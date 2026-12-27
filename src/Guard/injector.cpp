#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <tlhelp32.h>

#include <cstring>
#include <string>
#include <vector>

#include "injector.h"
#include "str_utils.h"

namespace sec {
namespace {

std::wstring OwnDirectory() {
    std::vector<wchar_t> buffer(32768);
    const DWORD len = GetModuleFileNameW(nullptr, buffer.data(),
                                         static_cast<DWORD>(buffer.size()));
    std::wstring path(buffer.data(), len);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? L"." : path.substr(0, slash);
}

struct ModuleInfo {
    uintptr_t base = 0;
    std::wstring path;
};

bool FindRemoteModule(HANDLE process, const wchar_t* wanted, ModuleInfo& info) {
    const DWORD pid = GetProcessId(process);
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (BOOL ok = Module32FirstW(snapshot, &entry); ok; ok = Module32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szModule, wanted) == 0) {
            info.base = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
            info.path = entry.szExePath;
            found = true;
            break;
        }
    }
    CloseHandle(snapshot);
    return found;
}

bool WaitRemoteThread(HANDLE thread, DWORD timeout_ms, DWORD& exit_code) {
    if (WaitForSingleObject(thread, timeout_ms) != WAIT_OBJECT_0) return false;
    return GetExitCodeThread(thread, &exit_code) != FALSE;
}

bool RemoteCall(HANDLE process, LPVOID remote_function, LPVOID argument,
                DWORD timeout_ms, DWORD_PTR& exit_code, std::string& error) {
    DWORD tid = 0;
    HANDLE thread = CreateRemoteThread(process, nullptr, 0,
                                       reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_function),
                                       argument, 0, &tid);
    if (!thread) {
        error = "CreateRemoteThread 失败，GetLastError=" + std::to_string(GetLastError());
        return false;
    }
    DWORD code = 0;
    const bool completed = WaitRemoteThread(thread, timeout_ms, code);
    CloseHandle(thread);
    if (!completed) {
        error = "等待目标进程中的 Guard 初始化线程超时";
        return false;
    }
    exit_code = static_cast<DWORD_PTR>(code);
    return true;
}

bool GetLocalExportRva(const std::wstring& dll_path, const char* export_name, uintptr_t& rva) {
    HMODULE local = LoadLibraryW(dll_path.c_str());
    if (!local) {
        return false;
    }
    void* proc = reinterpret_cast<void*>(GetProcAddress(local, export_name));
    rva = proc ? reinterpret_cast<uintptr_t>(proc) - reinterpret_cast<uintptr_t>(local) : 0;
    FreeLibrary(local);
    return rva != 0;
}

bool OpenTarget(uint32_t pid, DWORD access, HANDLE& process, std::string& error) {
    process = OpenProcess(access, FALSE, pid);
    if (!process) {
        error = "OpenProcess(pid=" + std::to_string(pid) +
                ") 失败，GetLastError=" + std::to_string(GetLastError()) +
                "；请确认 Guard 与 Agent 位数一致、会话相同，且 Guard 有足够权限";
        return false;
    }
    return true;
}

} // namespace

bool InjectGuardHook(uint32_t target_pid, uint32_t mode, std::string& error) {
    if (mode < 1 || mode > 2) {
        error = "Guard 模式必须是 1(V1) 或 2(V2)";
        return false;
    }
    const std::wstring dll_path = OwnDirectory() + L"\\GuardHookDll.dll";
    if (GetFileAttributesW(dll_path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        error = "找不到 GuardHookDll.dll（应与 Guard.exe 同目录）";
        return false;
    }
    uintptr_t install_rva = 0;
    if (!GetLocalExportRva(dll_path, "SecGuardInstall", install_rva)) {
        error = "无法解析 GuardHookDll 的 SecGuardInstall 导出";
        return false;
    }

    HANDLE process = nullptr;
    if (!OpenTarget(target_pid,
                    PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
                    PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                    process, error)) {
        return false;
    }

    ModuleInfo existing;
    const bool already_loaded = FindRemoteModule(process, L"GuardHookDll.dll", existing);
    auto cleanup_path = [&](LPVOID remote_path) {
        if (remote_path) {
            VirtualFreeEx(process, remote_path, 0, MEM_RELEASE);
        }
    };
    LPVOID remote_path = nullptr;
    if (!already_loaded) {
        const SIZE_T path_bytes = (dll_path.size() + 1) * sizeof(wchar_t);
        remote_path = VirtualAllocEx(process, nullptr, path_bytes, MEM_COMMIT | MEM_RESERVE,
                                     PAGE_READWRITE);
        if (!remote_path) {
            error = "VirtualAllocEx 失败，GetLastError=" + std::to_string(GetLastError());
            CloseHandle(process);
            return false;
        }
        SIZE_T written = 0;
        if (!WriteProcessMemory(process, remote_path, dll_path.c_str(), path_bytes, &written) ||
            written != path_bytes) {
            error = "WriteProcessMemory(DLL 路径) 失败，GetLastError=" + std::to_string(GetLastError());
            cleanup_path(remote_path);
            CloseHandle(process);
            return false;
        }
        HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
        FARPROC load_library = kernel32 ? GetProcAddress(kernel32, "LoadLibraryW") : nullptr;
        if (!load_library) {
            error = "无法获取 LoadLibraryW 地址";
            cleanup_path(remote_path);
            CloseHandle(process);
            return false;
        }
        DWORD_PTR module_result = 0;
        const bool loaded = RemoteCall(process, reinterpret_cast<LPVOID>(load_library), remote_path,
                                       10000, module_result, error);
        cleanup_path(remote_path);
        if (!loaded || module_result == 0) {
            if (error.empty()) error = "LoadLibraryW 在目标进程中失败（可能位数/权限不匹配）";
            CloseHandle(process);
            return false;
        }
    }

    ModuleInfo info;
    if (!FindRemoteModule(process, L"GuardHookDll.dll", info)) {
        error = "DLL 已加载但无法在目标模块列表中找到 GuardHookDll.dll";
        CloseHandle(process);
        return false;
    }
    DWORD_PTR install_result = 0;
    if (!RemoteCall(process, reinterpret_cast<LPVOID>(info.base + install_rva),
                    reinterpret_cast<LPVOID>(static_cast<uintptr_t>(mode)), 15000,
                    install_result, error)) {
        CloseHandle(process);
        return false;
    }
    CloseHandle(process);
    if (install_result == 0) {
        error = "SecGuardInstall 返回失败（Hook 创建或启用失败）";
        return false;
    }
    return true;
}

bool DisableInjectedGuard(uint32_t target_pid, std::string& error) {
    const std::wstring dll_path = OwnDirectory() + L"\\GuardHookDll.dll";
    uintptr_t uninstall_rva = 0;
    if (!GetLocalExportRva(dll_path, "SecGuardUninstall", uninstall_rva)) {
        error = "无法解析 SecGuardUninstall 导出";
        return false;
    }
    HANDLE process = nullptr;
    if (!OpenTarget(target_pid, PROCESS_CREATE_THREAD | PROCESS_VM_READ |
                    PROCESS_QUERY_INFORMATION, process, error)) return false;
    ModuleInfo info;
    if (!FindRemoteModule(process, L"GuardHookDll.dll", info)) {
        error = "目标进程未加载 GuardHookDll.dll";
        CloseHandle(process);
        return false;
    }
    DWORD_PTR result = 0;
    const bool ok = RemoteCall(process, reinterpret_cast<LPVOID>(info.base + uninstall_rva),
                               nullptr, 8000, result, error);
    CloseHandle(process);
    return ok;
}

bool FindProcessByName(const std::wstring& exe_name, uint32_t& pid, std::string& error) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        error = "CreateToolhelp32Snapshot 失败";
        return false;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (BOOL ok = Process32FirstW(snapshot, &entry); ok; ok = Process32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szExeFile, exe_name.c_str()) == 0 &&
            entry.th32ProcessID != GetCurrentProcessId()) {
            pid = entry.th32ProcessID;
            found = true;
            break;
        }
    }
    CloseHandle(snapshot);
    if (!found) error = "未找到名为 " + sec::WideToUtf8(exe_name) + " 的进程";
    return found;
}

} // namespace sec
