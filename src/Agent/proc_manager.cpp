#include "proc_manager.h"

#include <tlhelp32.h>

#include <algorithm>
#include <iterator>

#include "str_utils.h"

namespace sec {

bool ProcessManager::EnumerateProcesses(std::vector<ProcListItem>& out_items, DWORD& out_win32_err) {
    out_items.clear();
    out_win32_err = ERROR_SUCCESS;

    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        out_win32_err = GetLastError();
        return false;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(hSnap, &pe)) {
        DWORD err = GetLastError();
        CloseHandle(hSnap);
        if (err == ERROR_NO_MORE_FILES) {
            return true;
        }
        out_win32_err = err;
        return false;
    }

    do {
        ProcListItem item{};
        item.pid        = pe.th32ProcessID;
        item.parent_pid = pe.th32ParentProcessID;
        item.name       = WideToUtf8(pe.szExeFile);

        if (pe.th32ProcessID != 0) {
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hProc) {
                wchar_t path_buf[MAX_PATH * 4]{};
                DWORD path_len = static_cast<DWORD>(std::size(path_buf));
                if (QueryFullProcessImageNameW(hProc, 0, path_buf, &path_len) && path_len > 0) {
                    item.image_path = WideToUtf8(std::wstring(path_buf, path_len));
                }
                CloseHandle(hProc);
            }
        }
        out_items.push_back(std::move(item));
    } while (Process32NextW(hSnap, &pe));

    CloseHandle(hSnap);

    std::sort(out_items.begin(), out_items.end(), [](const ProcListItem& a, const ProcListItem& b) {
        return a.pid < b.pid;
    });
    return true;
}

std::string ProcessManager::LookupProcessNameByPid(uint32_t pid) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) return "";

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    std::string found;
    if (Process32FirstW(hSnap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                found = WideToUtf8(pe.szExeFile);
                break;
            }
        } while (Process32NextW(hSnap, &pe));
    }
    CloseHandle(hSnap);
    return found;
}

bool ProcessManager::StartProcess(const std::string& command_line_utf8,
                                  uint32_t& out_pid,
                                  DWORD& out_win32_err) {
    out_pid       = 0;
    out_win32_err = ERROR_SUCCESS;

    std::wstring cmd_wide = Utf8ToWide(command_line_utf8);
    if (cmd_wide.empty()) {
        out_win32_err = ERROR_INVALID_PARAMETER;
        return false;
    }

    // CreateProcessW 可能原地改写 lpCommandLine，必须提供可写且带 '\0' 结尾的缓冲区
    std::vector<wchar_t> mutable_cmd(cmd_wide.begin(), cmd_wide.end());
    mutable_cmd.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        out_win32_err = GetLastError();
        return false;
    }

    out_pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool ProcessManager::ExecuteFile(const std::wstring& exe_path,
                                 uint32_t& out_pid,
                                 DWORD& out_win32_err) {
    out_pid       = 0;
    out_win32_err = ERROR_SUCCESS;

    if (exe_path.empty()) {
        out_win32_err = ERROR_INVALID_PARAMETER;
        return false;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessW(exe_path.c_str(), nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        out_win32_err = GetLastError();
        return false;
    }

    out_pid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

bool ProcessManager::IsKillablePid(uint32_t pid, std::string& reject_reason) {
    if (pid == 0 || pid == 4) {
        reject_reason = "禁止结束系统核心进程 (PID=" + std::to_string(pid) + ")";
        return false;
    }
    if (pid == GetCurrentProcessId()) {
        reject_reason = "禁止远程结束被管理端自身进程 (PID=" + std::to_string(pid) + ")";
        return false;
    }
    return true;
}

bool ProcessManager::TerminateProcessByPid(uint32_t pid, DWORD& out_win32_err) {
    out_win32_err = ERROR_SUCCESS;

    HANDLE hProc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid);
    if (!hProc) {
        out_win32_err = GetLastError();
        return false;
    }

    if (!TerminateProcess(hProc, 1)) {
        out_win32_err = GetLastError();
        CloseHandle(hProc);
        return false;
    }

    WaitForSingleObject(hProc, 3000);
    CloseHandle(hProc);
    return true;
}

} // namespace sec
