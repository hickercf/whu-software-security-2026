#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

#include "proc_list_codec.h"

namespace sec {

// P0 进程控制底层模块（独立可单测）
class ProcessManager {
public:
    // 使用 CreateToolhelp32Snapshot + QueryFullProcessImageNameW 枚举系统进程
    static bool EnumerateProcesses(std::vector<ProcListItem>& out_items, DWORD& out_win32_err);

    // 根据 PID 查找进程名（用于在 Guard 裁决弹窗中展示可读目标）
    static std::string LookupProcessNameByPid(uint32_t pid);

    // 通过 CreateProcessW 启动新进程并返回子进程 PID
    static bool StartProcess(const std::string& command_line_utf8,
                             uint32_t& out_pid,
                             DWORD& out_win32_err);

    // 通过 CreateProcessW 启动指定可执行文件（可选参数，用于文件管理“执行文件”）
    static bool ExecuteFile(const std::wstring& exe_path,
                            uint32_t& out_pid,
                            DWORD& out_win32_err);

    // 结束指定 PID 进程（调用前需检查禁止自杀或结束关键系统 PID 0/4）
    static bool TerminateProcessByPid(uint32_t pid, DWORD& out_win32_err);

    // 检查 PID 是否允许远程结束（禁止 PID 0、PID 4 以及 Agent 自身 PID）
    static bool IsKillablePid(uint32_t pid, std::string& reject_reason);
};

} // namespace sec
