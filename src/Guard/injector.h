#pragma once

#include <cstdint>
#include <string>

namespace sec {

// mode: 1 = V1 高层 Win32 Hook，2 = V1 + ntdll / DXGI / RawInput Hook
bool InjectGuardHook(uint32_t target_pid, uint32_t mode, std::string& error);
bool DisableInjectedGuard(uint32_t target_pid, std::string& error);

// 按进程映像名自动查找被测 Agent；不依赖窗口标题。
bool FindProcessByName(const std::wstring& exe_name, uint32_t& pid, std::string& error);

} // namespace sec
