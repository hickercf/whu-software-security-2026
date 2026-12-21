#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdio>
#include <ctime>
#include <string>

#include "protocol.h"

namespace sec {

// UTF-8 字符串转 Windows UTF-16 宽字符串
inline std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return L"";
    int needed = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return L"";
    std::wstring wide(needed, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), needed);
    return wide;
}

// Windows UTF-16 宽字符串转 UTF-8 字符串
inline std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return "";
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return "";
    std::string utf8(needed, '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), utf8.data(), needed, nullptr, nullptr);
    return utf8;
}

// 获取当前本地时间字符串（YYYY-MM-DD HH:MM:SS）
inline std::string CurrentTimestamp() {
    std::time_t now = std::time(nullptr);
    std::tm local_tm{};
    localtime_s(&local_tm, &now);
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                  local_tm.tm_year + 1900, local_tm.tm_mon + 1, local_tm.tm_mday,
                  local_tm.tm_hour, local_tm.tm_min, local_tm.tm_sec);
    return buf;
}

// 获取本机计算机名（UTF-8）
inline std::string GetLocalComputerNameUtf8() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(buf, &size)) {
        return WideToUtf8(std::wstring(buf, size));
    }
    return "UnknownHost";
}

// 将状态码转换为可读说明
inline const char* StatusToString(uint32_t status) {
    switch (status) {
        case SEC_STATUS_OK:            return "成功 / 会话已获准";
        case SEC_STATUS_PENDING:       return "已送达，等待被管理端确认";
        case SEC_STATUS_USER_DENIED:   return "被管理端用户已拒绝";
        case SEC_STATUS_GUARD_BLOCKED: return "被防护监测软件拦截";
        case SEC_STATUS_UNAUTHORIZED:  return "未授权会话";
        case SEC_STATUS_INVALID_PARAM: return "参数非法";
        case SEC_STATUS_ERROR:         return "执行失败";
        default:                       return "未知状态";
    }
}

} // namespace sec
