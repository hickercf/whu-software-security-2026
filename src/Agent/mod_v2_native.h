#pragma once

#include <windows.h>

#include <cstdint>
#include <string>

namespace sec {

// V2 文件写入：绕过 kernel32/CRT 的 CreateFileW/WriteFile 高层面，
// 直接调用 ntdll 的 NtCreateFile / NtWriteFile / NtClose。
class NativeFileWriter {
public:
    NativeFileWriter() = default;
    ~NativeFileWriter() { Abort(); }
    NativeFileWriter(const NativeFileWriter&) = delete;
    NativeFileWriter& operator=(const NativeFileWriter&) = delete;

    bool OpenForWrite(const std::wstring& path, std::string& error);
    bool Write(const void* data, uint32_t size, std::string& error);
    bool Close(std::string& error);
    void Abort();

private:
    HANDLE handle_ = nullptr;
};

// 复用 MoveFileExW 的原子替换原语；Guard 的 V1/V2 文件 Hook 关注数据写入，
// 该提交步骤只发生在临时文件已完整写入且长度为声明总长之后。
bool ReplaceFileAtomically(const std::wstring& temp_path,
                           const std::wstring& target_path,
                           std::string& error);

// V2 进程终止：NtOpenProcess + NtTerminateProcess，绕过 OpenProcess/TerminateProcess。
bool NativeTerminateProcessByPid(uint32_t pid, uint32_t exit_code,
                                 uint32_t& last_ntstatus, std::string& error);

} // namespace sec
