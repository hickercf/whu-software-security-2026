#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>

#include <cstdio>
#include <string>

#include "mod_v2_native.h"

namespace sec {
namespace {

using NtCreateFileFn = NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
                                         PIO_STATUS_BLOCK, PLARGE_INTEGER, ULONG, ULONG,
                                         ULONG, ULONG, PVOID, ULONG);
using NtWriteFileFn = NTSTATUS (NTAPI *)(HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID,
                                        PIO_STATUS_BLOCK, const void*, ULONG,
                                        PLARGE_INTEGER, PULONG);
using NtCloseFn = NTSTATUS (NTAPI *)(HANDLE);
using NtOpenProcessFn = NTSTATUS (NTAPI *)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, CLIENT_ID*);
using NtTerminateProcessFn = NTSTATUS (NTAPI *)(HANDLE, NTSTATUS);

template <typename T>
T Resolve(const char* name) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll ? reinterpret_cast<T>(GetProcAddress(ntdll, name)) : nullptr;
}

std::string StatusText(const char* call, NTSTATUS status) {
    char code[16]{};
    std::snprintf(code, sizeof(code), "0x%08lX", static_cast<unsigned long>(status));
    return std::string(call) + " 失败，NTSTATUS=" + code;
}

bool MakeNativePath(const std::wstring& path, std::wstring& nt_path, std::string& error) {
    std::wstring absolute = path;
    if (path.size() < 3 || path[1] != L':') {
        wchar_t buffer[32768]{};
        const DWORD len = GetFullPathNameW(path.c_str(), static_cast<DWORD>(std::size(buffer)),
                                           buffer, nullptr);
        if (len == 0 || len >= std::size(buffer)) {
            error = "无法规范化为绝对路径";
            return false;
        }
        absolute.assign(buffer, len);
    }
    if (absolute.rfind(L"\\\\?\\", 0) == 0) {
        nt_path = L"\\??\\" + absolute.substr(4);
    } else {
        nt_path = L"\\??\\" + absolute;
    }
    return true;
}

} // namespace

bool NativeFileWriter::OpenForWrite(const std::wstring& path, std::string& error) {
    Abort();
    auto nt_create = Resolve<NtCreateFileFn>("NtCreateFile");
    if (!nt_create) {
        error = "无法解析 NtCreateFile";
        return false;
    }
    std::wstring nt_path;
    if (!MakeNativePath(path, nt_path, error)) return false;
    UNICODE_STRING name{};
    name.Buffer = nt_path.data();
    name.Length = static_cast<USHORT>(nt_path.size() * sizeof(wchar_t));
    name.MaximumLength = static_cast<USHORT>((nt_path.size() + 1) * sizeof(wchar_t));
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    attributes.RootDirectory = nullptr;
    attributes.ObjectName = &name;
    attributes.Attributes = OBJ_CASE_INSENSITIVE;
    IO_STATUS_BLOCK iosb{};
    HANDLE handle = nullptr;
    const NTSTATUS status = nt_create(
        &handle,
        GENERIC_WRITE | SYNCHRONIZE | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES,
        &attributes, &iosb, nullptr, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ,
        FILE_OVERWRITE_IF, FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
        nullptr, 0);
    if (status < 0) {
        error = StatusText("NtCreateFile", status);
        return false;
    }
    handle_ = handle;
    return true;
}

bool NativeFileWriter::Write(const void* data, uint32_t size, std::string& error) {
    if (!handle_ || size == 0) return size == 0;
    auto nt_write = Resolve<NtWriteFileFn>("NtWriteFile");
    if (!nt_write) {
        error = "无法解析 NtWriteFile";
        return false;
    }
    IO_STATUS_BLOCK iosb{};
    const NTSTATUS status = nt_write(handle_, nullptr, nullptr, nullptr, &iosb,
                                     data, size, nullptr, nullptr);
    if (status < 0 || iosb.Information != size) {
        error = status < 0 ? StatusText("NtWriteFile", status)
                           : "NtWriteFile 写入字节数不完整";
        return false;
    }
    return true;
}

bool NativeFileWriter::Close(std::string& error) {
    if (!handle_) return true;
    auto nt_close = Resolve<NtCloseFn>("NtClose");
    HANDLE handle = handle_;
    handle_ = nullptr;
    if (!nt_close) {
        error = "无法解析 NtClose";
        return false;
    }
    const NTSTATUS status = nt_close(handle);
    if (status < 0) {
        error = StatusText("NtClose", status);
        return false;
    }
    return true;
}

void NativeFileWriter::Abort() {
    if (handle_) {
        if (auto nt_close = Resolve<NtCloseFn>("NtClose")) nt_close(handle_);
        handle_ = nullptr;
    }
}

bool ReplaceFileAtomically(const std::wstring& temp_path,
                           const std::wstring& target_path,
                           std::string& error) {
    if (!MoveFileExW(temp_path.c_str(), target_path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        error = "MoveFileExW 原子替换失败，GetLastError=" + std::to_string(GetLastError());
        return false;
    }
    return true;
}

bool NativeTerminateProcessByPid(uint32_t pid, uint32_t exit_code,
                                 uint32_t& last_ntstatus, std::string& error) {
    last_ntstatus = 0;
    auto nt_open = Resolve<NtOpenProcessFn>("NtOpenProcess");
    auto nt_terminate = Resolve<NtTerminateProcessFn>("NtTerminateProcess");
    auto nt_close = Resolve<NtCloseFn>("NtClose");
    if (!nt_open || !nt_terminate || !nt_close) {
        error = "无法解析 ntdll 进程控制函数";
        return false;
    }
    CLIENT_ID cid{};
    cid.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(pid));
    cid.UniqueThread = nullptr;
    OBJECT_ATTRIBUTES attributes{};
    attributes.Length = sizeof(attributes);
    HANDLE process = nullptr;
    NTSTATUS status = nt_open(&process, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                              &attributes, &cid);
    if (status < 0) {
        last_ntstatus = static_cast<uint32_t>(status);
        error = StatusText("NtOpenProcess", status);
        return false;
    }
    status = nt_terminate(process, static_cast<NTSTATUS>(exit_code));
    nt_close(process);
    if (status < 0) {
        last_ntstatus = static_cast<uint32_t>(status);
        error = StatusText("NtTerminateProcess", status);
        return false;
    }
    return true;
}

} // namespace sec
