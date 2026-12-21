#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "protocol.h"

namespace sec {

struct FileListItem {
    uint8_t     entry_type     = FILE_ENTRY_FILE;
    std::string name;
    uint64_t    size_bytes     = 0;
    uint64_t    mtime_filetime = 0;
};

struct FileListData {
    std::string               rel_dir;
    uint64_t                  generated_utc_filetime = 0;
    std::vector<FileListItem> items;
};

inline uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

inline uint64_t GetCurrentUtcFileTimeU64() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToU64(ft);
}

inline std::string FormatFileTimeUtc(uint64_t filetime_u64) {
    if (filetime_u64 == 0) {
        return "-";
    }
    FILETIME ft{};
    ft.dwLowDateTime  = static_cast<DWORD>(filetime_u64 & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(filetime_u64 >> 32);
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) {
        return "-";
    }
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u.%03uZ",
                  st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}

inline const char* EntryTypeToString(uint8_t entry_type) {
    switch (entry_type) {
        case FILE_ENTRY_FILE: return "文件";
        case FILE_ENTRY_DIR:  return "目录";
        case FILE_ENTRY_LINK: return "链接";
        default:              return "未知";
    }
}

// 编码目录列表到载荷缓冲区：严格校验 max_payload，超限即清空输出并报错（绝不输出半份列表）
inline bool EncodeFileList(const FileListData& data,
                           std::vector<uint8_t>& out,
                           uint32_t max_payload = PROTO_MAX_PAYLOAD,
                           std::string* err = nullptr) {
    out.clear();

    if (data.rel_dir.size() > 65535) {
        if (err) *err = "相对目录路径过长";
        return false;
    }

    const size_t base_size = sizeof(FileListRespHeader) + data.rel_dir.size();
    if (base_size > max_payload) {
        if (err) *err = "目录过大，超过单帧上限";
        return false;
    }

    // 预扫描总字节数，确保整包在上限以内
    size_t total_size = base_size;
    for (const auto& item : data.items) {
        if (item.name.size() > 65535) {
            if (err) *err = "文件名过长: " + item.name;
            return false;
        }
        const size_t item_bytes = sizeof(FileListEntryHeader) + item.name.size();
        if (item_bytes > max_payload || total_size > max_payload - item_bytes) {
            if (err) *err = "目录过大，超过单帧上限";
            return false;
        }
        total_size += item_bytes;
    }

    out.resize(total_size);
    size_t pos = 0;

    FileListRespHeader resp_hdr{};
    resp_hdr.entry_count            = static_cast<uint32_t>(data.items.size());
    resp_hdr.rel_dir_len            = static_cast<uint16_t>(data.rel_dir.size());
    resp_hdr.generated_utc_filetime = data.generated_utc_filetime;
    std::memcpy(out.data() + pos, &resp_hdr, sizeof(resp_hdr));
    pos += sizeof(resp_hdr);

    if (!data.rel_dir.empty()) {
        std::memcpy(out.data() + pos, data.rel_dir.data(), data.rel_dir.size());
        pos += data.rel_dir.size();
    }

    for (const auto& item : data.items) {
        FileListEntryHeader eh{};
        eh.entry_type     = item.entry_type;
        eh.name_len       = static_cast<uint16_t>(item.name.size());
        eh.size_bytes     = (item.entry_type == FILE_ENTRY_FILE) ? item.size_bytes : 0;
        eh.mtime_filetime = item.mtime_filetime;
        std::memcpy(out.data() + pos, &eh, sizeof(eh));
        pos += sizeof(eh);

        if (!item.name.empty()) {
            std::memcpy(out.data() + pos, item.name.data(), item.name.size());
            pos += item.name.size();
        }
    }

    return true;
}

// 解码目录列表：严格校验每项边界和总字节数，防止截断包被当作完整列表
inline bool DecodeFileList(const std::vector<uint8_t>& buf,
                           FileListData& out,
                           std::string* err = nullptr) {
    out = FileListData{};
    if (buf.size() < sizeof(FileListRespHeader)) {
        if (err) *err = "目录响应长度不足";
        return false;
    }

    FileListRespHeader resp_hdr{};
    std::memcpy(&resp_hdr, buf.data(), sizeof(resp_hdr));
    size_t pos = sizeof(resp_hdr);

    if (pos + resp_hdr.rel_dir_len > buf.size()) {
        if (err) *err = "目录响应路径字段越界";
        return false;
    }

    out.rel_dir.assign(reinterpret_cast<const char*>(buf.data() + pos), resp_hdr.rel_dir_len);
    pos += resp_hdr.rel_dir_len;
    out.generated_utc_filetime = resp_hdr.generated_utc_filetime;

    out.items.reserve(resp_hdr.entry_count < 4096 ? resp_hdr.entry_count : 4096);
    for (uint32_t i = 0; i < resp_hdr.entry_count; ++i) {
        if (pos + sizeof(FileListEntryHeader) > buf.size()) {
            out = FileListData{};
            if (err) *err = "目录条目头部被截断";
            return false;
        }
        FileListEntryHeader eh{};
        std::memcpy(&eh, buf.data() + pos, sizeof(eh));
        pos += sizeof(eh);

        if (pos + eh.name_len > buf.size()) {
            out = FileListData{};
            if (err) *err = "目录条目名称被截断";
            return false;
        }

        FileListItem item{};
        item.entry_type = eh.entry_type;
        item.name.assign(reinterpret_cast<const char*>(buf.data() + pos), eh.name_len);
        pos += eh.name_len;
        item.size_bytes     = eh.size_bytes;
        item.mtime_filetime = eh.mtime_filetime;
        out.items.push_back(std::move(item));
    }

    if (pos != buf.size()) {
        out = FileListData{};
        if (err) *err = "目录响应存在多余尾字节";
        return false;
    }

    return true;
}

} // namespace sec
