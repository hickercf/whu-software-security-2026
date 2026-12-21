#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "protocol.h"

namespace sec {

struct ProcListItem {
    uint32_t    pid        = 0;
    uint32_t    parent_pid = 0;
    std::string name;
    std::string image_path;
};

struct ProcListData {
    uint64_t                  generated_utc_filetime = 0;
    std::vector<ProcListItem> items;
};

// 编码进程列表：严格校验 max_payload，超限清空输出并报错（不输出半份列表）
inline bool EncodeProcList(const ProcListData& data,
                           std::vector<uint8_t>& out,
                           uint32_t max_payload = PROTO_MAX_PAYLOAD,
                           std::string* err = nullptr) {
    out.clear();
    if (sizeof(ProcListRespHeader) > max_payload) {
        if (err) *err = "进程列表过大，超过单帧上限";
        return false;
    }

    size_t total_size = sizeof(ProcListRespHeader);
    for (const auto& item : data.items) {
        if (item.name.size() > 65535 || item.image_path.size() > 65535) {
            if (err) *err = "进程名或路径过长";
            return false;
        }
        const size_t entry_bytes = sizeof(ProcListEntryHeader) + item.name.size() + item.image_path.size();
        if (entry_bytes > max_payload || total_size > max_payload - entry_bytes) {
            if (err) *err = "进程列表过大，超过单帧上限";
            return false;
        }
        total_size += entry_bytes;
    }

    out.resize(total_size);
    size_t pos = 0;

    ProcListRespHeader hdr{};
    hdr.entry_count            = static_cast<uint32_t>(data.items.size());
    hdr.generated_utc_filetime = data.generated_utc_filetime;
    std::memcpy(out.data() + pos, &hdr, sizeof(hdr));
    pos += sizeof(hdr);

    for (const auto& item : data.items) {
        ProcListEntryHeader eh{};
        eh.pid        = item.pid;
        eh.parent_pid = item.parent_pid;
        eh.name_len   = static_cast<uint16_t>(item.name.size());
        eh.path_len   = static_cast<uint16_t>(item.image_path.size());
        std::memcpy(out.data() + pos, &eh, sizeof(eh));
        pos += sizeof(eh);

        if (!item.name.empty()) {
            std::memcpy(out.data() + pos, item.name.data(), item.name.size());
            pos += item.name.size();
        }
        if (!item.image_path.empty()) {
            std::memcpy(out.data() + pos, item.image_path.data(), item.image_path.size());
            pos += item.image_path.size();
        }
    }

    return true;
}

// 解码进程列表：严格校验每项边界和尾字节，防止截断包被当作完整列表
inline bool DecodeProcList(const std::vector<uint8_t>& buf,
                           ProcListData& out,
                           std::string* err = nullptr) {
    out = ProcListData{};
    if (buf.size() < sizeof(ProcListRespHeader)) {
        if (err) *err = "进程列表响应长度不足";
        return false;
    }

    ProcListRespHeader hdr{};
    std::memcpy(&hdr, buf.data(), sizeof(hdr));
    size_t pos = sizeof(hdr);
    out.generated_utc_filetime = hdr.generated_utc_filetime;

    out.items.reserve(hdr.entry_count < 4096 ? hdr.entry_count : 4096);
    for (uint32_t i = 0; i < hdr.entry_count; ++i) {
        if (pos + sizeof(ProcListEntryHeader) > buf.size()) {
            out = ProcListData{};
            if (err) *err = "进程条目头部被截断";
            return false;
        }
        ProcListEntryHeader eh{};
        std::memcpy(&eh, buf.data() + pos, sizeof(eh));
        pos += sizeof(eh);

        if (pos + eh.name_len + eh.path_len > buf.size()) {
            out = ProcListData{};
            if (err) *err = "进程条目字段被截断";
            return false;
        }

        ProcListItem item{};
        item.pid        = eh.pid;
        item.parent_pid = eh.parent_pid;
        item.name.assign(reinterpret_cast<const char*>(buf.data() + pos), eh.name_len);
        pos += eh.name_len;
        item.image_path.assign(reinterpret_cast<const char*>(buf.data() + pos), eh.path_len);
        pos += eh.path_len;
        out.items.push_back(std::move(item));
    }

    if (pos != buf.size()) {
        out = ProcListData{};
        if (err) *err = "进程列表响应存在多余尾字节";
        return false;
    }

    return true;
}

} // namespace sec
