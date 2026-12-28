#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "file_list_codec.h"
#include "net_utils.h"
#include "proc_list_codec.h"
#include "protocol.h"
#include "str_utils.h"

#pragma comment(lib, "ws2_32.lib")

namespace {

bool WaitSocketReadable(SOCKET sock, DWORD timeout_ms) {
    fd_set read_set;
    FD_ZERO(&read_set);
    FD_SET(sock, &read_set);
    timeval timeout{};
    timeout.tv_sec = static_cast<long>(timeout_ms / 1000);
    timeout.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    return ::select(0, &read_set, nullptr, nullptr, &timeout) > 0;
}

// 接收并严格校验响应的指令类型与 req_id，防止多分片或异步消息错位串包
bool RecvExpectedResponse(SOCKET sock,
                          uint16_t expected_cmd,
                          uint32_t expected_req_id,
                          sec::PacketHeader& out_hdr,
                          std::vector<uint8_t>& out_payload) {
    if (!sec::RecvPacket(sock, out_hdr, out_payload)) {
        return false;
    }
    if (out_hdr.cmd != expected_cmd || out_hdr.req_id != expected_req_id) {
        std::cout << "[协议错位] 期望 cmd=0x" << std::hex << expected_cmd
                  << " req_id=" << std::dec << expected_req_id
                  << "，实际收到 cmd=0x" << std::hex << out_hdr.cmd
                  << " req_id=" << std::dec << out_hdr.req_id << "\n";
        return false;
    }
    return true;
}

bool UploadFileToAgent(SOCKET sock,
                       uint32_t& next_req_id,
                       const std::string& local_path,
                       const std::string& remote_path) {
    const std::wstring wide_local = sec::Utf8ToWide(local_path);
    std::ifstream ifs(wide_local.c_str(), std::ios::binary | std::ios::ate);
    if (!ifs) {
        std::cout << "[错误] 无法打开本地源文件: " << local_path << "\n";
        return false;
    }

    const uint64_t total_size = static_cast<uint64_t>(ifs.tellg());
    ifs.seekg(0, std::ios::beg);

    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起文件上传/覆盖请求 | req_id=" << req_id
              << " | 本地=" << local_path
              << " -> 远程=" << remote_path
              << " (" << total_size << " 字节)\n";

    constexpr size_t CHUNK_SIZE = 65536;
    std::vector<uint8_t> buf(CHUNK_SIZE);
    uint64_t offset = 0;

    // 按协议约定：发送完整分片流直至 is_eof=1，由 Agent 返回唯一一条最终回执
    do {
        size_t to_read = 0;
        if (total_size > offset) {
            uint64_t remain = total_size - offset;
            to_read = static_cast<size_t>(remain > CHUNK_SIZE ? CHUNK_SIZE : remain);
            ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(to_read));
        }

        const uint8_t is_eof = (offset + to_read >= total_size) ? 1 : 0;

        sec::FileUploadHeader u_hdr{};
        u_hdr.total_size = total_size;
        u_hdr.offset     = offset;
        u_hdr.path_len   = static_cast<uint16_t>(remote_path.size());
        u_hdr.data_len   = static_cast<uint32_t>(to_read);
        u_hdr.is_eof     = is_eof;

        std::vector<uint8_t> payload(sizeof(u_hdr) + remote_path.size() + to_read);
        std::memcpy(payload.data(), &u_hdr, sizeof(u_hdr));
        std::memcpy(payload.data() + sizeof(u_hdr), remote_path.data(), remote_path.size());
        if (to_read > 0) {
            std::memcpy(payload.data() + sizeof(u_hdr) + remote_path.size(), buf.data(), to_read);
        }

        if (!sec::SendPacket(sock, sec::CMD_FILE_UPLOAD_DATA, req_id, sec::SEC_STATUS_OK,
                             payload.data(), static_cast<uint32_t>(payload.size()))) {
            std::cout << "[错误] 发送上传数据包失败（连接可能已断开）\n";
            return false;
        }

        offset += to_read;
    } while (offset < total_size);

    sec::PacketHeader resp_hdr{};
    std::vector<uint8_t> resp_payload;
    if (!RecvExpectedResponse(sock, sec::CMD_FILE_UPLOAD_RESP, req_id, resp_hdr, resp_payload)) {
        std::cout << "[错误] 未收到匹配的被管理端上传回执（连接可能已断开或协议错位）\n";
        return false;
    }

    std::string msg(resp_payload.begin(), resp_payload.end());
    std::cout << "[回执] req_id=" << resp_hdr.req_id
              << " | 状态=" << sec::StatusToString(resp_hdr.status)
              << " (" << resp_hdr.status << ") | 详情=" << msg << "\n";
    return resp_hdr.status == sec::SEC_STATUS_OK;
}

struct DirectoryViewCache {
    bool              has_data = false;
    sec::FileListData data;
};

bool ListRemoteDirectory(SOCKET sock,
                         uint32_t& next_req_id,
                         const std::string& rel_dir,
                         DirectoryViewCache& cache) {
    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起目录浏览请求 | req_id=" << req_id
              << " | 相对目录=" << rel_dir << "\n";

    if (!sec::SendTextPacket(sock, sec::CMD_FILE_LIST_REQ, req_id, sec::SEC_STATUS_OK, rel_dir)) {
        std::cout << "[错误] 发送目录浏览请求失败（连接可能已断开）\n";
        return false;
    }

    sec::PacketHeader resp_hdr{};
    std::vector<uint8_t> resp_payload;
    if (!RecvExpectedResponse(sock, sec::CMD_FILE_LIST_RESP, req_id, resp_hdr, resp_payload)) {
        std::cout << "[错误] 未收到匹配的目录浏览回执（连接可能已断开或协议错位）\n";
        return false;
    }

    if (resp_hdr.status != sec::SEC_STATUS_OK) {
        std::string err_msg(resp_payload.begin(), resp_payload.end());
        std::cout << "[回执-失败/拒绝] req_id=" << resp_hdr.req_id
                  << " | 请求目录=" << rel_dir
                  << " | 状态=" << sec::StatusToString(resp_hdr.status)
                  << " (" << resp_hdr.status << ")"
                  << " | 原因=" << err_msg << "\n";
        if (cache.has_data) {
            std::cout << "[保留提示] 当前界面仍保留上次成功结果: 原目录=" << cache.data.rel_dir
                      << " | 上次更新时间(UTC)=" << sec::FormatFileTimeUtc(cache.data.generated_utc_filetime)
                      << " | 条目数=" << cache.data.items.size() << "\n";
        }
        return false;
    }

    sec::FileListData parsed{};
    std::string decode_err;
    if (!sec::DecodeFileList(resp_payload, parsed, &decode_err)) {
        std::cout << "[错误] 目录列表解码失败: " << decode_err << "（未更新当前视图）\n";
        return false;
    }

    cache.has_data = true;
    cache.data     = std::move(parsed);

    std::cout << "[回执-成功] req_id=" << resp_hdr.req_id
              << " | 状态=0 | 当前目录=" << cache.data.rel_dir
              << " | 条目数=" << cache.data.items.size()
              << " | 更新时间(UTC)=" << sec::FormatFileTimeUtc(cache.data.generated_utc_filetime) << "\n";

    if (cache.data.items.empty()) {
        std::cout << "  (空目录：查询成功，0 条目)\n";
        return true;
    }

    std::cout << "  类型  | 大小(字节)   | 修改时间(UTC)            | 名称\n";
    std::cout << "  ------+--------------+--------------------------+------------------------------\n";
    for (const auto& item : cache.data.items) {
        std::string size_str = (item.entry_type == sec::FILE_ENTRY_FILE)
            ? std::to_string(item.size_bytes)
            : "—";
        std::cout << "  " << sec::EntryTypeToString(item.entry_type)
                  << "  | " << size_str;
        if (size_str.size() < 12) std::cout << std::string(12 - size_str.size(), ' ');
        std::cout << " | " << sec::FormatFileTimeUtc(item.mtime_filetime)
                  << " | " << item.name << "\n";
    }
    return true;
}

bool DownloadFileFromAgent(SOCKET sock,
                           uint32_t& next_req_id,
                           const std::string& remote_rel_path,
                           const std::string& local_save_path) {
    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起文件下载请求 | req_id=" << req_id
              << " | 远程=" << remote_rel_path
              << " -> 本地=" << local_save_path << "\n";

    if (!sec::SendTextPacket(sock, sec::CMD_FILE_DOWNLOAD_REQ, req_id, sec::SEC_STATUS_OK, remote_rel_path)) {
        std::cout << "[错误] 发送下载请求失败（连接可能已断开）\n";
        return false;
    }

    const std::wstring wide_target = sec::Utf8ToWide(local_save_path);
    const std::wstring wide_tmp    = wide_target + L".sec_dl_tmp_" +
                                     std::to_wstring(GetCurrentProcessId()) + L"_" +
                                     std::to_wstring(req_id);
    HANDLE hTmp = INVALID_HANDLE_VALUE;
    uint64_t expected_offset = 0;
    uint64_t expected_total  = 0;
    bool got_first = false;

    auto cleanup_tmp = [&]() {
        if (hTmp != INVALID_HANDLE_VALUE) {
            CloseHandle(hTmp);
            hTmp = INVALID_HANDLE_VALUE;
        }
        DeleteFileW(wide_tmp.c_str());
    };

    while (true) {
        sec::PacketHeader rhdr{};
        std::vector<uint8_t> rpayload;
        if (!RecvExpectedResponse(sock, sec::CMD_FILE_DOWNLOAD_DATA, req_id, rhdr, rpayload)) {
            cleanup_tmp();
            std::cout << "[错误] 接收下载数据包失败（连接断开或协议错位），已清理临时文件\n";
            return false;
        }

        if (rhdr.status != sec::SEC_STATUS_OK) {
            cleanup_tmp();
            std::string err_msg(rpayload.begin(), rpayload.end());
            std::cout << "[回执-失败/拒绝] req_id=" << rhdr.req_id
                      << " | 状态=" << sec::StatusToString(rhdr.status)
                      << " (" << rhdr.status << ") | 原因=" << err_msg << "\n";
            return false;
        }

        if (rpayload.size() < sizeof(sec::FileChunkHeader)) {
            cleanup_tmp();
            std::cout << "[错误] 下载分片头长度不足\n";
            return false;
        }

        sec::FileChunkHeader ch{};
        std::memcpy(&ch, rpayload.data(), sizeof(ch));
        if (sizeof(ch) + ch.data_len != rpayload.size()) {
            cleanup_tmp();
            std::cout << "[错误] 下载分片数据长度与包长不一致\n";
            return false;
        }

        if (!got_first) {
            got_first      = true;
            expected_total = ch.total_size;
            hTmp = CreateFileW(wide_tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hTmp == INVALID_HANDLE_VALUE) {
                DWORD err = GetLastError();
                std::cout << "[错误] 无法创建本地临时文件, GetLastError=" << err << "\n";
                // 继续把剩余分片消费完以保持流同步
                if (ch.is_eof) return false;
                while (true) {
                    sec::PacketHeader drain_hdr{};
                    std::vector<uint8_t> drain_payload;
                    if (!RecvExpectedResponse(sock, sec::CMD_FILE_DOWNLOAD_DATA, req_id, drain_hdr, drain_payload)) break;
                    if (drain_hdr.status != sec::SEC_STATUS_OK || drain_payload.size() < sizeof(sec::FileChunkHeader)) break;
                    sec::FileChunkHeader dch{};
                    std::memcpy(&dch, drain_payload.data(), sizeof(dch));
                    if (dch.is_eof) break;
                }
                return false;
            }
        }

        if (ch.offset != expected_offset || ch.total_size != expected_total) {
            cleanup_tmp();
            std::cout << "[错误] 下载分片偏移或总长不连续\n";
            return false;
        }

        if (ch.data_len > 0) {
            DWORD written = 0;
            if (!WriteFile(hTmp, rpayload.data() + sizeof(ch), ch.data_len, &written, nullptr) || written != ch.data_len) {
                cleanup_tmp();
                std::cout << "[错误] 写入本地临时文件失败, GetLastError=" << GetLastError() << "\n";
                return false;
            }
        }
        expected_offset += ch.data_len;

        if (ch.is_eof) {
            if (expected_offset != expected_total) {
                cleanup_tmp();
                std::cout << "[错误] 下载总字节数不符 (" << expected_offset << " != " << expected_total << ")\n";
                return false;
            }
            FlushFileBuffers(hTmp);
            CloseHandle(hTmp);
            hTmp = INVALID_HANDLE_VALUE;
            if (!MoveFileExW(wide_tmp.c_str(), wide_target.c_str(),
                             MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                DeleteFileW(wide_tmp.c_str());
                std::cout << "[错误] 本地原子替换保存失败, GetLastError=" << GetLastError() << "\n";
                return false;
            }
            std::cout << "[回执-成功] req_id=" << rhdr.req_id
                      << " | 状态=0 | 文件下载完成: " << local_save_path
                      << " (" << expected_total << " 字节)\n";
            return true;
        }
    }
}

bool ExecRemoteFile(SOCKET sock, uint32_t& next_req_id, const std::string& remote_rel_path) {
    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起远程执行文件请求 | req_id=" << req_id
              << " | 远程文件=" << remote_rel_path << "\n";
    if (!sec::SendTextPacket(sock, sec::CMD_FILE_EXEC_REQ, req_id, sec::SEC_STATUS_OK, remote_rel_path)) {
        std::cout << "[错误] 发送执行请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> rpayload;
    if (!RecvExpectedResponse(sock, sec::CMD_FILE_EXEC_RESP, req_id, rhdr, rpayload)) {
        std::cout << "[错误] 未收到匹配的执行文件回执\n";
        return false;
    }
    std::string msg(rpayload.begin(), rpayload.end());
    std::cout << "[回执] req_id=" << rhdr.req_id
              << " | 状态=" << sec::StatusToString(rhdr.status)
              << " (" << rhdr.status << ") | 详情=" << msg << "\n";
    return rhdr.status == sec::SEC_STATUS_OK;
}

bool ListRemoteProcesses(SOCKET sock, uint32_t& next_req_id) {
    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起进程列表查询 | req_id=" << req_id << "\n";
    if (!sec::SendPacket(sock, sec::CMD_PROC_LIST_REQ, req_id, sec::SEC_STATUS_OK)) {
        std::cout << "[错误] 发送进程查询请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> rpayload;
    if (!RecvExpectedResponse(sock, sec::CMD_PROC_LIST_RESP, req_id, rhdr, rpayload)) {
        std::cout << "[错误] 未收到匹配的进程列表回执\n";
        return false;
    }
    if (rhdr.status != sec::SEC_STATUS_OK) {
        std::string msg(rpayload.begin(), rpayload.end());
        std::cout << "[回执-失败/拒绝] req_id=" << rhdr.req_id
                  << " | 状态=" << sec::StatusToString(rhdr.status)
                  << " (" << rhdr.status << ") | 原因=" << msg << "\n";
        return false;
    }
    sec::ProcListData pdata{};
    std::string decode_err;
    if (!sec::DecodeProcList(rpayload, pdata, &decode_err)) {
        std::cout << "[错误] 进程列表解码失败: " << decode_err << "\n";
        return false;
    }
    std::cout << "[回执-成功] req_id=" << rhdr.req_id
              << " | 状态=0 | 进程总数=" << pdata.items.size()
              << " | 快照时间(UTC)=" << sec::FormatFileTimeUtc(pdata.generated_utc_filetime) << "\n";
    std::cout << "  PID      | PPID     | 进程名                        | 镜像路径\n";
    std::cout << "  ---------+----------+-------------------------------+------------------------------\n";
    for (const auto& it : pdata.items) {
        char buf[64]{};
        std::snprintf(buf, sizeof(buf), "  %-8u | %-8u | %-29.29s | ",
                      it.pid, it.parent_pid, it.name.c_str());
        std::cout << buf << (it.image_path.empty() ? "—" : it.image_path) << "\n";
    }
    return true;
}

bool StartRemoteProcess(SOCKET sock, uint32_t& next_req_id, const std::string& cmdline) {
    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起启动进程请求 | req_id=" << req_id
              << " | 命令行=" << cmdline << "\n";
    if (!sec::SendTextPacket(sock, sec::CMD_PROC_START_REQ, req_id, sec::SEC_STATUS_OK, cmdline)) {
        std::cout << "[错误] 发送启动进程请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> rpayload;
    if (!RecvExpectedResponse(sock, sec::CMD_PROC_START_RESP, req_id, rhdr, rpayload)) {
        std::cout << "[错误] 未收到匹配的启动进程回执\n";
        return false;
    }
    std::string msg(rpayload.begin(), rpayload.end());
    std::cout << "[回执] req_id=" << rhdr.req_id
              << " | 状态=" << sec::StatusToString(rhdr.status)
              << " (" << rhdr.status << ") | 详情=" << msg << "\n";
    return rhdr.status == sec::SEC_STATUS_OK;
}

bool KillRemoteProcess(SOCKET sock, uint32_t& next_req_id, uint32_t pid) {
    const uint32_t req_id = ++next_req_id;
    std::cout << "[管理端] 发起结束进程请求 | req_id=" << req_id
              << " | 目标 PID=" << pid << "\n";
    sec::ProcKillReqPayload req{pid};
    if (!sec::SendPacket(sock, sec::CMD_PROC_KILL_REQ, req_id, sec::SEC_STATUS_OK, &req, sizeof(req))) {
        std::cout << "[错误] 发送结束进程请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> rpayload;
    if (!RecvExpectedResponse(sock, sec::CMD_PROC_KILL_RESP, req_id, rhdr, rpayload)) {
        std::cout << "[错误] 未收到匹配的结束进程回执\n";
        return false;
    }
    std::string msg(rpayload.begin(), rpayload.end());
    std::cout << "[回执] req_id=" << rhdr.req_id
              << " | 状态=" << sec::StatusToString(rhdr.status)
              << " (" << rhdr.status << ") | 详情=" << msg << "\n";
    return rhdr.status == sec::SEC_STATUS_OK;
}

bool WriteJpegFile(const std::string& path, const uint8_t* data, size_t size) {
    const std::wstring wide = sec::Utf8ToWide(path);
    std::ofstream ofs(wide.c_str(), std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
    return ofs.good();
}

bool CaptureRemoteScreen(SOCKET sock, uint32_t& next_req_id, const std::string& local_path) {
    const uint32_t req_id = ++next_req_id;
    if (!sec::SendPacket(sock, sec::CMD_SCREEN_CAPTURE_REQ, req_id, sec::SEC_STATUS_OK)) {
        std::cout << "[错误] 发送单次截屏请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> payload;
    if (!RecvExpectedResponse(sock, sec::CMD_SCREEN_FRAME, req_id, rhdr, payload)) {
        std::cout << "[错误] 未收到匹配的截屏帧\n";
        return false;
    }
    if (rhdr.status != sec::SEC_STATUS_OK) {
        std::cout << "[回执-失败/拒绝] " << sec::StatusToString(rhdr.status) << ": "
                  << std::string(payload.begin(), payload.end()) << "\n";
        return false;
    }
    if (payload.size() < sizeof(sec::ScreenFrameHeader)) {
        std::cout << "[错误] 截屏帧载荷过短\n";
        return false;
    }
    sec::ScreenFrameHeader frame{};
    std::memcpy(&frame, payload.data(), sizeof(frame));
    if (sizeof(frame) + frame.jpeg_size != payload.size() ||
        frame.width == 0 || frame.height == 0 || frame.width > 20000 || frame.height > 20000) {
        std::cout << "[错误] 截屏帧尺寸或 JPEG 长度不一致\n";
        return false;
    }
    if (!WriteJpegFile(local_path, payload.data() + sizeof(frame), frame.jpeg_size)) {
        std::cout << "[错误] 无法保存截图: " << local_path << "\n";
        return false;
    }
    std::cout << "[截屏] " << frame.width << "x" << frame.height
              << " | JPEG=" << frame.jpeg_size << "B | 已保存=" << local_path << "\n";
    return true;
}

bool StreamRemoteScreen(SOCKET sock, uint32_t& next_req_id, uint8_t fps, uint8_t quality,
                        uint32_t frame_count, const std::string& output_dir) {
    sec::ScreenStreamCtrlPayload ctrl{};
    ctrl.enable = 1;
    ctrl.fps = fps;
    ctrl.jpeg_quality = quality;
    const uint32_t stream_req_id = ++next_req_id;
    if (!sec::SendPacket(sock, sec::CMD_SCREEN_STREAM_CTRL, stream_req_id,
                         sec::SEC_STATUS_OK, &ctrl, sizeof(ctrl))) {
        std::cout << "[错误] 发送实时屏幕流开启请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> payload;
    if (!RecvExpectedResponse(sock, sec::CMD_SCREEN_STREAM_CTRL, stream_req_id, rhdr, payload) ||
        rhdr.status != sec::SEC_STATUS_OK) {
        std::cout << "[错误] 屏幕流开启被拒绝或失败: "
                  << std::string(payload.begin(), payload.end()) << "\n";
        return false;
    }
    std::cout << "[屏幕流] 已开启，等待 " << frame_count << " 帧...\n";
    const std::wstring wide_dir = sec::Utf8ToWide(output_dir);
    CreateDirectoryW(wide_dir.c_str(), nullptr);
    bool ok = true;
    uint32_t received = 0;
    while (received < frame_count) {
        sec::PacketHeader hdr{};
        std::vector<uint8_t> body;
        if (!sec::RecvPacket(sock, hdr, body)) {
            std::cout << "[错误] 等待屏幕帧时连接断开\n";
            ok = false;
            break;
        }
        if (hdr.cmd == sec::CMD_SCREEN_FRAME && hdr.req_id == stream_req_id) {
            if (hdr.status != sec::SEC_STATUS_OK) {
                std::cout << "[错误] 屏幕流抓取失败: " << std::string(body.begin(), body.end()) << "\n";
                ok = false;
                break;
            }
            if (body.size() < sizeof(sec::ScreenFrameHeader)) {
                ok = false;
                break;
            }
            sec::ScreenFrameHeader frame{};
            std::memcpy(&frame, body.data(), sizeof(frame));
            if (sizeof(frame) + frame.jpeg_size != body.size()) {
                ok = false;
                break;
            }
            char name[64]{};
            std::snprintf(name, sizeof(name), "frame_%04u.jpg", received);
            const std::string file_path = output_dir + "\\" + name;
            if (!WriteJpegFile(file_path, body.data() + sizeof(frame), frame.jpeg_size)) {
                ok = false;
                break;
            }
            ++received;
            std::cout << "  帧 " << received << "/" << frame_count << " " << frame.width
                      << "x" << frame.height << " JPEG=" << frame.jpeg_size << "B\n";
        } else {
            std::cout << "[屏幕流] 跳过异步消息 cmd=0x" << std::hex << hdr.cmd
                      << std::dec << " req_id=" << hdr.req_id << "\n";
        }
    }

    sec::ScreenStreamCtrlPayload stop{};
    stop.enable = 0;
    const uint32_t stop_req_id = ++next_req_id;
    if (!sec::SendPacket(sock, sec::CMD_SCREEN_STREAM_CTRL, stop_req_id,
                         sec::SEC_STATUS_OK, &stop, sizeof(stop))) {
        return false;
    }
    // 停止回执可能排在几帧已发送的屏幕帧之后，持续读到匹配的停止回执。
    while (true) {
        sec::PacketHeader hdr{};
        std::vector<uint8_t> body;
        if (!sec::RecvPacket(sock, hdr, body)) return false;
        if (hdr.cmd == sec::CMD_SCREEN_STREAM_CTRL && hdr.req_id == stop_req_id) {
            std::cout << "[屏幕流] 已停止: " << std::string(body.begin(), body.end()) << "\n";
            break;
        }
        if (hdr.cmd != sec::CMD_SCREEN_FRAME) {
            std::cout << "[屏幕流] 停止阶段跳过消息 cmd=0x" << std::hex << hdr.cmd
                      << std::dec << "\n";
        }
    }
    return ok && received == frame_count;
}

bool SendRemoteMouse(SOCKET sock, uint32_t& next_req_id, const std::string& action,
                     uint16_t x, uint16_t y, int16_t wheel) {
    sec::MouseEventPayload mouse{};
    mouse.norm_x = x;
    mouse.norm_y = y;
    mouse.wheel_delta = wheel;
    if (action == "move") mouse.action = sec::MOUSE_MOVE;
    else if (action == "ldown") mouse.action = sec::MOUSE_LEFT_DOWN;
    else if (action == "lup") mouse.action = sec::MOUSE_LEFT_UP;
    else if (action == "rdown") mouse.action = sec::MOUSE_RIGHT_DOWN;
    else if (action == "rup") mouse.action = sec::MOUSE_RIGHT_UP;
    else if (action == "wheel") mouse.action = sec::MOUSE_WHEEL;
    else {
        std::cout << "[错误] 鼠标动作只能是 move/ldown/lup/rdown/rup/wheel\n";
        return false;
    }
    const uint32_t req_id = ++next_req_id;
    if (!sec::SendPacket(sock, sec::CMD_MOUSE_EVENT, req_id, sec::SEC_STATUS_OK,
                         &mouse, sizeof(mouse))) {
        std::cout << "[错误] 发送鼠标事件失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> body;
    if (!RecvExpectedResponse(sock, sec::CMD_MOUSE_EVENT, req_id, rhdr, body)) {
        std::cout << "[错误] 未收到鼠标事件回执\n";
        return false;
    }
    std::cout << "[鼠标] " << action << " x=" << x << " y=" << y
              << " | " << sec::StatusToString(rhdr.status) << " | "
              << std::string(body.begin(), body.end()) << "\n";
    return rhdr.status == sec::SEC_STATUS_OK;
}

bool StreamRemoteScreenPoll(SOCKET sock, uint32_t& next_req_id, uint8_t fps, uint8_t quality,
                            uint32_t frame_count, const std::string& output_dir) {
    // 服务端异步推送线程在当前迭代中不启用。实时预览由管理端定速发起单次截屏，
    // 每帧仍走同一个 CMD_SCREEN_CAPTURE_REQ / FRAME 和 Guard 裁决。
    (void)quality;
    const std::wstring wide_dir = sec::Utf8ToWide(output_dir);
    CreateDirectoryW(wide_dir.c_str(), nullptr);
    const DWORD interval = 1000 / (fps == 0 ? 2 : fps);
    for (uint32_t i = 0; i < frame_count; ++i) {
        char name[64]{};
        std::snprintf(name, sizeof(name), "frame_%04u.jpg", i);
        const std::string path = output_dir + "\\" + name;
        if (!CaptureRemoteScreen(sock, next_req_id, path)) return false;
        if (i + 1 < frame_count) Sleep(interval);
    }
    std::cout << "[屏幕流] 逐帧预览完成，共 " << frame_count << " 帧\n";
    return true;
}

bool CaptureKeylogFor(SOCKET sock, uint32_t& next_req_id, DWORD seconds,
                      const std::string& output_path) {
    const uint32_t start_req_id = ++next_req_id;
    const uint8_t enable = 1;
    if (!sec::SendPacket(sock, sec::CMD_KEYLOG_CTRL, start_req_id, sec::SEC_STATUS_OK,
                         &enable, sizeof(enable))) {
        std::cout << "[错误] 发送键盘记录启动请求失败\n";
        return false;
    }
    sec::PacketHeader rhdr{};
    std::vector<uint8_t> body;
    if (!RecvExpectedResponse(sock, sec::CMD_KEYLOG_CTRL_RESP, start_req_id, rhdr, body) ||
        rhdr.status != sec::SEC_STATUS_OK) {
        std::cout << "[键盘记录] 启动失败/被拒绝: " << std::string(body.begin(), body.end()) << "\n";
        return false;
    }
    std::cout << "[键盘记录] 已开启 " << seconds
              << " 秒；请在此窗口提示期间于被测桌面键入测试按键...\n";
    std::string collected;
    bool ok = true;
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(seconds) * 1000ULL;
    while (GetTickCount64() < deadline) {
        const ULONGLONG now = GetTickCount64();
        const DWORD remain = static_cast<DWORD>(deadline - now);
        if (!WaitSocketReadable(sock, remain > 200 ? 200 : remain)) continue;
        sec::PacketHeader hdr{};
        std::vector<uint8_t> data;
        if (!sec::RecvPacket(sock, hdr, data)) {
            std::cout << "[错误] 等待键盘记录时连接断开\n";
            ok = false;
            break;
        }
        if (hdr.cmd == sec::CMD_KEYLOG_DATA && hdr.req_id == start_req_id) {
            const std::string text(data.begin(), data.end());
            collected += text;
            std::cout << text;
        }
    }
    const uint8_t disable = 0;
    const uint32_t stop_req_id = ++next_req_id;
    sec::SendPacket(sock, sec::CMD_KEYLOG_CTRL, stop_req_id, sec::SEC_STATUS_OK,
                    &disable, sizeof(disable));
    // 接收停止前尚未取走的增量日志，直到匹配的停止回执。
    while (WaitSocketReadable(sock, 3000)) {
        sec::PacketHeader hdr{};
        std::vector<uint8_t> data;
        if (!sec::RecvPacket(sock, hdr, data)) break;
        if (hdr.cmd == sec::CMD_KEYLOG_DATA && hdr.req_id == start_req_id) {
            const std::string text(data.begin(), data.end());
            collected += text;
            std::cout << text;
        } else if (hdr.cmd == sec::CMD_KEYLOG_CTRL_RESP && hdr.req_id == stop_req_id) {
            std::cout << "[键盘记录] 已停止: " << std::string(data.begin(), data.end()) << "\n";
            break;
        }
    }
    if (!output_path.empty()) {
        const std::wstring wide = sec::Utf8ToWide(output_path);
        std::ofstream ofs(wide.c_str(), std::ios::binary | std::ios::trunc);
        ofs.write(collected.data(), static_cast<std::streamsize>(collected.size()));
        if (!ofs) std::cout << "[错误] 无法保存键盘日志: " << output_path << "\n";
    }
    if (collected.empty()) {
        std::cout << "[键盘记录] 指定时间内没有收到按键（请确认窗口前台且未被安全桌面隔离）\n";
    }
    return ok;
}

void PrintUsage() {
    std::cout << "\n可用命令 (P0 文件管理 + 进程控制 / P1 屏幕与键盘):\n"
              << "  ls [相对目录]                      -- 浏览实验根目录或子目录一层（默认 \".\"）\n"
              << "  upload <本地源文件> <远程目标路径>   -- 上传并覆盖指定目标文件\n"
              << "  download <远程相对路径> <本地路径>   -- 从实验根目录下载文件并原子保存\n"
              << "  exec <远程相对可执行路径>           -- 执行实验根目录内的可执行文件\n"
              << "  ps                                 -- 获取被管理端当前进程列表\n"
              << "  pstart <命令行>                    -- 在被管理端启动新进程 (如 pstart notepad.exe)\n"
              << "  pkill <PID>                        -- 结束被管理端指定 PID 进程\n"
              << "  screen <本地jpg路径>               -- 单次截屏并保存 JPEG\n"
              << "  stream <fps> <质量> <帧数> <目录>    -- 测试实时屏幕流，保存指定帧数后停止\n"
              << "  mouse <move|ldown|lup|rdown|rup|wheel> <x> <y> [滚轮量] -- 远程鼠标输入\n"
              << "  klog <秒数> [保存路径]              -- 开启键盘记录一段时间并保存收到的日志\n"
              << "  ping                               -- 发送心跳检查会话状态\n"
              << "  disconnect                         -- 主动断开当前管理会话\n"
              << "  help                               -- 显示帮助\n";
}

bool SplitArgs(const std::string& line, std::vector<std::string>& out) {
    out.clear();
    std::string cur;
    bool in_quote = false;
    for (char ch : line) {
        if (ch == '"') {
            in_quote = !in_quote;
        } else if ((ch == ' ' || ch == '\t') && !in_quote) {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return !in_quote;
}

} // namespace

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    sec::WinsockGuard wsa_guard;
    if (!wsa_guard.IsOk()) {
        std::cerr << "Winsock 初始化失败\n";
        return 1;
    }

    std::string target_ip   = "127.0.0.1";
    uint16_t    target_port = sec::DEFAULT_AGENT_PORT;
    std::string op_name     = "组员A-Controller";
    std::string note        = "阶段1三端最小闭环演示：文件覆盖与防护裁决测试";

    for (int i = 1; i + 1 < argc; ++i) {
        std::string key = argv[i];
        if (key == "--ip") target_ip = argv[++i];
        else if (key == "--port") target_port = static_cast<uint16_t>(std::atoi(argv[++i]));
        else if (key == "--name") op_name = argv[++i];
        else if (key == "--note") note = argv[++i];
    }

    std::cout << "=== 软件安全大作业 - Controller 管理端 (Stage 1) ===\n";
    std::cout << "目标被管理端: " << target_ip << ":" << target_port << "\n";
    std::cout << "正在发起正向 TCP 连接...\n";

    SOCKET sock = sec::ConnectToHost(target_ip, target_port);
    if (sock == INVALID_SOCKET) {
        std::cerr << "[错误] 连接失败，请确认 Agent 已启动并监听 " << target_ip << ":" << target_port << "\n";
        return 1;
    }

    uint32_t next_req_id = 0;
    sec::AuthReqPayload auth_req{};
    std::snprintf(auth_req.operator_name, sizeof(auth_req.operator_name), "%s", op_name.c_str());
    std::snprintf(auth_req.note, sizeof(auth_req.note), "%s", note.c_str());

    const uint32_t auth_req_id = ++next_req_id;
    if (!sec::SendPacket(sock, sec::CMD_AUTH_REQ, auth_req_id, sec::SEC_STATUS_OK, &auth_req, sizeof(auth_req))) {
        std::cerr << "[错误] 发送授权请求失败\n";
        sec::SafeCloseSocket(sock);
        return 1;
    }

    bool authorized = false;
    while (true) {
        sec::PacketHeader hdr{};
        std::vector<uint8_t> payload;
        if (!sec::RecvPacket(sock, hdr, payload)) {
            std::cout << "[提示] 连接已关闭\n";
            sec::SafeCloseSocket(sock);
            return 1;
        }
        if (hdr.cmd != sec::CMD_AUTH_RESP) continue;

        sec::AuthRespPayload resp{};
        if (payload.size() >= sizeof(resp)) {
            std::memcpy(&resp, payload.data(), sizeof(resp));
            resp.host_name[sizeof(resp.host_name) - 1] = '\0';
            resp.message[sizeof(resp.message) - 1]     = '\0';
        }

        std::cout << "[授权响应] req_id=" << hdr.req_id
                  << " | 状态=" << sec::StatusToString(hdr.status)
                  << " (" << hdr.status << ") | 主机=" << resp.host_name
                  << " | 说明=" << resp.message << "\n";

        if (hdr.status == sec::SEC_STATUS_PENDING) {
            std::cout << ">>> 提示：请在被管理端弹窗上点击【允许】或【拒绝】（此时关闭本窗口可测试等待期断连关窗）...\n";
            continue;
        }
        if (hdr.status == sec::SEC_STATUS_OK) {
            authorized = true;
            break;
        }
        std::cout << "[中止] 未获得被管理端授权，会话结束。\n";
        sec::SafeCloseSocket(sock);
        return 1;
    }

    if (!authorized) {
        sec::SafeCloseSocket(sock);
        return 1;
    }

    std::cout << "\n>>> 已进入【正被管理】会话！输入 help 查看命令。\n";
    PrintUsage();

    DirectoryViewCache dir_cache{};
    std::string line;
    while (true) {
        std::cout << "\ncontroller> ";
        if (!std::getline(std::cin, line)) break;
        if (line.empty()) continue;

        std::vector<std::string> args;
        if (!SplitArgs(line, args)) {
            std::cout << "[错误] 引号未闭合\n";
            continue;
        }
        if (args.empty()) continue;

        const std::string& cmd = args[0];
        if (cmd == "help") {
            PrintUsage();
        } else if (cmd == "disconnect" || cmd == "quit" || cmd == "exit") {
            sec::SendPacket(sock, sec::CMD_DISCONNECT, ++next_req_id, sec::SEC_STATUS_OK);
            std::cout << "[管理端] 已发送 CMD_DISCONNECT 并断开连接。\n";
            break;
        } else if (cmd == "ping") {
            const uint32_t rid = ++next_req_id;
            if (!sec::SendPacket(sock, sec::CMD_HEARTBEAT, rid, sec::SEC_STATUS_OK)) {
                std::cout << "[错误] 发送心跳失败，连接可能已被被管理端断开。\n";
                break;
            }
            sec::PacketHeader rhdr{};
            std::vector<uint8_t> rpayload;
            if (!RecvExpectedResponse(sock, sec::CMD_HEARTBEAT, rid, rhdr, rpayload)) {
                std::cout << "[提示] 会话已被对方关闭或响应错位。\n";
                break;
            }
            std::cout << "[心跳] req_id=" << rhdr.req_id << " | 状态=" << sec::StatusToString(rhdr.status) << "\n";
        } else if (cmd == "ls") {
            const std::string rel_dir = (args.size() >= 2) ? args[1] : ".";
            ListRemoteDirectory(sock, next_req_id, rel_dir, dir_cache);
        } else if (cmd == "upload") {
            if (args.size() < 3) {
                std::cout << "用法: upload <本地源文件> <远程目标路径>\n";
                continue;
            }
            UploadFileToAgent(sock, next_req_id, args[1], args[2]);
        } else if (cmd == "download") {
            if (args.size() < 3) {
                std::cout << "用法: download <远程相对路径> <本地保存路径>\n";
                continue;
            }
            DownloadFileFromAgent(sock, next_req_id, args[1], args[2]);
        } else if (cmd == "exec") {
            if (args.size() < 2) {
                std::cout << "用法: exec <远程相对可执行路径>\n";
                continue;
            }
            ExecRemoteFile(sock, next_req_id, args[1]);
        } else if (cmd == "ps") {
            ListRemoteProcesses(sock, next_req_id);
        } else if (cmd == "pstart") {
            const size_t sp = line.find_first_of(" \t");
            if (sp == std::string::npos || line.find_first_not_of(" \t", sp) == std::string::npos) {
                std::cout << "用法: pstart <命令行>\n";
                continue;
            }
            const std::string cmdline = line.substr(line.find_first_not_of(" \t", sp));
            StartRemoteProcess(sock, next_req_id, cmdline);
        } else if (cmd == "pkill") {
            if (args.size() < 2) {
                std::cout << "用法: pkill <PID>\n";
                continue;
            }
            const long long pid_val = std::atoll(args[1].c_str());
            if (pid_val < 0 || pid_val > 0xFFFFFFFFLL) {
                std::cout << "[错误] PID 数值非法\n";
                continue;
            }
            KillRemoteProcess(sock, next_req_id, static_cast<uint32_t>(pid_val));
        } else if (cmd == "screen") {
            if (args.size() < 2) {
                std::cout << "用法: screen <本地jpg路径>\n";
                continue;
            }
            CaptureRemoteScreen(sock, next_req_id, args[1]);
        } else if (cmd == "stream") {
            std::cout << "[未启用] 当前版本未通过实时屏幕流的稳定性验收，请使用 screen 单次截屏。\n";
        } else if (cmd == "mouse") {
            if (args.size() < 4) {
                std::cout << "用法: mouse <动作> <x 0-65535> <y 0-65535> [滚轮量]\n";
                continue;
            }
            const int x = std::atoi(args[2].c_str());
            const int y = std::atoi(args[3].c_str());
            const int wheel = args.size() >= 5 ? std::atoi(args[4].c_str()) : 0;
            if (x < 0 || x > 65535 || y < 0 || y > 65535 || wheel < -32768 || wheel > 32767) {
                std::cout << "[错误] 鼠标坐标/滚轮参数越界\n";
                continue;
            }
            SendRemoteMouse(sock, next_req_id, args[1], static_cast<uint16_t>(x),
                            static_cast<uint16_t>(y), static_cast<int16_t>(wheel));
        } else if (cmd == "klog") {
            if (args.size() < 2) {
                std::cout << "用法: klog <秒数> [保存路径]\n";
                continue;
            }
            const int seconds = std::atoi(args[1].c_str());
            if (seconds < 1 || seconds > 300) {
                std::cout << "[错误] 键盘记录时长范围 1-300 秒\n";
                continue;
            }
            CaptureKeylogFor(sock, next_req_id, static_cast<DWORD>(seconds),
                             args.size() >= 3 ? args[2] : std::string());
        } else {
            std::cout << "[提示] 未知命令: " << cmd << "（输入 help 查看可用命令）\n";
        }
    }

    sec::SafeCloseSocket(sock);
    return 0;
}
