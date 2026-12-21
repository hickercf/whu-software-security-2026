#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "file_list_codec.h"
#include "net_utils.h"
#include "proc_list_codec.h"
#include "protocol.h"
#include "str_utils.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "comdlg32.lib")

namespace {

constexpr UINT WM_APP_CONN_STATE   = WM_APP + 301;
constexpr UINT WM_APP_LIST_RESULT  = WM_APP + 302;
constexpr UINT WM_APP_PING_RESULT  = WM_APP + 303;
constexpr UINT WM_APP_TEXT_RESULT  = WM_APP + 304;
constexpr UINT WM_APP_PROC_RESULT  = WM_APP + 305;

constexpr INT_PTR IDC_IP_EDIT        = 5001;
constexpr INT_PTR IDC_PORT_EDIT      = 5002;
constexpr INT_PTR IDC_OP_EDIT        = 5003;
constexpr INT_PTR IDC_NOTE_EDIT      = 5004;
constexpr INT_PTR IDC_CONN_BTN       = 5005;
constexpr INT_PTR IDC_DISCONN_BTN    = 5006;
constexpr INT_PTR IDC_SESSION_LBL    = 5007;

constexpr INT_PTR IDC_TAB_FILE_BTN   = 5008;
constexpr INT_PTR IDC_TAB_PROC_BTN   = 5009;

// 文件管理视图控件
constexpr INT_PTR IDC_DIR_LBL        = 5010;
constexpr INT_PTR IDC_DIR_EDIT       = 5011;
constexpr INT_PTR IDC_LIST_BTN       = 5012;
constexpr INT_PTR IDC_UP_BTN         = 5013;
constexpr INT_PTR IDC_PING_BTN       = 5014;
constexpr INT_PTR IDC_DOWNLOAD_BTN   = 5015;
constexpr INT_PTR IDC_EXEC_BTN       = 5016;
constexpr INT_PTR IDC_CACHE_LBL      = 5021;
constexpr INT_PTR IDC_FILE_LIST      = 5022;

// 进程控制视图控件
constexpr INT_PTR IDC_PROC_REFRESH_BTN = 5030;
constexpr INT_PTR IDC_PROC_CMD_EDIT    = 5031;
constexpr INT_PTR IDC_PROC_START_BTN   = 5032;
constexpr INT_PTR IDC_PROC_KILL_BTN    = 5033;
constexpr INT_PTR IDC_PROC_CACHE_LBL   = 5034;
constexpr INT_PTR IDC_PROC_LIST        = 5035;

constexpr INT_PTR IDC_RESP_LBL       = 5020;

inline HMENU CtrlId(INT_PTR id) {
    return reinterpret_cast<HMENU>(id);
}

enum class UiSessionPhase {
    DISCONNECTED = 0,
    CONNECTING   = 1,
    PENDING_AUTH = 2,
    AUTHORIZED   = 3,
};

enum class ActiveTab {
    FILE_MGMT = 0,
    PROC_CTRL = 1,
};

struct ConnEventPayload {
    uint32_t       session_gen = 0;
    UiSessionPhase phase = UiSessionPhase::DISCONNECTED;
    std::string    text;
};

struct ListResultPayload {
    uint32_t          session_gen = 0;
    bool              ok = false;
    uint32_t          req_id = 0;
    uint32_t          status = 0;
    std::string       requested_dir;
    std::string       message;
    sec::FileListData data;
};

struct ProcResultPayload {
    uint32_t          session_gen = 0;
    bool              ok = false;
    uint32_t          req_id = 0;
    uint32_t          status = 0;
    std::string       message;
    sec::ProcListData data;
};

struct TextResultPayload {
    uint32_t    session_gen = 0;
    bool        ok = false;
    uint32_t    req_id = 0;
    uint32_t    status = 0;
    std::string action_name;
    std::string message;
};

HWND g_hwnd            = nullptr;
HWND g_ip_edit         = nullptr;
HWND g_port_edit       = nullptr;
HWND g_op_edit         = nullptr;
HWND g_note_edit       = nullptr;
HWND g_conn_btn        = nullptr;
HWND g_disconn_btn     = nullptr;
HWND g_session_lbl     = nullptr;

HWND g_tab_file_btn    = nullptr;
HWND g_tab_proc_btn    = nullptr;
HWND g_resp_lbl        = nullptr;

// 文件视图控件句柄
HWND g_dir_lbl         = nullptr;
HWND g_dir_edit        = nullptr;
HWND g_list_btn        = nullptr;
HWND g_up_btn          = nullptr;
HWND g_ping_btn        = nullptr;
HWND g_download_btn    = nullptr;
HWND g_exec_btn        = nullptr;
HWND g_cache_lbl       = nullptr;
HWND g_list_view       = nullptr;

// 进程视图控件句柄
HWND g_proc_refresh_btn = nullptr;
HWND g_proc_cmd_edit    = nullptr;
HWND g_proc_start_btn   = nullptr;
HWND g_proc_kill_btn    = nullptr;
HWND g_proc_cache_lbl   = nullptr;
HWND g_proc_list_view   = nullptr;

std::mutex        g_sock_mtx;
SOCKET            g_sock = INVALID_SOCKET;
uint32_t          g_next_req_id = 0;
uint32_t          g_ui_session_gen = 0;
std::atomic<bool> g_worker_busy{false};
UiSessionPhase    g_phase = UiSessionPhase::DISCONNECTED;
ActiveTab         g_active_tab = ActiveTab::FILE_MGMT;

bool               g_has_cached_list = false;
sec::FileListData  g_cached_list;

bool               g_has_cached_procs = false;
sec::ProcListData  g_cached_procs;

std::string GetControlTextUtf8(HWND ctrl) {
    int len = GetWindowTextLengthW(ctrl);
    if (len <= 0) return "";
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(ctrl, buf.data(), len + 1);
    buf.resize(static_cast<size_t>(len));
    return sec::WideToUtf8(buf);
}

void PostConnPhase(uint32_t session_gen, UiSessionPhase phase, const std::string& text) {
    if (!g_hwnd) return;
    auto* p = new ConnEventPayload{session_gen, phase, text};
    if (!PostMessageW(g_hwnd, WM_APP_CONN_STATE, 0, reinterpret_cast<LPARAM>(p))) {
        delete p;
    }
}

void CloseActiveSocket() {
    std::lock_guard<std::mutex> lk(g_sock_mtx);
    sec::SafeCloseSocket(g_sock);
}

void ResetAllViews(const wchar_t* resp_text) {
    g_has_cached_list  = false;
    g_cached_list      = sec::FileListData{};
    g_has_cached_procs = false;
    g_cached_procs     = sec::ProcListData{};

    if (g_list_view) ListView_DeleteAllItems(g_list_view);
    if (g_proc_list_view) ListView_DeleteAllItems(g_proc_list_view);
    if (g_dir_edit) SetWindowTextW(g_dir_edit, L".");
    if (g_cache_lbl) SetWindowTextW(g_cache_lbl, L"当前列表所属目录: (尚未加载)  |  条目数: 0");
    if (g_proc_cache_lbl) SetWindowTextW(g_proc_cache_lbl, L"进程快照: (尚未加载)  |  进程数: 0");
    if (g_resp_lbl && resp_text) SetWindowTextW(g_resp_lbl, resp_text);
}

void SwitchActiveTab(ActiveTab tab) {
    g_active_tab = tab;
    const int show_file = (tab == ActiveTab::FILE_MGMT) ? SW_SHOW : SW_HIDE;
    const int show_proc = (tab == ActiveTab::PROC_CTRL) ? SW_SHOW : SW_HIDE;

    ShowWindow(g_dir_lbl, show_file);
    ShowWindow(g_dir_edit, show_file);
    ShowWindow(g_list_btn, show_file);
    ShowWindow(g_up_btn, show_file);
    ShowWindow(g_download_btn, show_file);
    ShowWindow(g_exec_btn, show_file);
    ShowWindow(g_cache_lbl, show_file);
    ShowWindow(g_list_view, show_file);

    ShowWindow(g_proc_refresh_btn, show_proc);
    ShowWindow(g_proc_cmd_edit, show_proc);
    ShowWindow(g_proc_start_btn, show_proc);
    ShowWindow(g_proc_kill_btn, show_proc);
    ShowWindow(g_proc_cache_lbl, show_proc);
    ShowWindow(g_proc_list_view, show_proc);

    SetWindowTextW(g_tab_file_btn, tab == ActiveTab::FILE_MGMT ? L"[当前] 文件管理" : L"文件管理");
    SetWindowTextW(g_tab_proc_btn, tab == ActiveTab::PROC_CTRL ? L"[当前] 进程控制" : L"进程控制");
}

void SetControlsForPhase(UiSessionPhase phase) {
    g_phase = phase;
    const bool is_disc = (phase == UiSessionPhase::DISCONNECTED);
    const bool is_auth = (phase == UiSessionPhase::AUTHORIZED);

    EnableWindow(g_ip_edit, is_disc);
    EnableWindow(g_port_edit, is_disc);
    EnableWindow(g_op_edit, is_disc);
    EnableWindow(g_note_edit, is_disc);
    EnableWindow(g_conn_btn, is_disc);
    EnableWindow(g_disconn_btn, !is_disc);

    // 严格遵守：等待确认与未授权期间禁用全部业务操作入口
    EnableWindow(g_dir_edit, is_auth);
    EnableWindow(g_list_btn, is_auth);
    EnableWindow(g_up_btn, is_auth);
    EnableWindow(g_ping_btn, is_auth);
    EnableWindow(g_download_btn, is_auth);
    EnableWindow(g_exec_btn, is_auth);

    EnableWindow(g_proc_refresh_btn, is_auth);
    EnableWindow(g_proc_cmd_edit, is_auth);
    EnableWindow(g_proc_start_btn, is_auth);
    EnableWindow(g_proc_kill_btn, is_auth);
}

void PopulateFileListView(const sec::FileListData& data) {
    ListView_DeleteAllItems(g_list_view);

    for (size_t i = 0; i < data.items.size(); ++i) {
        const auto& item = data.items[i];
        std::wstring wname = sec::Utf8ToWide(item.name);
        std::wstring wtype = sec::Utf8ToWide(sec::EntryTypeToString(item.entry_type));
        std::wstring wsize = (item.entry_type == sec::FILE_ENTRY_FILE)
            ? std::to_wstring(item.size_bytes)
            : L"—";
        std::wstring wtime = sec::Utf8ToWide(sec::FormatFileTimeUtc(item.mtime_filetime));

        LVITEMW lvi{};
        lvi.mask    = LVIF_TEXT | LVIF_PARAM;
        lvi.iItem   = static_cast<int>(i);
        lvi.pszText = wname.data();
        lvi.lParam  = static_cast<LPARAM>(item.entry_type);
        int idx = static_cast<int>(SendMessageW(g_list_view, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&lvi)));
        if (idx >= 0) {
            auto setSubText = [&](int sub, std::wstring& txt) {
                LVITEMW sub_item{};
                sub_item.iSubItem = sub;
                sub_item.pszText  = txt.data();
                SendMessageW(g_list_view, LVM_SETITEMTEXTW, static_cast<WPARAM>(idx), reinterpret_cast<LPARAM>(&sub_item));
            };
            setSubText(1, wtype);
            setSubText(2, wsize);
            setSubText(3, wtime);
        }
    }

    std::string cache_status =
        "当前列表所属目录: " + data.rel_dir +
        "  |  条目数: " + std::to_string(data.items.size()) +
        "  |  上次成功更新时间(UTC): " + sec::FormatFileTimeUtc(data.generated_utc_filetime);
    SetWindowTextW(g_cache_lbl, sec::Utf8ToWide(cache_status).c_str());
}

void PopulateProcListView(const sec::ProcListData& data) {
    ListView_DeleteAllItems(g_proc_list_view);

    for (size_t i = 0; i < data.items.size(); ++i) {
        const auto& item = data.items[i];
        std::wstring wpid  = std::to_wstring(item.pid);
        std::wstring wppid = std::to_wstring(item.parent_pid);
        std::wstring wname = sec::Utf8ToWide(item.name);
        std::wstring wpath = item.image_path.empty() ? L"—" : sec::Utf8ToWide(item.image_path);

        LVITEMW lvi{};
        lvi.mask    = LVIF_TEXT | LVIF_PARAM;
        lvi.iItem   = static_cast<int>(i);
        lvi.pszText = wpid.data();
        lvi.lParam  = static_cast<LPARAM>(item.pid);
        int idx = static_cast<int>(SendMessageW(g_proc_list_view, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&lvi)));
        if (idx >= 0) {
            auto setSubText = [&](int sub, std::wstring& txt) {
                LVITEMW sub_item{};
                sub_item.iSubItem = sub;
                sub_item.pszText  = txt.data();
                SendMessageW(g_proc_list_view, LVM_SETITEMTEXTW, static_cast<WPARAM>(idx), reinterpret_cast<LPARAM>(&sub_item));
            };
            setSubText(1, wppid);
            setSubText(2, wname);
            setSubText(3, wpath);
        }
    }

    std::string cache_status =
        "进程快照: 已加载  |  进程总数: " + std::to_string(data.items.size()) +
        "  |  上次成功更新时间(UTC): " + sec::FormatFileTimeUtc(data.generated_utc_filetime);
    SetWindowTextW(g_proc_cache_lbl, sec::Utf8ToWide(cache_status).c_str());
}

void StartConnectThread(uint32_t session_gen,
                        const std::string& ip,
                        uint16_t port,
                        const std::string& op,
                        const std::string& note) {
    std::thread([session_gen, ip, port, op, note]() {
        CloseActiveSocket();
        PostConnPhase(session_gen, UiSessionPhase::CONNECTING, "正在连接 " + ip + ":" + std::to_string(port) + " ...");

        SOCKET s = sec::ConnectToHost(ip, port);
        if (s == INVALID_SOCKET) {
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接失败：无法连接 " + ip + ":" + std::to_string(port));
            return;
        }

        uint32_t auth_req_id = 0;
        {
            std::lock_guard<std::mutex> lk(g_sock_mtx);
            g_sock        = s;
            g_next_req_id = 0;
            auth_req_id   = ++g_next_req_id;
        }

        sec::AuthReqPayload req{};
        std::snprintf(req.operator_name, sizeof(req.operator_name), "%s", op.c_str());
        std::snprintf(req.note, sizeof(req.note), "%s", note.c_str());
        if (!sec::SendPacket(s, sec::CMD_AUTH_REQ, auth_req_id, sec::SEC_STATUS_OK, &req, sizeof(req))) {
            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "发送授权请求失败，已断开");
            return;
        }

        while (true) {
            sec::PacketHeader hdr{};
            std::vector<uint8_t> payload;
            if (!sec::RecvPacket(s, hdr, payload)) {
                CloseActiveSocket();
                PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开（未收到最终授权结果）");
                return;
            }
            if (hdr.cmd != sec::CMD_AUTH_RESP) continue;

            sec::AuthRespPayload resp{};
            if (payload.size() >= sizeof(resp)) {
                std::memcpy(&resp, payload.data(), sizeof(resp));
                resp.host_name[sizeof(resp.host_name) - 1] = '\0';
                resp.message[sizeof(resp.message) - 1]     = '\0';
            }

            if (hdr.status == sec::SEC_STATUS_PENDING) {
                PostConnPhase(session_gen, UiSessionPhase::PENDING_AUTH,
                              "已送达，等待被管理端确认 | 主机=" + std::string(resp.host_name) +
                              " | " + std::string(resp.message));
                continue;
            }
            if (hdr.status == sec::SEC_STATUS_OK) {
                PostConnPhase(session_gen, UiSessionPhase::AUTHORIZED,
                              "【已授权管理】目标=" + ip + ":" + std::to_string(port) +
                              " | 主机=" + std::string(resp.host_name) +
                              " | " + std::string(resp.message));
                return;
            }

            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED,
                          "未获授权（" + std::string(sec::StatusToString(hdr.status)) + "）: " +
                          std::string(resp.message));
            return;
        }
    }).detach();
}

void StartListDirThread(uint32_t session_gen, const std::string& rel_dir) {
    if (g_worker_busy.exchange(true)) return;

    std::thread([session_gen, rel_dir]() {
        auto* out = new ListResultPayload{};
        out->session_gen   = session_gen;
        out->requested_dir = rel_dir;

        SOCKET s = INVALID_SOCKET;
        uint32_t req_id = 0;
        {
            std::lock_guard<std::mutex> lk(g_sock_mtx);
            s = g_sock;
            if (s != INVALID_SOCKET) req_id = ++g_next_req_id;
        }
        out->req_id = req_id;

        if (s == INVALID_SOCKET) {
            out->status  = sec::SEC_STATUS_UNAUTHORIZED;
            out->message = "当前未连接";
        } else if (!sec::SendTextPacket(s, sec::CMD_FILE_LIST_REQ, req_id, sec::SEC_STATUS_OK, rel_dir)) {
            out->status  = sec::SEC_STATUS_ERROR;
            out->message = "发送目录请求失败（连接可能已断开）";
            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
        } else {
            sec::PacketHeader rhdr{};
            std::vector<uint8_t> rpayload;
            if (!sec::RecvPacket(s, rhdr, rpayload)) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "接收目录回执失败（连接可能已断开）";
                CloseActiveSocket();
                PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
            } else if (rhdr.cmd != sec::CMD_FILE_LIST_RESP || rhdr.req_id != req_id) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "协议响应错位：期望 CMD_FILE_LIST_RESP req_id=" + std::to_string(req_id);
            } else {
                out->status = rhdr.status;
                if (rhdr.status == sec::SEC_STATUS_OK) {
                    std::string decode_err;
                    if (sec::DecodeFileList(rpayload, out->data, &decode_err)) {
                        out->ok      = true;
                        out->message = "目录浏览成功，条目数=" + std::to_string(out->data.items.size());
                    } else {
                        out->status  = sec::SEC_STATUS_ERROR;
                        out->message = "目录列表解码失败: " + decode_err;
                    }
                } else {
                    out->message.assign(rpayload.begin(), rpayload.end());
                }
            }
        }

        g_worker_busy.store(false);
        if (!g_hwnd || !PostMessageW(g_hwnd, WM_APP_LIST_RESULT, 0, reinterpret_cast<LPARAM>(out))) {
            delete out;
        }
    }).detach();
}

void StartDownloadThread(uint32_t session_gen, const std::string& remote_rel, const std::wstring& local_save) {
    if (g_worker_busy.exchange(true)) return;

    std::thread([session_gen, remote_rel, local_save]() {
        auto* out = new TextResultPayload{};
        out->session_gen = session_gen;
        out->action_name = "文件下载 (" + remote_rel + ")";

        SOCKET s = INVALID_SOCKET;
        uint32_t req_id = 0;
        {
            std::lock_guard<std::mutex> lk(g_sock_mtx);
            s = g_sock;
            if (s != INVALID_SOCKET) req_id = ++g_next_req_id;
        }
        out->req_id = req_id;

        const std::wstring wide_tmp = local_save + L".sec_dl_tmp_" +
                                      std::to_wstring(GetCurrentProcessId()) + L"_" +
                                      std::to_wstring(req_id);
        HANDLE hTmp = INVALID_HANDLE_VALUE;
        auto cleanup_tmp = [&]() {
            if (hTmp != INVALID_HANDLE_VALUE) {
                CloseHandle(hTmp);
                hTmp = INVALID_HANDLE_VALUE;
            }
            DeleteFileW(wide_tmp.c_str());
        };

        if (s == INVALID_SOCKET) {
            out->status  = sec::SEC_STATUS_UNAUTHORIZED;
            out->message = "当前未连接";
        } else if (!sec::SendTextPacket(s, sec::CMD_FILE_DOWNLOAD_REQ, req_id, sec::SEC_STATUS_OK, remote_rel)) {
            out->status  = sec::SEC_STATUS_ERROR;
            out->message = "发送下载请求失败";
            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
        } else {
            uint64_t expected_offset = 0;
            uint64_t expected_total  = 0;
            bool got_first = false;

            while (true) {
                sec::PacketHeader rhdr{};
                std::vector<uint8_t> rpayload;
                if (!sec::RecvPacket(s, rhdr, rpayload)) {
                    cleanup_tmp();
                    out->status  = sec::SEC_STATUS_ERROR;
                    out->message = "下载中途连接断开，已清理临时文件";
                    CloseActiveSocket();
                    PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
                    break;
                }
                if (rhdr.cmd != sec::CMD_FILE_DOWNLOAD_DATA || rhdr.req_id != req_id) {
                    cleanup_tmp();
                    out->status  = sec::SEC_STATUS_ERROR;
                    out->message = "下载回执错位";
                    break;
                }
                if (rhdr.status != sec::SEC_STATUS_OK) {
                    cleanup_tmp();
                    out->status = rhdr.status;
                    out->message.assign(rpayload.begin(), rpayload.end());
                    break;
                }
                if (rpayload.size() < sizeof(sec::FileChunkHeader)) {
                    cleanup_tmp();
                    out->status  = sec::SEC_STATUS_ERROR;
                    out->message = "下载分片头格式非法";
                    break;
                }
                sec::FileChunkHeader ch{};
                std::memcpy(&ch, rpayload.data(), sizeof(ch));
                if (sizeof(ch) + ch.data_len != rpayload.size()) {
                    cleanup_tmp();
                    out->status  = sec::SEC_STATUS_ERROR;
                    out->message = "下载分片长度不匹配";
                    break;
                }
                if (!got_first) {
                    got_first      = true;
                    expected_total = ch.total_size;
                    hTmp = CreateFileW(wide_tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                                       CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (hTmp == INVALID_HANDLE_VALUE) {
                        out->status  = sec::SEC_STATUS_ERROR;
                        out->message = "无法创建本地临时文件，GetLastError=" + std::to_string(GetLastError());
                        if (!ch.is_eof) {
                            while (true) {
                                sec::PacketHeader dh{};
                                std::vector<uint8_t> dp;
                                if (!sec::RecvPacket(s, dh, dp) || dh.status != sec::SEC_STATUS_OK ||
                                    dp.size() < sizeof(sec::FileChunkHeader)) break;
                                sec::FileChunkHeader dch{};
                                std::memcpy(&dch, dp.data(), sizeof(dch));
                                if (dch.is_eof) break;
                            }
                        }
                        break;
                    }
                }
                if (ch.offset != expected_offset || ch.total_size != expected_total) {
                    cleanup_tmp();
                    out->status  = sec::SEC_STATUS_ERROR;
                    out->message = "下载分片偏移异常";
                    break;
                }
                if (ch.data_len > 0) {
                    DWORD written = 0;
                    if (!WriteFile(hTmp, rpayload.data() + sizeof(ch), ch.data_len, &written, nullptr) || written != ch.data_len) {
                        cleanup_tmp();
                        out->status  = sec::SEC_STATUS_ERROR;
                        out->message = "写入本地文件失败，GetLastError=" + std::to_string(GetLastError());
                        break;
                    }
                }
                expected_offset += ch.data_len;
                if (ch.is_eof) {
                    if (expected_offset != expected_total) {
                        cleanup_tmp();
                        out->status  = sec::SEC_STATUS_ERROR;
                        out->message = "下载字节数不完整";
                    } else {
                        FlushFileBuffers(hTmp);
                        CloseHandle(hTmp);
                        hTmp = INVALID_HANDLE_VALUE;
                        if (!MoveFileExW(wide_tmp.c_str(), local_save.c_str(),
                                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
                            DeleteFileW(wide_tmp.c_str());
                            out->status  = sec::SEC_STATUS_ERROR;
                            out->message = "本地原子替换失败，GetLastError=" + std::to_string(GetLastError());
                        } else {
                            out->ok      = true;
                            out->status  = sec::SEC_STATUS_OK;
                            out->message = "下载完成 (" + std::to_string(expected_total) + " 字节) -> " + sec::WideToUtf8(local_save);
                        }
                    }
                    break;
                }
            }
        }

        g_worker_busy.store(false);
        if (!g_hwnd || !PostMessageW(g_hwnd, WM_APP_TEXT_RESULT, 0, reinterpret_cast<LPARAM>(out))) {
            delete out;
        }
    }).detach();
}

void StartSimpleTextCmdThread(uint32_t session_gen,
                              uint16_t req_cmd,
                              uint16_t resp_cmd,
                              const std::string& action_name,
                              const std::vector<uint8_t>& req_payload) {
    if (g_worker_busy.exchange(true)) return;

    std::thread([session_gen, req_cmd, resp_cmd, action_name, req_payload]() {
        auto* out = new TextResultPayload{};
        out->session_gen = session_gen;
        out->action_name = action_name;

        SOCKET s = INVALID_SOCKET;
        uint32_t req_id = 0;
        {
            std::lock_guard<std::mutex> lk(g_sock_mtx);
            s = g_sock;
            if (s != INVALID_SOCKET) req_id = ++g_next_req_id;
        }
        out->req_id = req_id;

        if (s == INVALID_SOCKET) {
            out->status  = sec::SEC_STATUS_UNAUTHORIZED;
            out->message = "当前未连接";
        } else if (!sec::SendPacket(s, req_cmd, req_id, sec::SEC_STATUS_OK,
                                    req_payload.empty() ? nullptr : req_payload.data(),
                                    static_cast<uint32_t>(req_payload.size()))) {
            out->status  = sec::SEC_STATUS_ERROR;
            out->message = "发送请求失败，连接已断开";
            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
        } else {
            sec::PacketHeader rhdr{};
            std::vector<uint8_t> rpayload;
            if (!sec::RecvPacket(s, rhdr, rpayload)) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "接收回执失败，连接已断开";
                CloseActiveSocket();
                PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
            } else if (rhdr.cmd != resp_cmd || rhdr.req_id != req_id) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "响应错位：实际 req_id=" + std::to_string(rhdr.req_id);
            } else {
                out->ok     = (rhdr.status == sec::SEC_STATUS_OK);
                out->status = rhdr.status;
                out->message.assign(rpayload.begin(), rpayload.end());
                if (out->message.empty()) {
                    out->message = sec::StatusToString(rhdr.status);
                }
            }
        }

        g_worker_busy.store(false);
        if (!g_hwnd || !PostMessageW(g_hwnd, WM_APP_TEXT_RESULT, 0, reinterpret_cast<LPARAM>(out))) {
            delete out;
        }
    }).detach();
}

void StartProcListThread(uint32_t session_gen) {
    if (g_worker_busy.exchange(true)) return;

    std::thread([session_gen]() {
        auto* out = new ProcResultPayload{};
        out->session_gen = session_gen;

        SOCKET s = INVALID_SOCKET;
        uint32_t req_id = 0;
        {
            std::lock_guard<std::mutex> lk(g_sock_mtx);
            s = g_sock;
            if (s != INVALID_SOCKET) req_id = ++g_next_req_id;
        }
        out->req_id = req_id;

        if (s == INVALID_SOCKET) {
            out->status  = sec::SEC_STATUS_UNAUTHORIZED;
            out->message = "当前未连接";
        } else if (!sec::SendPacket(s, sec::CMD_PROC_LIST_REQ, req_id, sec::SEC_STATUS_OK)) {
            out->status  = sec::SEC_STATUS_ERROR;
            out->message = "发送进程查询失败，连接已断开";
            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
        } else {
            sec::PacketHeader rhdr{};
            std::vector<uint8_t> rpayload;
            if (!sec::RecvPacket(s, rhdr, rpayload)) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "接收进程列表失败，连接已断开";
                CloseActiveSocket();
                PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
            } else if (rhdr.cmd != sec::CMD_PROC_LIST_RESP || rhdr.req_id != req_id) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "进程列表响应错位：实际 req_id=" + std::to_string(rhdr.req_id);
            } else {
                out->status = rhdr.status;
                if (rhdr.status == sec::SEC_STATUS_OK) {
                    std::string decode_err;
                    if (sec::DecodeProcList(rpayload, out->data, &decode_err)) {
                        out->ok      = true;
                        out->message = "进程列表刷新成功，总数=" + std::to_string(out->data.items.size());
                    } else {
                        out->status  = sec::SEC_STATUS_ERROR;
                        out->message = "进程列表解码失败: " + decode_err;
                    }
                } else {
                    out->message.assign(rpayload.begin(), rpayload.end());
                }
            }
        }

        g_worker_busy.store(false);
        if (!g_hwnd || !PostMessageW(g_hwnd, WM_APP_PROC_RESULT, 0, reinterpret_cast<LPARAM>(out))) {
            delete out;
        }
    }).detach();
}

std::string ComputeParentRelDir(const std::string& cur) {
    if (cur.empty() || cur == ".") return ".";
    std::string s = cur;
    while (!s.empty() && (s.back() == '/' || s.back() == '\\')) s.pop_back();
    size_t pos = s.find_last_of("/\\");
    if (pos == std::string::npos) return ".";
    return s.substr(0, pos);
}

void InitFileListColumns(HWND lv) {
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    struct ColDef { const wchar_t* title; int width; };
    const ColDef cols[] = {
        {L"名称", 260},
        {L"类型", 80},
        {L"大小 (字节)", 120},
        {L"修改时间 (UTC)", 240},
    };
    for (int i = 0; i < 4; ++i) {
        LVCOLUMNW lvc{};
        lvc.mask     = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        lvc.cx       = cols[i].width;
        lvc.pszText  = const_cast<LPWSTR>(cols[i].title);
        lvc.iSubItem = i;
        SendMessageW(lv, LVM_INSERTCOLUMNW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&lvc));
    }
}

void InitProcListColumns(HWND lv) {
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);
    struct ColDef { const wchar_t* title; int width; };
    const ColDef cols[] = {
        {L"PID", 75},
        {L"父 PID", 75},
        {L"进程名", 190},
        {L"镜像路径", 360},
    };
    for (int i = 0; i < 4; ++i) {
        LVCOLUMNW lvc{};
        lvc.mask     = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        lvc.cx       = cols[i].width;
        lvc.pszText  = const_cast<LPWSTR>(cols[i].title);
        lvc.iSubItem = i;
        SendMessageW(lv, LVM_INSERTCOLUMNW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&lvc));
    }
}

bool GetSelectedFileItem(std::string& out_rel_path, std::string& out_name, uint8_t& out_type) {
    int sel = ListView_GetNextItem(g_list_view, -1, LVNI_SELECTED);
    if (sel < 0) return false;

    LVITEMW lvi{};
    lvi.mask  = LVIF_PARAM;
    lvi.iItem = sel;
    if (!SendMessageW(g_list_view, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&lvi))) return false;
    out_type = static_cast<uint8_t>(lvi.lParam);

    wchar_t name_buf[512]{};
    LVITEMW ti{};
    ti.iSubItem   = 0;
    ti.pszText    = name_buf;
    ti.cchTextMax = static_cast<int>(std::size(name_buf));
    SendMessageW(g_list_view, LVM_GETITEMTEXTW, static_cast<WPARAM>(sel), reinterpret_cast<LPARAM>(&ti));
    out_name = sec::WideToUtf8(name_buf);

    const std::string base = g_has_cached_list ? g_cached_list.rel_dir : ".";
    out_rel_path = (base.empty() || base == ".") ? out_name : (base + "/" + out_name);
    return true;
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HFONT hFont = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

            auto makeLabel = [&](const wchar_t* text, int x, int y, int w, int h, INT_PTR id = 0) {
                HWND c = CreateWindowExW(0, L"STATIC", text, WS_CHILD | WS_VISIBLE | SS_LEFT,
                                         x, y, w, h, hwnd, CtrlId(id), nullptr, nullptr);
                SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
                return c;
            };
            auto makeEdit = [&](const wchar_t* text, int x, int y, int w, int h, INT_PTR id) {
                HWND c = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", text, WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                         x, y, w, h, hwnd, CtrlId(id), nullptr, nullptr);
                SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
                return c;
            };
            auto makeBtn = [&](const wchar_t* text, int x, int y, int w, int h, INT_PTR id) {
                HWND c = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                         x, y, w, h, hwnd, CtrlId(id), nullptr, nullptr);
                SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
                return c;
            };

            makeLabel(L"目标 IP:", 12, 14, 54, 20);
            g_ip_edit = makeEdit(L"127.0.0.1", 68, 11, 120, 22, IDC_IP_EDIT);

            makeLabel(L"端口:", 198, 14, 36, 20);
            g_port_edit = makeEdit(L"9527", 236, 11, 60, 22, IDC_PORT_EDIT);

            makeLabel(L"操作员:", 306, 14, 48, 20);
            g_op_edit = makeEdit(L"组员A-ControllerGui", 356, 11, 140, 22, IDC_OP_EDIT);

            g_conn_btn    = makeBtn(L"发起连接", 510, 10, 105, 25, IDC_CONN_BTN);
            g_disconn_btn = makeBtn(L"断开会话", 625, 10, 105, 25, IDC_DISCONN_BTN);

            makeLabel(L"请求说明:", 12, 42, 60, 20);
            g_note_edit = makeEdit(L"P0 文件管理与进程控制验收", 76, 39, 654, 22, IDC_NOTE_EDIT);

            g_session_lbl = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", L"会话状态: 未连接",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                12, 68, 718, 24, hwnd, CtrlId(IDC_SESSION_LBL), nullptr, nullptr);
            SendMessageW(g_session_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            // 功能切换栏 + 心跳
            g_tab_file_btn = makeBtn(L"[当前] 文件管理", 12, 98, 130, 25, IDC_TAB_FILE_BTN);
            g_tab_proc_btn = makeBtn(L"进程控制", 150, 98, 130, 25, IDC_TAB_PROC_BTN);
            g_ping_btn     = makeBtn(L"心跳 ping", 626, 98, 104, 25, IDC_PING_BTN);

            // 文件管理操作栏
            g_dir_lbl      = makeLabel(L"相对目录:", 12, 133, 62, 20, IDC_DIR_LBL);
            g_dir_edit     = makeEdit(L".", 76, 130, 225, 22, IDC_DIR_EDIT);
            g_list_btn     = makeBtn(L"浏览目录", 308, 129, 86, 25, IDC_LIST_BTN);
            g_up_btn       = makeBtn(L"返回上级", 400, 129, 86, 25, IDC_UP_BTN);
            g_download_btn = makeBtn(L"下载选中文件", 494, 129, 114, 25, IDC_DOWNLOAD_BTN);
            g_exec_btn     = makeBtn(L"执行选中文件", 616, 129, 114, 25, IDC_EXEC_BTN);

            // 进程控制操作栏
            g_proc_refresh_btn = makeBtn(L"刷新进程列表", 12, 129, 110, 25, IDC_PROC_REFRESH_BTN);
            g_proc_cmd_edit    = makeEdit(L"notepad.exe", 132, 130, 326, 22, IDC_PROC_CMD_EDIT);
            g_proc_start_btn   = makeBtn(L"启动进程", 466, 129, 118, 25, IDC_PROC_START_BTN);
            g_proc_kill_btn    = makeBtn(L"结束选中进程", 594, 129, 136, 25, IDC_PROC_KILL_BTN);

            // 共享回执栏
            g_resp_lbl = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", L"本次请求回执: 暂无请求",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                12, 162, 718, 36, hwnd, CtrlId(IDC_RESP_LBL), nullptr, nullptr);
            SendMessageW(g_resp_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            // 文件视图表格区
            g_cache_lbl = makeLabel(L"当前列表所属目录: (尚未加载)  |  条目数: 0", 12, 204, 718, 20, IDC_CACHE_LBL);
            g_list_view = CreateWindowExW(
                WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                12, 228, 718, 300, hwnd, CtrlId(IDC_FILE_LIST), nullptr, nullptr);
            SendMessageW(g_list_view, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
            InitFileListColumns(g_list_view);

            // 进程视图表格区
            g_proc_cache_lbl = makeLabel(L"进程快照: (尚未加载)  |  进程数: 0", 12, 204, 718, 20, IDC_PROC_CACHE_LBL);
            g_proc_list_view = CreateWindowExW(
                WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                12, 228, 718, 300, hwnd, CtrlId(IDC_PROC_LIST), nullptr, nullptr);
            SendMessageW(g_proc_list_view, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
            InitProcListColumns(g_proc_list_view);

            SwitchActiveTab(ActiveTab::FILE_MGMT);
            SetControlsForPhase(UiSessionPhase::DISCONNECTED);
            return 0;
        }
        case WM_APP_CONN_STATE: {
            auto* p = reinterpret_cast<ConnEventPayload*>(lParam);
            if (p) {
                if (p->session_gen == g_ui_session_gen) {
                    SetControlsForPhase(p->phase);
                    SetWindowTextW(g_session_lbl, sec::Utf8ToWide("会话状态: " + p->text).c_str());
                    if (p->phase == UiSessionPhase::DISCONNECTED) {
                        ResetAllViews(L"本次请求回执: 会话已断开，已清空目录与进程视图");
                    }
                }
                delete p;
            }
            return 0;
        }
        case WM_APP_LIST_RESULT: {
            auto* p = reinterpret_cast<ListResultPayload*>(lParam);
            if (p) {
                if (p->session_gen == g_ui_session_gen && g_phase == UiSessionPhase::AUTHORIZED) {
                    std::string resp_text =
                        "本次请求回执 | req_id=" + std::to_string(p->req_id) +
                        " | 请求目录=" + p->requested_dir +
                        " | 状态=" + sec::StatusToString(p->status) +
                        " (" + std::to_string(p->status) + ") | 说明=" + p->message;
                    SetWindowTextW(g_resp_lbl, sec::Utf8ToWide(resp_text).c_str());

                    if (p->ok) {
                        g_has_cached_list = true;
                        g_cached_list     = p->data;
                        SetWindowTextW(g_dir_edit, sec::Utf8ToWide(p->data.rel_dir).c_str());
                        PopulateFileListView(p->data);
                    } else if (g_has_cached_list) {
                        std::string cache_note =
                            "【保留上次成功列表，非本次被拒目录】原目录: " + g_cached_list.rel_dir +
                            "  |  条目数: " + std::to_string(g_cached_list.items.size()) +
                            "  |  上次更新时间(UTC): " + sec::FormatFileTimeUtc(g_cached_list.generated_utc_filetime);
                        SetWindowTextW(g_cache_lbl, sec::Utf8ToWide(cache_note).c_str());
                    } else {
                        ListView_DeleteAllItems(g_list_view);
                        SetWindowTextW(g_cache_lbl, L"当前列表所属目录: (无有效成功结果)  |  条目数: 0");
                    }
                }
                delete p;
            }
            return 0;
        }
        case WM_APP_PROC_RESULT: {
            auto* p = reinterpret_cast<ProcResultPayload*>(lParam);
            if (p) {
                if (p->session_gen == g_ui_session_gen && g_phase == UiSessionPhase::AUTHORIZED) {
                    std::string resp_text =
                        "本次请求回执 (进程列表) | req_id=" + std::to_string(p->req_id) +
                        " | 状态=" + sec::StatusToString(p->status) +
                        " (" + std::to_string(p->status) + ") | 说明=" + p->message;
                    SetWindowTextW(g_resp_lbl, sec::Utf8ToWide(resp_text).c_str());

                    if (p->ok) {
                        g_has_cached_procs = true;
                        g_cached_procs     = p->data;
                        PopulateProcListView(p->data);
                    } else if (g_has_cached_procs) {
                        std::string cache_note =
                            "【保留上次成功快照，非本次被拒查询】进程总数: " + std::to_string(g_cached_procs.items.size()) +
                            "  |  上次更新时间(UTC): " + sec::FormatFileTimeUtc(g_cached_procs.generated_utc_filetime);
                        SetWindowTextW(g_proc_cache_lbl, sec::Utf8ToWide(cache_note).c_str());
                    } else {
                        ListView_DeleteAllItems(g_proc_list_view);
                        SetWindowTextW(g_proc_cache_lbl, L"进程快照: (无有效成功结果)  |  进程数: 0");
                    }
                }
                delete p;
            }
            return 0;
        }
        case WM_APP_TEXT_RESULT: {
            auto* p = reinterpret_cast<TextResultPayload*>(lParam);
            if (p) {
                if (p->session_gen == g_ui_session_gen && g_phase == UiSessionPhase::AUTHORIZED) {
                    std::string resp_text =
                        "本次请求回执 (" + p->action_name + ") | req_id=" + std::to_string(p->req_id) +
                        " | 状态=" + sec::StatusToString(p->status) +
                        " (" + std::to_string(p->status) + ") | 说明=" + p->message;
                    SetWindowTextW(g_resp_lbl, sec::Utf8ToWide(resp_text).c_str());
                }
                delete p;
            }
            return 0;
        }
        case WM_NOTIFY: {
            auto* nm = reinterpret_cast<NMHDR*>(lParam);
            if (nm && nm->idFrom == static_cast<UINT_PTR>(IDC_FILE_LIST) && nm->code == NM_DBLCLK) {
                if (g_phase != UiSessionPhase::AUTHORIZED) return 0;
                std::string rel_path, name;
                uint8_t etype = 0;
                if (GetSelectedFileItem(rel_path, name, etype)) {
                    if (etype == sec::FILE_ENTRY_LINK) {
                        MessageBoxW(hwnd, L"首版已关闭目录符号链接/联接点的继续导航。", L"链接导航已关闭", MB_ICONINFORMATION);
                    } else if (etype == sec::FILE_ENTRY_DIR) {
                        StartListDirThread(g_ui_session_gen, rel_path);
                    }
                }
            }
            return 0;
        }
        case WM_COMMAND: {
            const int cid = LOWORD(wParam);
            if (cid == IDC_TAB_FILE_BTN) {
                SwitchActiveTab(ActiveTab::FILE_MGMT);
            } else if (cid == IDC_TAB_PROC_BTN) {
                SwitchActiveTab(ActiveTab::PROC_CTRL);
            } else if (cid == IDC_CONN_BTN) {
                std::string ip   = GetControlTextUtf8(g_ip_edit);
                std::string pstr = GetControlTextUtf8(g_port_edit);
                std::string op   = GetControlTextUtf8(g_op_edit);
                std::string note = GetControlTextUtf8(g_note_edit);
                int port_i = std::atoi(pstr.c_str());
                if (ip.empty() || port_i <= 0 || port_i > 65535) {
                    MessageBoxW(hwnd, L"请输入合法的目标 IP 与端口 (1~65535)", L"参数提示", MB_ICONWARNING);
                    return 0;
                }
                ++g_ui_session_gen;
                ResetAllViews(L"本次请求回执: 新会话连接中，等待授权...");
                StartConnectThread(g_ui_session_gen, ip, static_cast<uint16_t>(port_i), op, note);
            } else if (cid == IDC_DISCONN_BTN) {
                ++g_ui_session_gen;
                {
                    std::lock_guard<std::mutex> lk(g_sock_mtx);
                    if (g_sock != INVALID_SOCKET) {
                        sec::SendPacket(g_sock, sec::CMD_DISCONNECT, ++g_next_req_id, sec::SEC_STATUS_OK);
                        sec::SafeCloseSocket(g_sock);
                    }
                }
                SetControlsForPhase(UiSessionPhase::DISCONNECTED);
                SetWindowTextW(g_session_lbl, L"会话状态: 已主动断开");
                ResetAllViews(L"本次请求回执: 会话已主动断开，已清空目录与进程视图");
            } else if (cid == IDC_LIST_BTN) {
                std::string dir = GetControlTextUtf8(g_dir_edit);
                if (dir.empty()) dir = ".";
                StartListDirThread(g_ui_session_gen, dir);
            } else if (cid == IDC_UP_BTN) {
                const std::string cur = g_has_cached_list ? g_cached_list.rel_dir : GetControlTextUtf8(g_dir_edit);
                StartListDirThread(g_ui_session_gen, ComputeParentRelDir(cur));
            } else if (cid == IDC_PING_BTN) {
                StartSimpleTextCmdThread(g_ui_session_gen, sec::CMD_HEARTBEAT, sec::CMD_HEARTBEAT, "心跳 ping", {});
            } else if (cid == IDC_DOWNLOAD_BTN) {
                std::string rel_path, name;
                uint8_t etype = 0;
                if (!GetSelectedFileItem(rel_path, name, etype) || etype != sec::FILE_ENTRY_FILE) {
                    MessageBoxW(hwnd, L"请先在列表中选中一个普通文件再点击下载。", L"提示", MB_ICONINFORMATION);
                    return 0;
                }
                wchar_t save_buf[MAX_PATH]{};
                std::wstring wname = sec::Utf8ToWide(name);
                wcsncpy_s(save_buf, wname.c_str(), _TRUNCATE);
                OPENFILENAMEW ofn{};
                ofn.lStructSize = sizeof(ofn);
                ofn.hwndOwner   = hwnd;
                ofn.lpstrFilter = L"所有文件 (*.*)\0*.*\0";
                ofn.lpstrFile   = save_buf;
                ofn.nMaxFile    = static_cast<DWORD>(std::size(save_buf));
                ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
                if (GetSaveFileNameW(&ofn)) {
                    StartDownloadThread(g_ui_session_gen, rel_path, save_buf);
                }
            } else if (cid == IDC_EXEC_BTN) {
                std::string rel_path, name;
                uint8_t etype = 0;
                if (!GetSelectedFileItem(rel_path, name, etype) || etype != sec::FILE_ENTRY_FILE) {
                    MessageBoxW(hwnd, L"请先在列表中选中一个普通文件再点击执行。", L"提示", MB_ICONINFORMATION);
                    return 0;
                }
                std::vector<uint8_t> pl(rel_path.begin(), rel_path.end());
                StartSimpleTextCmdThread(g_ui_session_gen, sec::CMD_FILE_EXEC_REQ, sec::CMD_FILE_EXEC_RESP,
                                         "远程执行 (" + rel_path + ")", pl);
            } else if (cid == IDC_PROC_REFRESH_BTN) {
                StartProcListThread(g_ui_session_gen);
            } else if (cid == IDC_PROC_START_BTN) {
                std::string cmdline = GetControlTextUtf8(g_proc_cmd_edit);
                if (cmdline.empty()) {
                    MessageBoxW(hwnd, L"请输入要启动的命令行（如 notepad.exe）。", L"提示", MB_ICONWARNING);
                    return 0;
                }
                std::vector<uint8_t> pl(cmdline.begin(), cmdline.end());
                StartSimpleTextCmdThread(g_ui_session_gen, sec::CMD_PROC_START_REQ, sec::CMD_PROC_START_RESP,
                                         "启动进程", pl);
            } else if (cid == IDC_PROC_KILL_BTN) {
                int sel = ListView_GetNextItem(g_proc_list_view, -1, LVNI_SELECTED);
                if (sel < 0) {
                    MessageBoxW(hwnd, L"请先刷新并选中要结束的目标进程。", L"提示", MB_ICONINFORMATION);
                    return 0;
                }
                LVITEMW lvi{};
                lvi.mask  = LVIF_PARAM;
                lvi.iItem = sel;
                if (!SendMessageW(g_proc_list_view, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&lvi))) return 0;
                const uint32_t pid = static_cast<uint32_t>(lvi.lParam);
                sec::ProcKillReqPayload req{pid};
                std::vector<uint8_t> pl(sizeof(req));
                std::memcpy(pl.data(), &req, sizeof(req));
                StartSimpleTextCmdThread(g_ui_session_gen, sec::CMD_PROC_KILL_REQ, sec::CMD_PROC_KILL_RESP,
                                         "结束进程 PID=" + std::to_string(pid), pl);
            }
            return 0;
        }
        case WM_DESTROY: {
            CloseActiveSocket();
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);

    sec::WinsockGuard wsa_guard;
    if (!wsa_guard.IsOk()) {
        MessageBoxW(nullptr, L"Winsock 初始化失败", L"错误", MB_ICONERROR);
        return 1;
    }

    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = MainWndProc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    wc.lpszClassName = L"SecControllerGuiClass";
    RegisterClassExW(&wc);

    g_hwnd = CreateWindowExW(
        0, L"SecControllerGuiClass", L"软件安全大作业 - Controller 管理端 GUI (P0 文件管理 + 进程控制)",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 760, 582,
        nullptr, nullptr, hInst, nullptr);

    if (!g_hwnd) return 1;
    ShowWindow(g_hwnd, nCmdShow);
    UpdateWindow(g_hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    CloseActiveSocket();
    return 0;
}
