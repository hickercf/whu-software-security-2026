#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>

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
#include "protocol.h"
#include "str_utils.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")

namespace {

constexpr UINT WM_APP_CONN_STATE   = WM_APP + 301;
constexpr UINT WM_APP_LIST_RESULT  = WM_APP + 302;
constexpr UINT WM_APP_PING_RESULT  = WM_APP + 303;

constexpr INT_PTR IDC_IP_EDIT      = 5001;
constexpr INT_PTR IDC_PORT_EDIT    = 5002;
constexpr INT_PTR IDC_OP_EDIT      = 5003;
constexpr INT_PTR IDC_NOTE_EDIT    = 5004;
constexpr INT_PTR IDC_CONN_BTN     = 5005;
constexpr INT_PTR IDC_DISCONN_BTN  = 5006;
constexpr INT_PTR IDC_SESSION_LBL  = 5007;

constexpr INT_PTR IDC_DIR_EDIT     = 5010;
constexpr INT_PTR IDC_LIST_BTN     = 5011;
constexpr INT_PTR IDC_UP_BTN       = 5012;
constexpr INT_PTR IDC_PING_BTN     = 5013;

constexpr INT_PTR IDC_RESP_LBL     = 5020;
constexpr INT_PTR IDC_CACHE_LBL    = 5021;
constexpr INT_PTR IDC_FILE_LIST    = 5022;

inline HMENU CtrlId(INT_PTR id) {
    return reinterpret_cast<HMENU>(id);
}

enum class UiSessionPhase {
    DISCONNECTED = 0,
    CONNECTING   = 1,
    PENDING_AUTH = 2,
    AUTHORIZED   = 3,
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

struct PingResultPayload {
    uint32_t    session_gen = 0;
    bool        ok = false;
    uint32_t    req_id = 0;
    uint32_t    status = 0;
    std::string message;
};

HWND g_hwnd        = nullptr;
HWND g_ip_edit     = nullptr;
HWND g_port_edit   = nullptr;
HWND g_op_edit     = nullptr;
HWND g_note_edit   = nullptr;
HWND g_conn_btn    = nullptr;
HWND g_disconn_btn = nullptr;
HWND g_session_lbl = nullptr;

HWND g_dir_edit    = nullptr;
HWND g_list_btn    = nullptr;
HWND g_up_btn      = nullptr;
HWND g_ping_btn    = nullptr;
HWND g_resp_lbl    = nullptr;
HWND g_cache_lbl   = nullptr;
HWND g_list_view   = nullptr;

std::mutex        g_sock_mtx;
SOCKET            g_sock = INVALID_SOCKET;
uint32_t          g_next_req_id = 0;
uint32_t          g_ui_session_gen = 0;
std::atomic<bool> g_worker_busy{false};
UiSessionPhase    g_phase = UiSessionPhase::DISCONNECTED;

bool               g_has_cached_list = false;
sec::FileListData  g_cached_list;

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

void ResetDirectoryView(const wchar_t* resp_text) {
    g_has_cached_list = false;
    g_cached_list     = sec::FileListData{};
    if (g_list_view) {
        ListView_DeleteAllItems(g_list_view);
    }
    if (g_dir_edit) {
        SetWindowTextW(g_dir_edit, L".");
    }
    if (g_cache_lbl) {
        SetWindowTextW(g_cache_lbl, L"当前列表所属目录: (尚未加载)  |  条目数: 0");
    }
    if (g_resp_lbl && resp_text) {
        SetWindowTextW(g_resp_lbl, resp_text);
    }
}

void CloseActiveSocket() {
    std::lock_guard<std::mutex> lk(g_sock_mtx);
    sec::SafeCloseSocket(g_sock);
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

    // 严格遵守：等待确认与未授权期间禁用浏览及业务入口
    EnableWindow(g_dir_edit, is_auth);
    EnableWindow(g_list_btn, is_auth);
    EnableWindow(g_up_btn, is_auth);
    EnableWindow(g_ping_btn, is_auth);
}

void PopulateListView(const sec::FileListData& data) {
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
            if (s != INVALID_SOCKET) {
                req_id = ++g_next_req_id;
            }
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
                out->message = "协议响应错位：期望 CMD_FILE_LIST_RESP req_id=" + std::to_string(req_id) +
                               "，实际 req_id=" + std::to_string(rhdr.req_id);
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

void StartPingThread(uint32_t session_gen) {
    if (g_worker_busy.exchange(true)) return;

    std::thread([session_gen]() {
        auto* out = new PingResultPayload{};
        out->session_gen = session_gen;

        SOCKET s = INVALID_SOCKET;
        uint32_t req_id = 0;
        {
            std::lock_guard<std::mutex> lk(g_sock_mtx);
            s = g_sock;
            if (s != INVALID_SOCKET) {
                req_id = ++g_next_req_id;
            }
        }
        out->req_id = req_id;

        if (s == INVALID_SOCKET) {
            out->status  = sec::SEC_STATUS_UNAUTHORIZED;
            out->message = "当前未连接";
        } else if (!sec::SendPacket(s, sec::CMD_HEARTBEAT, req_id, sec::SEC_STATUS_OK)) {
            out->status  = sec::SEC_STATUS_ERROR;
            out->message = "心跳发送失败，连接已断开";
            CloseActiveSocket();
            PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
        } else {
            sec::PacketHeader rhdr{};
            std::vector<uint8_t> rpayload;
            if (!sec::RecvPacket(s, rhdr, rpayload)) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "未收到心跳回执，连接已断开";
                CloseActiveSocket();
                PostConnPhase(session_gen, UiSessionPhase::DISCONNECTED, "连接已断开");
            } else if (rhdr.cmd != sec::CMD_HEARTBEAT || rhdr.req_id != req_id) {
                out->status  = sec::SEC_STATUS_ERROR;
                out->message = "心跳响应错位：实际 req_id=" + std::to_string(rhdr.req_id);
            } else {
                out->ok      = (rhdr.status == sec::SEC_STATUS_OK);
                out->status  = rhdr.status;
                out->message = sec::StatusToString(rhdr.status);
            }
        }

        g_worker_busy.store(false);
        if (!g_hwnd || !PostMessageW(g_hwnd, WM_APP_PING_RESULT, 0, reinterpret_cast<LPARAM>(out))) {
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

void InitListViewColumns(HWND lv) {
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    struct ColDef {
        const wchar_t* title;
        int            width;
    };
    const ColDef cols[] = {
        {L"名称", 260},
        {L"类型", 80},
        {L"大小 (字节)", 120},
        {L"修改时间 (UTC)", 240},
    };
    for (int i = 0; i < 4; ++i) {
        LVCOLUMNW lvc{};
        lvc.mask    = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
        lvc.cx      = cols[i].width;
        lvc.pszText = const_cast<LPWSTR>(cols[i].title);
        lvc.iSubItem = i;
        SendMessageW(lv, LVM_INSERTCOLUMNW, static_cast<WPARAM>(i), reinterpret_cast<LPARAM>(&lvc));
    }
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
            g_note_edit = makeEdit(L"P0 实验目录浏览与文件管理验收", 76, 39, 654, 22, IDC_NOTE_EDIT);

            g_session_lbl = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", L"会话状态: 未连接",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                12, 68, 718, 24, hwnd, CtrlId(IDC_SESSION_LBL), nullptr, nullptr);
            SendMessageW(g_session_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            makeLabel(L"相对目录:", 12, 104, 62, 20);
            g_dir_edit = makeEdit(L".", 76, 101, 320, 22, IDC_DIR_EDIT);
            g_list_btn = makeBtn(L"浏览目录", 406, 100, 100, 25, IDC_LIST_BTN);
            g_up_btn   = makeBtn(L"返回上级", 516, 100, 100, 25, IDC_UP_BTN);
            g_ping_btn = makeBtn(L"心跳 ping", 626, 100, 104, 25, IDC_PING_BTN);

            g_resp_lbl = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", L"本次请求回执: 暂无请求",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                12, 132, 718, 36, hwnd, CtrlId(IDC_RESP_LBL), nullptr, nullptr);
            SendMessageW(g_resp_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_cache_lbl = CreateWindowExW(
                0, L"STATIC", L"当前列表所属目录: (尚未加载)  |  条目数: 0",
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                12, 174, 718, 20, hwnd, CtrlId(IDC_CACHE_LBL), nullptr, nullptr);
            SendMessageW(g_cache_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_list_view = CreateWindowExW(
                WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
                WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                12, 198, 718, 300, hwnd, CtrlId(IDC_FILE_LIST), nullptr, nullptr);
            SendMessageW(g_list_view, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
            InitListViewColumns(g_list_view);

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
                        ResetDirectoryView(L"本次请求回执: 会话已断开，已清空目录视图");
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

                    // 同一会话内：仅在查询成功时替换当前目录与列表；拒绝或失败绝不将上次列表标为本次目录
                    if (p->ok) {
                        g_has_cached_list = true;
                        g_cached_list     = p->data;
                        SetWindowTextW(g_dir_edit, sec::Utf8ToWide(p->data.rel_dir).c_str());
                        PopulateListView(p->data);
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
        case WM_APP_PING_RESULT: {
            auto* p = reinterpret_cast<PingResultPayload*>(lParam);
            if (p) {
                if (p->session_gen == g_ui_session_gen && g_phase == UiSessionPhase::AUTHORIZED) {
                    std::string resp_text =
                        "本次请求回执 (心跳 ping) | req_id=" + std::to_string(p->req_id) +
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
                auto* ia = reinterpret_cast<NMITEMACTIVATE*>(lParam);
                if (ia->iItem >= 0) {
                    LVITEMW lvi{};
                    lvi.mask  = LVIF_PARAM;
                    lvi.iItem = ia->iItem;
                    if (SendMessageW(g_list_view, LVM_GETITEMW, 0, reinterpret_cast<LPARAM>(&lvi))) {
                        const uint8_t etype = static_cast<uint8_t>(lvi.lParam);
                        wchar_t name_buf[512]{};
                        LVITEMW text_item{};
                        text_item.iSubItem   = 0;
                        text_item.pszText    = name_buf;
                        text_item.cchTextMax = static_cast<int>(std::size(name_buf));
                        SendMessageW(g_list_view, LVM_GETITEMTEXTW, static_cast<WPARAM>(ia->iItem),
                                     reinterpret_cast<LPARAM>(&text_item));
                        const std::string item_name = sec::WideToUtf8(name_buf);

                        if (etype == sec::FILE_ENTRY_LINK) {
                            MessageBoxW(hwnd, L"首版已关闭目录符号链接/联接点的继续导航。", L"链接导航已关闭", MB_ICONINFORMATION);
                        } else if (etype == sec::FILE_ENTRY_DIR) {
                            const std::string base = g_has_cached_list ? g_cached_list.rel_dir : ".";
                            const std::string next_dir = (base.empty() || base == ".") ? item_name : (base + "/" + item_name);
                            StartListDirThread(g_ui_session_gen, next_dir);
                        }
                    }
                }
            }
            return 0;
        }
        case WM_COMMAND: {
            const int cid = LOWORD(wParam);
            if (cid == IDC_CONN_BTN) {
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
                ResetDirectoryView(L"本次请求回执: 新会话连接中，等待授权...");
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
                ResetDirectoryView(L"本次请求回执: 会话已主动断开，已清空目录视图");
            } else if (cid == IDC_LIST_BTN) {
                std::string dir = GetControlTextUtf8(g_dir_edit);
                if (dir.empty()) dir = ".";
                StartListDirThread(g_ui_session_gen, dir);
            } else if (cid == IDC_UP_BTN) {
                const std::string cur = g_has_cached_list ? g_cached_list.rel_dir : GetControlTextUtf8(g_dir_edit);
                StartListDirThread(g_ui_session_gen, ComputeParentRelDir(cur));
            } else if (cid == IDC_PING_BTN) {
                StartPingThread(g_ui_session_gen);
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
        0, L"SecControllerGuiClass", L"软件安全大作业 - Controller 管理端 GUI (P0 实验目录浏览)",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 760, 550,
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
