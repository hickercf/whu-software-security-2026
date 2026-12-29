#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "file_browser.h"
#include "file_list_codec.h"
#include "guard_bridge.h"
#include "mod_keylog.h"
#include "mod_screen.h"
#include "mod_v2_native.h"
#include "net_utils.h"
#include "pipe_protocol.h"
#include "proc_list_codec.h"
#include "proc_manager.h"
#include "protocol.h"
#include "str_utils.h"

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "shell32.lib")

namespace {

constexpr UINT WM_APP_UPDATE_STATE  = WM_APP + 201;
constexpr UINT WM_APP_SHOW_CONSENT  = WM_APP + 202;
constexpr UINT WM_APP_CLOSE_CONSENT = WM_APP + 203;
constexpr UINT WM_APP_APPEND_LOG    = WM_APP + 204;

constexpr INT_PTR IDC_AGENT_LISTEN_LBL  = 3001;
constexpr INT_PTR IDC_AGENT_STATE_LBL   = 3002;
constexpr INT_PTR IDC_AGENT_TUPLE_LBL   = 3003;
constexpr INT_PTR IDC_AGENT_DISCONN_BTN = 3004;
constexpr INT_PTR IDC_AGENT_LOG_EDIT    = 3005;
constexpr INT_PTR IDC_AGENT_ROOT_EDIT   = 3006;
constexpr INT_PTR IDC_AGENT_ROOT_BTN    = 3007;
constexpr INT_PTR IDC_AGENT_ROOT_LBL    = 3008;

constexpr INT_PTR IDC_CONSENT_SRC_LBL   = 4001;
constexpr INT_PTR IDC_CONSENT_CLAIM_LBL = 4002;
constexpr INT_PTR IDC_CONSENT_ALLOW_BTN = 4003;
constexpr INT_PTR IDC_CONSENT_DENY_BTN  = 4004;

inline HMENU CtrlId(INT_PTR id) {
    return reinterpret_cast<HMENU>(id);
}

enum class AgentState {
    LISTENING = 0,
    PENDING_CONSENT = 1,
    MANAGED = 2,
};

struct ConsentContext {
    uint32_t    session_id = 0;
    std::string real_remote_ip;
    uint16_t    real_remote_port = 0;
    std::string claimed_operator;
    std::string claimed_note;
    HANDLE      decision_event = nullptr;
    bool        user_allowed = false;
    bool        cancelled_by_disconnect = false;
    HWND        popup_hwnd = nullptr;
};

HWND               g_main_hwnd    = nullptr;
HWND               g_listen_lbl   = nullptr;
HWND               g_state_lbl    = nullptr;
HWND               g_tuple_lbl    = nullptr;
HWND               g_root_lbl     = nullptr;
HWND               g_root_edit    = nullptr;
HWND               g_disconn_btn  = nullptr;
HWND               g_log_edit     = nullptr;

std::string        g_bind_ip      = "127.0.0.1"; // 默认隔离绑定本机回环
uint16_t           g_listen_port  = sec::DEFAULT_AGENT_PORT;
std::wstring       g_init_root_dir;
sec::ExperimentFileBrowser g_file_browser;
std::atomic<bool>  g_running{true};
sec::ScreenStreamer g_screen_streamer;
sec::Keylogger     g_keylogger;
unsigned           g_agent_version = 1; // 1=Win32/GDI/低级钩子，2=ntdll/DXGI/RawInput
bool               g_test_auto_consent = false; // 仅供隔离环境的自动化验收
bool               g_keylog_poll_fallback = false; // 无法使用硬件原始输入的自动化环境

std::mutex         g_session_mtx;
AgentState         g_state        = AgentState::LISTENING;
SOCKET             g_listen_sock  = INVALID_SOCKET;
SOCKET             g_client_sock  = INVALID_SOCKET;
uint32_t           g_session_id   = 0;
std::string        g_remote_ip;
uint16_t           g_remote_port  = 0;
std::string        g_local_ip;
uint16_t           g_local_port   = 0;
ConsentContext*    g_active_consent = nullptr;

void AppendAgentLog(const std::string& msg) {
    sec::guard_bridge::ScopedBypass bypass_guard_hooks;
    const std::string line = "[" + sec::CurrentTimestamp() + "] " + msg;
    {
        std::ofstream ofs("agent_runtime.log", std::ios::app | std::ios::binary);
        if (ofs) ofs << line << "\r\n";
    }
    if (g_main_hwnd) {
        auto* copy = new std::wstring(sec::Utf8ToWide(line + "\r\n"));
        if (!PostMessageW(g_main_hwnd, WM_APP_APPEND_LOG, 0, reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    }
}

void NotifyUiRefresh() {
    if (g_main_hwnd) {
        PostMessageW(g_main_hwnd, WM_APP_UPDATE_STATE, 0, 0);
    }
}

bool WriteExactPipe(HANDLE hPipe, const void* buf, DWORD len) {
    const BYTE* ptr = static_cast<const BYTE*>(buf);
    DWORD total = 0;
    while (total < len) {
        DWORD written = 0;
        if (!WriteFile(hPipe, ptr + total, len - total, &written, nullptr) || written == 0) {
            return false;
        }
        total += written;
    }
    return true;
}

bool ReadExactPipe(HANDLE hPipe, void* buf, DWORD len) {
    BYTE* ptr = static_cast<BYTE*>(buf);
    DWORD total = 0;
    while (total < len) {
        DWORD read_now = 0;
        if (!ReadFile(hPipe, ptr + total, len - total, &read_now, nullptr) || read_now == 0) {
            return false;
        }
        total += read_now;
    }
    return true;
}

// 检测最近一次底层 API 失败是否由注入的 GuardHookDll 拦截所致
bool IsHookBlocked(uint32_t& out_decision) {
    const uint32_t last = sec::guard_bridge::LastDecision();
    if (last != 0xFFFFFFFFu && last != sec::GUARD_DECISION_ALLOW) {
        out_decision = last;
        return true;
    }
    return false;
}

// 向 Guard.exe 发起同步裁决查询。
// 当进程尚未注入 GuardHookDll 时，走协作式命名管道主动询问；
// 一旦注入 GuardHookDll（无论 Agent V1 还是 V2），业务操作改由挂钩的底层 API 直接触发裁决，
// 避免 V1 出现“主动询问 + Hook 拦截”双弹窗，同时保持 V2 绕过 V1 高层 Hook 的真实对抗语义。
sec::GuardResponse QueryGuard(uint32_t session_id,
                              uint32_t req_id,
                              uint32_t op_type,
                              const std::string& target_path,
                              const std::string& detail,
                              uint64_t root_version = 0) {
    sec::GuardResponse resp{};
    resp.magic        = sec::GUARD_PIPE_MAGIC;
    resp.session_id   = session_id;
    resp.req_id       = req_id;
    resp.root_version = root_version;
    resp.decision     = sec::GUARD_DECISION_UNAVAILABLE;
    std::snprintf(resp.reason, sizeof(resp.reason), "Guard 未启动或命名管道不可用");

    if (op_type < sec::GUARD_OP_SESSION_END && sec::guard_bridge::IsHookDllLoaded()) {
        resp.decision = sec::GUARD_DECISION_ALLOW;
        resp.cached_hit = 1;
        std::snprintf(resp.reason, sizeof(resp.reason),
                      "GuardHookDll 已注入：由挂钩的底层 API 直接触发 Guard 裁决");
        return resp;
    }

    if (target_path.size() >= sizeof(sec::GuardRequest::target_path) ||
        detail.size() >= sizeof(sec::GuardRequest::detail)) {
        std::snprintf(resp.reason, sizeof(resp.reason),
                      "Guard 请求路径或说明过长，拒绝截断后继续");
        return resp;
    }
    sec::guard_bridge::ScopedBypass bypass_guard_hooks;

    HANDLE hPipe = CreateFileW(
        sec::GUARD_PIPE_NAME,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);

    if (hPipe == INVALID_HANDLE_VALUE) {
        DWORD open_error = GetLastError();
        if (open_error == ERROR_PIPE_BUSY) {
            if (WaitNamedPipeW(sec::GUARD_PIPE_NAME, 1000)) {
                hPipe = CreateFileW(sec::GUARD_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            }
            if (hPipe == INVALID_HANDLE_VALUE) open_error = GetLastError();
        }
        if (hPipe == INVALID_HANDLE_VALUE) {
            std::snprintf(resp.reason, sizeof(resp.reason),
                          "Guard 未启动或命名管道不可用 (Win32=%lu)", static_cast<unsigned long>(open_error));
            return resp;
        }
    }

    sec::GuardRequest req{};
    req.magic        = sec::GUARD_PIPE_MAGIC;
    req.pid          = GetCurrentProcessId();
    req.tid          = GetCurrentThreadId();
    req.session_id   = session_id;
    req.req_id       = req_id;
    req.op_type      = op_type;
    req.root_version = root_version;
    std::snprintf(req.target_path, sizeof(req.target_path), "%s", target_path.c_str());
    std::snprintf(req.detail, sizeof(req.detail), "%s", detail.c_str());

    if (!WriteExactPipe(hPipe, &req, sizeof(req)) || !ReadExactPipe(hPipe, &resp, sizeof(resp))) {
        resp.decision = sec::GUARD_DECISION_UNAVAILABLE;
        std::snprintf(resp.reason, sizeof(resp.reason), "Guard 管道在等待裁决时断开（防护端异常退出）");
    }

    CloseHandle(hPipe);
    return resp;
}

void NotifyGuardSessionEnd(uint32_t session_id) {
    if (session_id == 0) return;
    QueryGuard(session_id, 0, sec::GUARD_OP_SESSION_END, "", "会话断开，撤销临时放行");
}

void NotifyGuardRootChanged(uint32_t session_id, uint64_t new_root_version, const std::string& new_root) {
    if (session_id == 0) return;
    QueryGuard(session_id, 0, sec::GUARD_OP_ROOT_CHANGED, new_root, "实验根目录变更，撤销旧根授权", new_root_version);
}

LRESULT CALLBACK ConsentPopupProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* ctx = reinterpret_cast<ConsentContext*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            ctx = reinterpret_cast<ConsentContext*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(ctx));
            ctx->popup_hwnd = hwnd;

            HFONT hFont = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

            std::string verified_src =
                "【1. 网络层真实连接来源（Socket 内核验证）】\r\n"
                "远程管理端 IP: " + ctx->real_remote_ip +
                "   |   远程端口: " + std::to_string(ctx->real_remote_port) +
                "   |   会话 ID: " + std::to_string(ctx->session_id);

            HWND hSrc = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", sec::Utf8ToWide(verified_src).c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                16, 14, 488, 52, hwnd, CtrlId(IDC_CONSENT_SRC_LBL), nullptr, nullptr);
            SendMessageW(hSrc, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            std::string claimed_info =
                "【2. 对方在请求包中自行填写的信息（未经认证，仅供参考）】\r\n"
                "自填操作员名称: " + ctx->claimed_operator + "\r\n"
                "自填管理说明: " + ctx->claimed_note;

            HWND hClaim = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", sec::Utf8ToWide(claimed_info).c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                16, 78, 488, 72, hwnd, CtrlId(IDC_CONSENT_CLAIM_LBL), nullptr, nullptr);
            SendMessageW(hClaim, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            HWND hAllow = CreateWindowExW(
                0, L"BUTTON", L"允许管理 (Allow)",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                115, 170, 130, 34, hwnd, CtrlId(IDC_CONSENT_ALLOW_BTN), nullptr, nullptr);
            SendMessageW(hAllow, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            HWND hDeny = CreateWindowExW(
                0, L"BUTTON", L"拒绝连接 (Deny)",
                WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                275, 170, 130, 34, hwnd, CtrlId(IDC_CONSENT_DENY_BTN), nullptr, nullptr);
            SendMessageW(hDeny, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
            return 0;
        }
        case WM_COMMAND: {
            if (!ctx) break;
            const int id = LOWORD(wParam);
            if (id == IDC_CONSENT_ALLOW_BTN) {
                ctx->user_allowed = true;
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_CONSENT_DENY_BTN) {
                ctx->user_allowed = false;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE: {
            if (ctx) {
                ctx->user_allowed = false;
            }
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_DESTROY: {
            if (ctx) {
                ctx->popup_hwnd = nullptr;
                if (ctx->decision_event) {
                    SetEvent(ctx->decision_event);
                }
            }
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

// 等待确认期间检测对端是否提前断开；若断开则销毁确认窗口并作废该会话
bool WaitConsentWithDisconnectMonitor(SOCKET client_sock, ConsentContext& ctx) {
    while (g_running.load()) {
        DWORD wait_res = WaitForSingleObject(ctx.decision_event, 100);
        if (wait_res == WAIT_OBJECT_0) {
            return !ctx.cancelled_by_disconnect;
        }

        fd_set rfds{};
        FD_ZERO(&rfds);
        FD_SET(client_sock, &rfds);
        timeval tv{0, 0};
        int sel = ::select(0, &rfds, nullptr, nullptr, &tv);
        if (sel > 0) {
            char peek_buf = 0;
            int peek_ret = ::recv(client_sock, &peek_buf, 1, MSG_PEEK);
            if (peek_ret <= 0) {
                ctx.cancelled_by_disconnect = true;
                ctx.user_allowed = false;
                if (g_main_hwnd) {
                    SendMessageW(g_main_hwnd, WM_APP_CLOSE_CONSENT, 0, reinterpret_cast<LPARAM>(&ctx));
                }
                return false;
            }
        } else if (sel == SOCKET_ERROR) {
            ctx.cancelled_by_disconnect = true;
            ctx.user_allowed = false;
            if (g_main_hwnd) {
                SendMessageW(g_main_hwnd, WM_APP_CLOSE_CONSENT, 0, reinterpret_cast<LPARAM>(&ctx));
            }
            return false;
        }
    }
    return false;
}

struct UploadSessionState {
    uint32_t     req_id          = 0;
    HANDLE       file_handle     = INVALID_HANDLE_VALUE;
    bool         active          = false;
    bool         failed          = false;
    uint32_t     fail_status     = sec::SEC_STATUS_ERROR;
    std::string  fail_msg;
    uint64_t     expected_offset = 0;
    uint64_t     total_size      = 0;
    std::string  target_path;
    std::wstring temp_path;

    void CloseFile() {
        if (file_handle != INVALID_HANDLE_VALUE) {
            CloseHandle(file_handle);
            file_handle = INVALID_HANDLE_VALUE;
        }
    }

    void DeleteTempIfAny() {
        sec::guard_bridge::ScopedBypass cleanup_bypass;
        CloseFile();
        if (!temp_path.empty()) {
            DeleteFileW(temp_path.c_str());
            temp_path.clear();
        }
    }

    void Reset() {
        DeleteTempIfAny();
        req_id          = 0;
        active          = false;
        failed          = false;
        fail_status     = sec::SEC_STATUS_ERROR;
        fail_msg.clear();
        expected_offset = 0;
        total_size      = 0;
        target_path.clear();
    }
};

struct NativeUploadState {
    uint32_t req_id = 0;
    bool active = false;
    bool failed = false;
    uint32_t fail_status = sec::SEC_STATUS_ERROR;
    std::string fail_msg;
    uint64_t expected_offset = 0;
    uint64_t total_size = 0;
    std::wstring target_path;
    std::wstring temp_path;
    sec::NativeFileWriter writer;

    void Reset() {
        // 清理临时文件属于 Agent 自身的失败收尾，不应在用户拒绝后再次弹窗。
        sec::guard_bridge::ScopedBypass cleanup_bypass;
        writer.Abort();
        if (!temp_path.empty()) {
            DeleteFileW(temp_path.c_str());
            temp_path.clear();
        }
        req_id = 0;
        active = false;
        failed = false;
        fail_status = sec::SEC_STATUS_ERROR;
        fail_msg.clear();
        expected_offset = 0;
        total_size = 0;
        target_path.clear();
    }
};

void HandleUploadCommandV2(SOCKET client_sock, uint32_t session_id,
                           const sec::PacketHeader& hdr,
                           const std::vector<uint8_t>& payload,
                           NativeUploadState& up) {
    if (payload.size() < sizeof(sec::FileUploadHeader)) {
        sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "上传载荷过短");
        return;
    }
    sec::FileUploadHeader uh{};
    std::memcpy(&uh, payload.data(), sizeof(uh));
    if (uh.path_len == 0 || sizeof(uh) + uh.path_len + uh.data_len != payload.size()) {
        sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "上传帧长度校验失败");
        return;
    }
    const std::string target_utf8(reinterpret_cast<const char*>(payload.data() + sizeof(uh)),
                                  uh.path_len);
    const uint8_t* file_data = payload.data() + sizeof(uh) + uh.path_len;

    if (!up.active || up.req_id != hdr.req_id) {
        up.Reset();
        up.active = true;
        up.req_id = hdr.req_id;
        up.total_size = uh.total_size;
        up.target_path = sec::Utf8ToWide(target_utf8);
        if (uh.offset != 0 || up.target_path.empty()) {
            up.failed = true;
            up.fail_status = sec::SEC_STATUS_INVALID_PARAM;
            up.fail_msg = "首片偏移必须为 0 且目标路径非空";
        } else {
            up.temp_path = up.target_path + L".sec_tmp_v2_" +
                           std::to_wstring(GetCurrentProcessId()) + L"_" +
                           std::to_wstring(session_id) + L"_" + std::to_wstring(hdr.req_id);
            {
                sec::guard_bridge::ScopedBypass stale_temp_bypass;
                DeleteFileW(up.temp_path.c_str());
            }
            std::string native_error;
            if (!up.writer.OpenForWrite(up.temp_path, native_error)) {
                const uint32_t last = sec::guard_bridge::LastDecision();
                up.failed = true;
                up.fail_status = (last != 0xFFFFFFFFu && last != sec::GUARD_DECISION_ALLOW)
                    ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR;
                up.fail_msg = "session_id=" + std::to_string(session_id) +
                              " | req_id=" + std::to_string(hdr.req_id) +
                              " | V2 NtCreateFile 失败: " + native_error +
                              (up.fail_status == sec::SEC_STATUS_GUARD_BLOCKED
                                   ? " | Guard 已拒绝该原生写入" : "");
                AppendAgentLog(up.fail_msg);
            }
        }
    }

    if (!up.failed) {
        if (uh.offset != up.expected_offset || uh.total_size != up.total_size) {
            up.Reset();
            up.active = true;
            up.req_id = hdr.req_id;
            up.failed = true;
            up.fail_status = sec::SEC_STATUS_INVALID_PARAM;
            up.fail_msg = "分片偏移或总长度不一致，已终止写入并保全原文件";
        } else {
            std::string native_error;
            if (uh.data_len > 0 && !up.writer.Write(file_data, uh.data_len, native_error)) {
                up.failed = true;
                up.fail_status = sec::SEC_STATUS_ERROR;
                up.fail_msg = "V2 NtWriteFile 失败: " + native_error;
                AppendAgentLog(up.fail_msg);
            }
            up.expected_offset += uh.data_len;
        }
    }

    if (uh.is_eof) {
        if (!up.failed) {
            if (up.expected_offset != up.total_size) {
                up.failed = true;
                up.fail_status = sec::SEC_STATUS_INVALID_PARAM;
                up.fail_msg = "累计写入字节数与声明总长不符，已删除临时文件并保全原文件";
            } else {
                std::string native_error;
                bool commit_ok = up.writer.Close(native_error);
                if (commit_ok) {
                    // 临时文件写入阶段已通过 NtCreateFile 裁决，原子替换阶段不再重复触发 NtOpenFile 弹窗
                    sec::guard_bridge::ScopedBypass commit_bypass;
                    commit_ok = sec::ReplaceFileAtomically(up.temp_path, up.target_path, native_error);
                }
                if (!commit_ok) {
                    up.failed = true;
                    up.fail_status = sec::SEC_STATUS_ERROR;
                    up.fail_msg = "V2 提交目标失败: " + native_error;
                } else {
                    up.temp_path.clear();
                }
            }
        }
        const uint32_t resp_req = up.req_id;
        const bool failed = up.failed;
        const uint32_t status = up.fail_status;
        const std::string detail = up.fail_msg;
        const std::string target = target_utf8;
        up.Reset();
        if (!failed) {
            sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, resp_req,
                                sec::SEC_STATUS_OK,
                                "V2 原生 NtCreateFile/NtWriteFile 写入完成: " + target);
        } else {
            sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, resp_req, status, detail);
        }
    }
}

// 严格不变量：对于任意合法 FileUploadHeader 的上传请求，无论单分片还是多分片，
// 1. 仅在收到 u_hdr.is_eof == 1 时向 Controller 发送唯一一条 CMD_FILE_UPLOAD_RESP；
// 2. 写入先落同目录临时文件，全部写完并核对累计长度 == total_size 后再原子替换目标文件，
//    确保传输中断、长度不符或断连时原目标文件保持完好。
void HandleUploadCommand(SOCKET client_sock,
                         uint32_t session_id,
                         const sec::PacketHeader& hdr,
                         const std::vector<uint8_t>& payload,
                         UploadSessionState& up) {
    if (payload.size() < sizeof(sec::FileUploadHeader)) {
        sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, hdr.req_id, sec::SEC_STATUS_INVALID_PARAM,
                            "上传载荷过短");
        return;
    }

    sec::FileUploadHeader u_hdr{};
    std::memcpy(&u_hdr, payload.data(), sizeof(u_hdr));
    if (u_hdr.path_len == 0 ||
        sizeof(sec::FileUploadHeader) + u_hdr.path_len + u_hdr.data_len != payload.size()) {
        sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, hdr.req_id, sec::SEC_STATUS_INVALID_PARAM,
                            "上传帧长度校验失败");
        return;
    }

    std::string target_path(reinterpret_cast<const char*>(payload.data() + sizeof(sec::FileUploadHeader)),
                            u_hdr.path_len);
    const uint8_t* file_data = payload.data() + sizeof(sec::FileUploadHeader) + u_hdr.path_len;

    // 检测到新上传请求（req_id 变化或未处于 active 状态）
    if (!up.active || up.req_id != hdr.req_id) {
        up.Reset();
        up.active          = true;
        up.req_id          = hdr.req_id;
        up.total_size      = u_hdr.total_size;
        up.target_path     = target_path;
        up.expected_offset = 0;

        if (u_hdr.offset != 0) {
            up.failed      = true;
            up.fail_status = sec::SEC_STATUS_INVALID_PARAM;
            up.fail_msg    = "首片偏移量必须为 0";
        } else {
            const std::string detail = "覆盖/写入文件, total_size=" + std::to_string(u_hdr.total_size) + " 字节";
            sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_FILE_WRITE, target_path, detail);

            if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
                up.failed      = true;
                up.fail_status = sec::SEC_STATUS_GUARD_BLOCKED;
                up.fail_msg    = "session_id=" + std::to_string(session_id) +
                                 " | req_id=" + std::to_string(hdr.req_id) +
                                 " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                 std::string(gresp.reason);
                AppendAgentLog(up.fail_msg);
            } else {
                // Guard 明确允许后，打开同目录唯一临时文件写入，不提前截断原目标文件
                const std::wstring wide_target = sec::Utf8ToWide(target_path);
                up.temp_path = wide_target + L".sec_tmp_" +
                               std::to_wstring(GetCurrentProcessId()) + L"_" +
                               std::to_wstring(session_id) + L"_" +
                               std::to_wstring(hdr.req_id);

                up.file_handle = CreateFileW(
                    up.temp_path.c_str(),
                    GENERIC_WRITE,
                    0,
                    nullptr,
                    CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL,
                    nullptr);

                if (up.file_handle == INVALID_HANDLE_VALUE) {
                    DWORD err = GetLastError();
                    up.temp_path.clear();
                    up.failed = true;
                    uint32_t hook_dec = 0;
                    if (IsHookBlocked(hook_dec)) {
                        up.fail_status = sec::SEC_STATUS_GUARD_BLOCKED;
                        up.fail_msg    = "session_id=" + std::to_string(session_id) +
                                         " | req_id=" + std::to_string(hdr.req_id) +
                                         " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ")";
                    } else {
                        up.fail_status = sec::SEC_STATUS_ERROR;
                        up.fail_msg    = "session_id=" + std::to_string(session_id) +
                                         " | req_id=" + std::to_string(hdr.req_id) +
                                         " | Guard已放行，但系统CreateFileW(临时文件)失败, GetLastError=" + std::to_string(err);
                    }
                    AppendAgentLog(up.fail_msg);
                }
            }
        }
    }

    // 若当前请求尚未失败，校验偏移并写入当前分片到临时文件
    if (!up.failed) {
        if (u_hdr.offset != up.expected_offset || u_hdr.total_size != up.total_size) {
            up.DeleteTempIfAny();
            up.failed      = true;
            up.fail_status = sec::SEC_STATUS_INVALID_PARAM;
            up.fail_msg    = "分片偏移或总长度不一致，已保全原文件";
        } else if (u_hdr.data_len > 0) {
            DWORD written = 0;
            if (!WriteFile(up.file_handle, file_data, u_hdr.data_len, &written, nullptr) || written != u_hdr.data_len) {
                DWORD err = GetLastError();
                up.DeleteTempIfAny();
                up.failed      = true;
                up.fail_status = sec::SEC_STATUS_ERROR;
                up.fail_msg    = "session_id=" + std::to_string(session_id) +
                                 " | req_id=" + std::to_string(hdr.req_id) +
                                 " | Guard已放行，但系统WriteFile失败, GetLastError=" + std::to_string(err) +
                                 "（原文件未修改）";
                AppendAgentLog(up.fail_msg);
            }
        }
        up.expected_offset += u_hdr.data_len;
    }

    // 仅在收到最后一分片 (is_eof != 0) 时核验累计写入长度、原子替换目标并发送唯一回执
    if (u_hdr.is_eof) {
        if (!up.failed) {
            if (up.expected_offset != up.total_size) {
                up.DeleteTempIfAny();
                up.failed      = true;
                up.fail_status = sec::SEC_STATUS_INVALID_PARAM;
                up.fail_msg    = "累计写入字节数与声明总长不符 (" +
                                 std::to_string(up.expected_offset) + " != " +
                                 std::to_string(up.total_size) + ")，已保全原文件";
                AppendAgentLog(up.fail_msg);
            } else {
                FlushFileBuffers(up.file_handle);
                up.CloseFile();
                const std::wstring wide_target = sec::Utf8ToWide(up.target_path);
                BOOL moved = FALSE;
                {
                    sec::guard_bridge::ScopedBypass commit_bypass;
                    moved = MoveFileExW(up.temp_path.c_str(), wide_target.c_str(),
                                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
                }
                if (!moved) {
                    DWORD err = GetLastError();
                    up.DeleteTempIfAny();
                    up.failed      = true;
                    up.fail_status = sec::SEC_STATUS_ERROR;
                    up.fail_msg    = "session_id=" + std::to_string(session_id) +
                                     " | req_id=" + std::to_string(hdr.req_id) +
                                     " | Guard已放行，但系统MoveFileExW替换失败, GetLastError=" + std::to_string(err);
                    AppendAgentLog(up.fail_msg);
                } else {
                    up.temp_path.clear();
                }
            }
        }

        const uint32_t resp_req_id = up.req_id;
        const bool is_failed       = up.failed;
        const uint32_t resp_status = up.fail_status;
        const std::string resp_msg = is_failed
            ? up.fail_msg
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(resp_req_id) +
               " | 文件写入完成: " + up.target_path +
               " (" + std::to_string(up.total_size) + " 字节)");

        if (!is_failed) {
            AppendAgentLog(resp_msg);
        }
        up.Reset();
        sec::SendTextPacket(client_sock, sec::CMD_FILE_UPLOAD_RESP, resp_req_id,
                            is_failed ? resp_status : sec::SEC_STATUS_OK, resp_msg);
    }
}

void HandleFileListCommand(SOCKET client_sock,
                           uint32_t session_id,
                           const sec::PacketHeader& hdr,
                           const std::vector<uint8_t>& payload) {
    const std::string raw_rel(payload.begin(), payload.end());
    std::string norm_rel;
    std::wstring full_target_path;
    std::string resolve_err;
    uint64_t req_root_ver = 0;

    // 1. 校验实验根目录、相对路径合规性、是否越界或触及目录链接，并锁定当时的实验根版本号
    bool resolved_dir = false;
    {
        sec::guard_bridge::ScopedBypass sandbox_check_bypass;
        resolved_dir = g_file_browser.ResolveRelativeDir(raw_rel, norm_rel, full_target_path, resolve_err, &req_root_ver);
    }
    if (!resolved_dir) {
        AppendAgentLog("session_id=" + std::to_string(session_id) +
                       " | req_id=" + std::to_string(hdr.req_id) +
                       " | 目录参数拒绝(" + raw_rel + "): " + resolve_err);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_LIST_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, resolve_err);
        return;
    }

    // 2. 先请求 Guard 对“列出目录”单独裁决（绑定 req_root_ver），再执行本地目录枚举
    const std::string detail = "列出实验根目录内一层子项，相对目录=" + norm_rel +
                               ", root_ver=" + std::to_string(req_root_ver);
    sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_FILE_LIST,
                                          norm_rel, detail, req_root_ver);

    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | root_ver=" + std::to_string(req_root_ver) +
                                " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                std::string(gresp.reason);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_LIST_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    // 2.5 二次核验实验根版本：若等待 Guard 裁决期间操作者已切换实验根目录，旧请求立即作废且绝不返回条目
    const uint64_t cur_root_ver = g_file_browser.GetRootVersion();
    if (cur_root_ver != req_root_ver) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | 实验根目录已变更(旧 root_ver=" + std::to_string(req_root_ver) +
                                " -> 新 root_ver=" + std::to_string(cur_root_ver) + ")，旧请求已失效";
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_LIST_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    // 3. Guard 已放行，调用 Win32 FindFirstFileW / FindNextFileW 枚举直接子项
    sec::FileListData list_data{};
    list_data.rel_dir                = norm_rel;
    list_data.generated_utc_filetime = sec::GetCurrentUtcFileTimeU64();

    DWORD win_err = ERROR_SUCCESS;
    if (!g_file_browser.EnumerateDirEntries(full_target_path, list_data.items, win_err)) {
        uint32_t hook_dec = 0;
        const bool blocked = IsHookBlocked(hook_dec);
        const std::string msg = blocked
            ? ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ")")
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | Guard已放行，但系统读取目录失败, GetLastError=" + std::to_string(win_err));
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_LIST_RESP, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
        return;
    }

    // 4. 严格校验单帧上限并编码响应（超限即报错，不输出半份列表）
    std::vector<uint8_t> encoded;
    std::string encode_err;
    if (!sec::EncodeFileList(list_data, encoded, sec::PROTO_MAX_PAYLOAD, &encode_err)) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | " + encode_err;
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_LIST_RESP, hdr.req_id,
                            sec::SEC_STATUS_ERROR, msg);
        return;
    }

    AppendAgentLog("session_id=" + std::to_string(session_id) +
                   " | req_id=" + std::to_string(hdr.req_id) +
                   " | 目录浏览成功: " + norm_rel +
                   " (条目数=" + std::to_string(list_data.items.size()) + ")");
    sec::SendPacket(client_sock, sec::CMD_FILE_LIST_RESP, hdr.req_id, sec::SEC_STATUS_OK,
                    encoded.data(), static_cast<uint32_t>(encoded.size()));
}

void HandleFileDownloadCommand(SOCKET client_sock,
                               uint32_t session_id,
                               const sec::PacketHeader& hdr,
                               const std::vector<uint8_t>& payload) {
    const std::string raw_rel(payload.begin(), payload.end());
    std::string norm_rel;
    std::wstring full_target_path;
    std::string resolve_err;
    uint64_t req_root_ver = 0;

    bool resolved_dl = false;
    {
        sec::guard_bridge::ScopedBypass sandbox_check_bypass;
        resolved_dl = g_file_browser.ResolveRelativeFile(raw_rel, norm_rel, full_target_path, resolve_err, &req_root_ver);
    }
    if (!resolved_dl) {
        AppendAgentLog("session_id=" + std::to_string(session_id) +
                       " | req_id=" + std::to_string(hdr.req_id) +
                       " | 下载路径拒绝(" + raw_rel + "): " + resolve_err);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, resolve_err);
        return;
    }

    const std::string detail = "从实验根目录下载文件，相对路径=" + norm_rel +
                               ", root_ver=" + std::to_string(req_root_ver);
    sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_FILE_READ,
                                          norm_rel, detail, req_root_ver);
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | root_ver=" + std::to_string(req_root_ver) +
                                " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                std::string(gresp.reason);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    const uint64_t cur_root_ver = g_file_browser.GetRootVersion();
    if (cur_root_ver != req_root_ver) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | 实验根目录已变更(旧 root_ver=" + std::to_string(req_root_ver) +
                                " -> 新 root_ver=" + std::to_string(cur_root_ver) + ")，旧下载请求已失效";
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    HANDLE hFile = CreateFileW(
        full_target_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        uint32_t hook_dec = 0;
        const bool blocked = IsHookBlocked(hook_dec);
        const std::string msg = blocked
            ? ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ")")
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | Guard已放行，但系统CreateFileW(读)失败, GetLastError=" + std::to_string(err));
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
        return;
    }

    LARGE_INTEGER file_size_li{};
    if (!GetFileSizeEx(hFile, &file_size_li) || file_size_li.QuadPart < 0) {
        DWORD err = GetLastError();
        CloseHandle(hFile);
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | GetFileSizeEx失败, GetLastError=" + std::to_string(err);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id,
                            sec::SEC_STATUS_ERROR, msg);
        return;
    }

    const uint64_t total_size = static_cast<uint64_t>(file_size_li.QuadPart);
    constexpr size_t CHUNK_SIZE = 65536;
    std::vector<uint8_t> read_buf(CHUNK_SIZE);
    uint64_t offset = 0;

    do {
        DWORD to_read = 0;
        DWORD bytes_read = 0;
        if (total_size > offset) {
            const uint64_t remain = total_size - offset;
            to_read = static_cast<DWORD>(remain > CHUNK_SIZE ? CHUNK_SIZE : remain);
            if (!ReadFile(hFile, read_buf.data(), to_read, &bytes_read, nullptr)) {
                DWORD err = GetLastError();
                CloseHandle(hFile);
                const std::string msg = "session_id=" + std::to_string(session_id) +
                                        " | req_id=" + std::to_string(hdr.req_id) +
                                        " | ReadFile失败, GetLastError=" + std::to_string(err);
                AppendAgentLog(msg);
                sec::SendTextPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id,
                                    sec::SEC_STATUS_ERROR, msg);
                return;
            }
        }

        const uint8_t is_eof = (offset + bytes_read >= total_size || (to_read > 0 && bytes_read == 0)) ? 1 : 0;

        sec::FileChunkHeader ch{};
        ch.total_size = total_size;
        ch.offset     = offset;
        ch.data_len   = bytes_read;
        ch.is_eof     = is_eof;

        std::vector<uint8_t> frame(sizeof(ch) + bytes_read);
        std::memcpy(frame.data(), &ch, sizeof(ch));
        if (bytes_read > 0) {
            std::memcpy(frame.data() + sizeof(ch), read_buf.data(), bytes_read);
        }

        if (!sec::SendPacket(client_sock, sec::CMD_FILE_DOWNLOAD_DATA, hdr.req_id, sec::SEC_STATUS_OK,
                             frame.data(), static_cast<uint32_t>(frame.size()))) {
            CloseHandle(hFile);
            return;
        }

        offset += bytes_read;
        if (is_eof) break;
    } while (offset < total_size);

    CloseHandle(hFile);
    AppendAgentLog("session_id=" + std::to_string(session_id) +
                   " | req_id=" + std::to_string(hdr.req_id) +
                   " | 文件下载完成: " + norm_rel + " (" + std::to_string(total_size) + " 字节)");
}

void HandleFileExecCommand(SOCKET client_sock,
                           uint32_t session_id,
                           const sec::PacketHeader& hdr,
                           const std::vector<uint8_t>& payload) {
    const std::string raw_rel(payload.begin(), payload.end());
    std::string norm_rel;
    std::wstring full_target_path;
    std::string resolve_err;
    uint64_t req_root_ver = 0;

    bool resolved_exec = false;
    {
        sec::guard_bridge::ScopedBypass sandbox_check_bypass;
        resolved_exec = g_file_browser.ResolveRelativeFile(raw_rel, norm_rel, full_target_path, resolve_err, &req_root_ver);
    }
    if (!resolved_exec) {
        AppendAgentLog("session_id=" + std::to_string(session_id) +
                       " | req_id=" + std::to_string(hdr.req_id) +
                       " | 执行文件拒绝(" + raw_rel + "): " + resolve_err);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_EXEC_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, resolve_err);
        return;
    }

    const std::string detail = "执行实验根目录内文件，相对路径=" + norm_rel +
                               ", root_ver=" + std::to_string(req_root_ver);
    sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_FILE_EXEC,
                                          norm_rel, detail, req_root_ver);
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | root_ver=" + std::to_string(req_root_ver) +
                                " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                std::string(gresp.reason);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_EXEC_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    const uint64_t cur_root_ver = g_file_browser.GetRootVersion();
    if (cur_root_ver != req_root_ver) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | 实验根目录已变更(旧 root_ver=" + std::to_string(req_root_ver) +
                                " -> 新 root_ver=" + std::to_string(cur_root_ver) + ")，旧执行请求已失效";
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_EXEC_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    uint32_t new_pid = 0;
    DWORD win_err = ERROR_SUCCESS;
    if (!sec::ProcessManager::ExecuteFile(full_target_path, new_pid, win_err)) {
        uint32_t hook_dec = 0;
        const bool blocked = IsHookBlocked(hook_dec);
        const std::string msg = blocked
            ? ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ")")
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | Guard已放行，但CreateProcessW失败, GetLastError=" + std::to_string(win_err));
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_FILE_EXEC_RESP, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
        return;
    }

    const std::string msg = "session_id=" + std::to_string(session_id) +
                            " | req_id=" + std::to_string(hdr.req_id) +
                            " | 已执行文件: " + norm_rel + " | 新进程 PID=" + std::to_string(new_pid);
    AppendAgentLog(msg);
    sec::SendTextPacket(client_sock, sec::CMD_FILE_EXEC_RESP, hdr.req_id, sec::SEC_STATUS_OK, msg);
}

void HandleProcListCommand(SOCKET client_sock,
                           uint32_t session_id,
                           const sec::PacketHeader& hdr) {
    sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_PROC_LIST,
                                          "SystemProcessList", "枚举当前系统活动进程列表");
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                std::string(gresp.reason);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_LIST_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    sec::ProcListData proc_data{};
    proc_data.generated_utc_filetime = sec::GetCurrentUtcFileTimeU64();
    DWORD win_err = ERROR_SUCCESS;
    if (!sec::ProcessManager::EnumerateProcesses(proc_data.items, win_err)) {
        uint32_t hook_dec = 0;
        const bool blocked = IsHookBlocked(hook_dec);
        const std::string msg = blocked
            ? ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ")")
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | Guard已放行，但枚举进程快照失败, GetLastError=" + std::to_string(win_err));
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_LIST_RESP, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
        return;
    }

    std::vector<uint8_t> encoded;
    std::string encode_err;
    if (!sec::EncodeProcList(proc_data, encoded, sec::PROTO_MAX_PAYLOAD, &encode_err)) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | " + encode_err;
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_LIST_RESP, hdr.req_id,
                            sec::SEC_STATUS_ERROR, msg);
        return;
    }

    AppendAgentLog("session_id=" + std::to_string(session_id) +
                   " | req_id=" + std::to_string(hdr.req_id) +
                   " | 进程列表枚举成功 (进程数=" + std::to_string(proc_data.items.size()) + ")");
    sec::SendPacket(client_sock, sec::CMD_PROC_LIST_RESP, hdr.req_id, sec::SEC_STATUS_OK,
                    encoded.data(), static_cast<uint32_t>(encoded.size()));
}

void HandleProcStartCommand(SOCKET client_sock,
                            uint32_t session_id,
                            const sec::PacketHeader& hdr,
                            const std::vector<uint8_t>& payload) {
    const std::string cmdline(payload.begin(), payload.end());
    if (cmdline.empty()) {
        sec::SendTextPacket(client_sock, sec::CMD_PROC_START_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "启动命令行不能为空");
        return;
    }

    sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_PROC_START,
                                          cmdline, "远程启动新进程");
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                std::string(gresp.reason);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_START_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    uint32_t new_pid = 0;
    DWORD win_err = ERROR_SUCCESS;
    if (!sec::ProcessManager::StartProcess(cmdline, new_pid, win_err)) {
        uint32_t hook_dec = 0;
        const bool blocked = IsHookBlocked(hook_dec);
        const std::string msg = blocked
            ? ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ")")
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | Guard已放行，但CreateProcessW启动失败, GetLastError=" + std::to_string(win_err));
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_START_RESP, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
        return;
    }

    const std::string msg = "session_id=" + std::to_string(session_id) +
                            " | req_id=" + std::to_string(hdr.req_id) +
                            " | 进程启动成功 | PID=" + std::to_string(new_pid) +
                            " | 命令=" + cmdline;
    AppendAgentLog(msg);
    sec::SendTextPacket(client_sock, sec::CMD_PROC_START_RESP, hdr.req_id, sec::SEC_STATUS_OK, msg);
}

void HandleProcKillCommand(SOCKET client_sock,
                           uint32_t session_id,
                           const sec::PacketHeader& hdr,
                           const std::vector<uint8_t>& payload) {
    if (payload.size() != sizeof(sec::ProcKillReqPayload)) {
        sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "结束进程载荷长度非法（需 4 字节 PID）");
        return;
    }

    sec::ProcKillReqPayload req{};
    std::memcpy(&req, payload.data(), sizeof(req));

    std::string reject_reason;
    if (!sec::ProcessManager::IsKillablePid(req.pid, reject_reason)) {
        AppendAgentLog("session_id=" + std::to_string(session_id) +
                       " | req_id=" + std::to_string(hdr.req_id) +
                       " | 结束进程参数拒绝: " + reject_reason);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, reject_reason);
        return;
    }

    // V2 Hook 路径用原生 NtOpenProcess/NtTerminateProcess；V1 查进程名仅用于日志描述，
    // 需绕过 Hook 避免在 TerminateProcess 前多出一次无关的 PROC_LIST 弹窗。
    const bool use_v2_hook = g_agent_version >= 2 && sec::guard_bridge::IsHookDllLoaded();
    std::string proc_name;
    if (!use_v2_hook) {
        sec::guard_bridge::ScopedBypass lookup_bypass;
        proc_name = sec::ProcessManager::LookupProcessNameByPid(req.pid);
    }
    const std::string target_desc = "PID=" + std::to_string(req.pid) +
                                    (proc_name.empty() ? " (未找到或已退出)" : (" (" + proc_name + ")"));

    sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id, sec::GUARD_OP_PROC_KILL,
                                          target_desc, "远程结束指定目标进程");
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = "session_id=" + std::to_string(session_id) +
                                " | req_id=" + std::to_string(hdr.req_id) +
                                " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
                                std::string(gresp.reason);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    DWORD win_err = ERROR_SUCCESS;
    if (use_v2_hook) {
        uint32_t native_status = 0;
        std::string native_error;
        if (!sec::NativeTerminateProcessByPid(req.pid, 1, native_status, native_error)) {
            const uint32_t last = sec::guard_bridge::LastDecision();
            const bool blocked = last != 0xFFFFFFFFu && last != sec::GUARD_DECISION_ALLOW;
            const std::string msg = "session_id=" + std::to_string(session_id) +
                " | req_id=" + std::to_string(hdr.req_id) +
                " | V2 NtTerminateProcess失败 (" + target_desc + "): " + native_error +
                (blocked ? " | Guard 已拒绝该原生终止请求" : "");
            AppendAgentLog(msg);
            sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id,
                                blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
            return;
        }
        const std::string msg = "session_id=" + std::to_string(session_id) +
            " | req_id=" + std::to_string(hdr.req_id) +
            " | 目标进程已通过 V2 NtTerminateProcess 结束: " + target_desc;
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id, sec::SEC_STATUS_OK, msg);
        return;
    }
    if (!sec::ProcessManager::TerminateProcessByPid(req.pid, win_err)) {
        uint32_t hook_dec = 0;
        const bool blocked = IsHookBlocked(hook_dec);
        const std::string msg = blocked
            ? ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | GuardHook拦截(" + sec::GuardDecisionToString(hook_dec) + ") (" + target_desc + ")")
            : ("session_id=" + std::to_string(session_id) +
               " | req_id=" + std::to_string(hdr.req_id) +
               " | Guard已放行，但TerminateProcess失败 (" + target_desc +
               "), GetLastError=" + std::to_string(win_err));
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, msg);
        return;
    }

    const std::string msg = "session_id=" + std::to_string(session_id) +
                            " | req_id=" + std::to_string(hdr.req_id) +
                            " | 目标进程已结束: " + target_desc;
    AppendAgentLog(msg);
    sec::SendTextPacket(client_sock, sec::CMD_PROC_KILL_RESP, hdr.req_id, sec::SEC_STATUS_OK, msg);
}

std::string GuardBlockedMessage(uint32_t session_id, uint32_t req_id,
                                const sec::GuardResponse& gresp) {
    return "session_id=" + std::to_string(session_id) +
           " | req_id=" + std::to_string(req_id) +
           " | Guard拦截(" + sec::GuardDecisionToString(gresp.decision) + "): " +
           std::string(gresp.reason);
}

void HandleScreenCaptureCommand(SOCKET client_sock, uint32_t session_id,
                                const sec::PacketHeader& hdr) {
    const std::string target = "desktop://primary";
    const std::string detail = std::string("单次截屏, 实现=") +
                               (g_agent_version >= 2 ? "DXGI" : "GDI");
    const sec::GuardResponse gresp = QueryGuard(session_id, hdr.req_id,
                                                sec::GUARD_OP_SCREEN_CAPTURE,
                                                target, detail);
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = GuardBlockedMessage(session_id, hdr.req_id, gresp);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_SCREEN_FRAME, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }

    std::vector<uint8_t> jpeg;
    uint32_t width = 0, height = 0;
    std::string error;
    const bool ok = g_agent_version >= 2
        ? sec::CaptureDesktopJpegV2(75, jpeg, width, height, error)
        : sec::CaptureDesktopJpegV1(75, jpeg, width, height, error);
    if (!ok) {
        const uint32_t last = sec::guard_bridge::LastDecision();
        const bool blocked = last != 0xFFFFFFFFu && last != sec::GUARD_DECISION_ALLOW;
        AppendAgentLog("截屏失败: " + error);
        sec::SendTextPacket(client_sock, sec::CMD_SCREEN_FRAME, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, error);
        return;
    }
    sec::ScreenFrameHeader frame{};
    frame.width = width;
    frame.height = height;
    frame.jpeg_size = static_cast<uint32_t>(jpeg.size());
    std::vector<uint8_t> payload(sizeof(frame) + jpeg.size());
    std::memcpy(payload.data(), &frame, sizeof(frame));
    if (!jpeg.empty()) std::memcpy(payload.data() + sizeof(frame), jpeg.data(), jpeg.size());
    sec::SendPacket(client_sock, sec::CMD_SCREEN_FRAME, hdr.req_id, sec::SEC_STATUS_OK,
                    payload.data(), static_cast<uint32_t>(payload.size()));
    AppendAgentLog("截屏完成: " + std::to_string(width) + "x" + std::to_string(height) +
                   ", JPEG=" + std::to_string(jpeg.size()) + "B");
}

void HandleScreenStreamCtrlCommand(SOCKET client_sock, uint32_t session_id,
                                   const sec::PacketHeader& hdr,
                                   const std::vector<uint8_t>& payload) {
    (void)session_id;
    if (payload.size() < sizeof(sec::ScreenStreamCtrlPayload)) {
        sec::SendTextPacket(client_sock, sec::CMD_SCREEN_STREAM_CTRL, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "屏幕流控制载荷长度不足");
        return;
    }
    sec::ScreenStreamCtrlPayload ctrl{};
    std::memcpy(&ctrl, payload.data(), sizeof(ctrl));
    if (ctrl.enable) {
        sec::SendTextPacket(client_sock, sec::CMD_SCREEN_STREAM_CTRL, hdr.req_id,
                            sec::SEC_STATUS_ERROR,
                            "实时屏幕流当前版本未启用；请使用 screen 单次截屏");
        return;
    }
    g_screen_streamer.Stop();
    sec::SendTextPacket(client_sock, sec::CMD_SCREEN_STREAM_CTRL, hdr.req_id,
                        sec::SEC_STATUS_OK, "屏幕流已停止");
    AppendAgentLog("屏幕流已停止 (req_id=" + std::to_string(hdr.req_id) + ")");
}

void HandleMouseEventCommand(SOCKET client_sock, uint32_t session_id,
                             const sec::PacketHeader& hdr,
                             const std::vector<uint8_t>& payload) {
    if (payload.size() < sizeof(sec::MouseEventPayload)) {
        sec::SendTextPacket(client_sock, sec::CMD_MOUSE_EVENT, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "鼠标事件载荷长度不足");
        return;
    }
    sec::MouseEventPayload mouse{};
    std::memcpy(&mouse, payload.data(), sizeof(mouse));
    const sec::GuardResponse gresp = QueryGuard(
        session_id, hdr.req_id, sec::GUARD_OP_MOUSE_INPUT, "desktop://primary",
        "远程鼠标事件 action=" + std::to_string(mouse.action));
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = GuardBlockedMessage(session_id, hdr.req_id, gresp);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_MOUSE_EVENT, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }
    std::string error;
    if (!sec::InjectMouseInput(mouse.action, mouse.norm_x, mouse.norm_y,
                               mouse.wheel_delta, error)) {
        const uint32_t last = sec::guard_bridge::LastDecision();
        const bool blocked = last != 0xFFFFFFFFu && last != sec::GUARD_DECISION_ALLOW;
        sec::SendTextPacket(client_sock, sec::CMD_MOUSE_EVENT, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, error);
        return;
    }
    sec::SendTextPacket(client_sock, sec::CMD_MOUSE_EVENT, hdr.req_id,
                        sec::SEC_STATUS_OK, "鼠标事件已执行");
}

void HandleKeylogCtrlCommand(SOCKET client_sock, uint32_t session_id,
                             const sec::PacketHeader& hdr,
                             const std::vector<uint8_t>& payload) {
    if (payload.empty()) {
        sec::SendTextPacket(client_sock, sec::CMD_KEYLOG_CTRL_RESP, hdr.req_id,
                            sec::SEC_STATUS_INVALID_PARAM, "缺少键盘记录开关");
        return;
    }
    const bool enable = payload[0] != 0;
    if (!enable) {
        AppendAgentLog("正在停止键盘记录 (req_id=" + std::to_string(hdr.req_id) + ")");
        g_keylogger.Stop();
        AppendAgentLog("键盘记录线程已停止 (req_id=" + std::to_string(hdr.req_id) + ")");
        sec::SendTextPacket(client_sock, sec::CMD_KEYLOG_CTRL_RESP, hdr.req_id,
                            sec::SEC_STATUS_OK, "键盘记录已停止");
        return;
    }
    if (g_keylogger.IsRunning()) {
        sec::SendTextPacket(client_sock, sec::CMD_KEYLOG_CTRL_RESP, hdr.req_id,
                            sec::SEC_STATUS_OK, "键盘记录已经在运行");
        return;
    }
    const sec::GuardResponse gresp = QueryGuard(
        session_id, hdr.req_id, sec::GUARD_OP_KEYLOG, "input://keyboard",
        std::string("启动键盘记录, 实现=") + (g_agent_version >= 2 ? "RawInput" : "WH_KEYBOARD_LL"));
    if (gresp.decision != sec::GUARD_DECISION_ALLOW) {
        const std::string msg = GuardBlockedMessage(session_id, hdr.req_id, gresp);
        AppendAgentLog(msg);
        sec::SendTextPacket(client_sock, sec::CMD_KEYLOG_CTRL_RESP, hdr.req_id,
                            sec::SEC_STATUS_GUARD_BLOCKED, msg);
        return;
    }
    std::string error;
    if (!g_keylogger.Start(client_sock, session_id, hdr.req_id,
                           g_agent_version >= 2, g_keylog_poll_fallback, error)) {
        const bool blocked = error.rfind("GUARD_BLOCKED|", 0) == 0;
        if (blocked) error.erase(0, std::strlen("GUARD_BLOCKED|"));
        sec::SendTextPacket(client_sock, sec::CMD_KEYLOG_CTRL_RESP, hdr.req_id,
                            blocked ? sec::SEC_STATUS_GUARD_BLOCKED : sec::SEC_STATUS_ERROR, error);
        return;
    }
    sec::SendTextPacket(client_sock, sec::CMD_KEYLOG_CTRL_RESP, hdr.req_id,
                        sec::SEC_STATUS_OK, "键盘记录已启动");
    AppendAgentLog("键盘记录已启动 (req_id=" + std::to_string(hdr.req_id) + ")");
}

void HandleClientSession(SOCKET client_sock) {
    uint32_t session_id = 0;
    std::string remote_ip = "未知";
    uint16_t remote_port  = 0;
    std::string local_ip  = g_bind_ip;
    uint16_t local_port   = g_listen_port;

    sec::GetPeerEndpoint(client_sock, remote_ip, remote_port);
    sec::GetLocalEndpoint(client_sock, local_ip, local_port);

    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        session_id = ++g_session_id;
        g_client_sock = client_sock;
        g_remote_ip   = remote_ip;
        g_remote_port = remote_port;
        g_local_ip    = local_ip;
        g_local_port  = local_port;
        g_state       = AgentState::PENDING_CONSENT;
    }
    NotifyUiRefresh();
    AppendAgentLog("收到 TCP 连接 | session_id=" + std::to_string(session_id) +
                   " | 来源=" + remote_ip + ":" + std::to_string(remote_port));

    sec::PacketHeader auth_hdr{};
    std::vector<uint8_t> auth_payload;
    sec::AuthReqPayload req_info{};
    if (!sec::RecvPacket(client_sock, auth_hdr, auth_payload) || auth_hdr.cmd != sec::CMD_AUTH_REQ) {
        AppendAgentLog("握手失败或未收到 CMD_AUTH_REQ，断开 session_id=" + std::to_string(session_id));
        goto cleanup;
    }

    if (auth_payload.size() >= sizeof(sec::AuthReqPayload)) {
        std::memcpy(&req_info, auth_payload.data(), sizeof(sec::AuthReqPayload));
    }
    req_info.operator_name[sizeof(req_info.operator_name) - 1] = '\0';
    req_info.note[sizeof(req_info.note) - 1]                   = '\0';

    // 第一步：立即回复 SEC_STATUS_PENDING（请求已送达，等待用户点击允许/拒绝）
    {
        sec::AuthRespPayload pending_resp{};
        std::snprintf(pending_resp.host_name, sizeof(pending_resp.host_name), "%s",
                      sec::GetLocalComputerNameUtf8().c_str());
        std::snprintf(pending_resp.message, sizeof(pending_resp.message),
                      "请求已送达被管理端，等待用户确认 (session_id=%u)", session_id);
        sec::SendPacket(client_sock, sec::CMD_AUTH_RESP, auth_hdr.req_id, sec::SEC_STATUS_PENDING,
                        &pending_resp, sizeof(pending_resp));
    }

    // 第二步：弹出置顶明示确认窗口，并同时监控等待期间管理端是否断开
    {
        ConsentContext ctx{};
        ctx.session_id       = session_id;
        ctx.real_remote_ip   = remote_ip;
        ctx.real_remote_port = remote_port;
        ctx.claimed_operator = req_info.operator_name;
        ctx.claimed_note     = req_info.note;
        ctx.decision_event   = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        {
            std::lock_guard<std::mutex> lk(g_session_mtx);
            g_active_consent = &ctx;
        }
        bool got_choice = false;
        if (g_test_auto_consent) {
            // 仅用于 --test-auto-consent 的隔离自动化验收；正常路径始终走明示弹窗。
            ctx.user_allowed = true;
            got_choice = true;
            AppendAgentLog("测试模式：自动允许管理请求（未走人工确认）");
        } else {
            if (g_main_hwnd) {
                PostMessageW(g_main_hwnd, WM_APP_SHOW_CONSENT, 0, reinterpret_cast<LPARAM>(&ctx));
            }
            got_choice = WaitConsentWithDisconnectMonitor(client_sock, ctx);
        }
        {
            std::lock_guard<std::mutex> lk(g_session_mtx);
            g_active_consent = nullptr;
        }
        if (ctx.decision_event) CloseHandle(ctx.decision_event);

        if (!got_choice) {
            AppendAgentLog("等待确认期间管理端断开，旧确认弹窗已作废关闭 | session_id=" + std::to_string(session_id));
            goto cleanup;
        }

        sec::AuthRespPayload final_resp{};
        std::snprintf(final_resp.host_name, sizeof(final_resp.host_name), "%s",
                      sec::GetLocalComputerNameUtf8().c_str());

        if (!ctx.user_allowed) {
            std::snprintf(final_resp.message, sizeof(final_resp.message),
                          "被管理端用户拒绝了管理请求 (session_id=%u)", session_id);
            sec::SendPacket(client_sock, sec::CMD_AUTH_RESP, auth_hdr.req_id, sec::SEC_STATUS_USER_DENIED,
                            &final_resp, sizeof(final_resp));
            AppendAgentLog("用户拒绝管理请求 | session_id=" + std::to_string(session_id));
            goto cleanup;
        }

        std::snprintf(final_resp.message, sizeof(final_resp.message),
                      "被管理端已允许连接，进入正被管理状态 (session_id=%u)", session_id);
        if (!sec::SendPacket(client_sock, sec::CMD_AUTH_RESP, auth_hdr.req_id, sec::SEC_STATUS_OK,
                             &final_resp, sizeof(final_resp))) {
            goto cleanup;
        }
    }

    // 第三步：进入“正被管理”状态，处理授权后的业务指令
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        g_state = AgentState::MANAGED;
    }
    NotifyUiRefresh();
    AppendAgentLog("进入【正被管理】状态 | session_id=" + std::to_string(session_id) +
                   " | 远程=" + remote_ip + ":" + std::to_string(remote_port) +
                   " | 本地=" + local_ip + ":" + std::to_string(local_port));
    if (sec::guard_bridge::IsHookDllLoaded()) {
        sec::guard_bridge::SetContext(session_id, 0, g_file_browser.GetRootVersion());
    } else if (g_agent_version >= 2) {
        AppendAgentLog("警告：Agent V2 启动时 GuardHookDll 尚未注入，当前仍使用协作式 Guard 查询");
    }

    {
        UploadSessionState upload_state{};
        NativeUploadState native_upload_state{};

        sec::PacketHeader hdr{};
        std::vector<uint8_t> payload;
        while (g_running.load() && sec::RecvPacket(client_sock, hdr, payload)) {
            if (sec::guard_bridge::IsHookDllLoaded()) {
                // 每次请求同步最新 session_id / req_id / root_version，兼容“先连后注入”与中途换根
                sec::guard_bridge::SetContext(session_id, hdr.req_id, g_file_browser.GetRootVersion());
            }
            if (hdr.cmd == sec::CMD_DISCONNECT) {
                AppendAgentLog("收到管理端主动断开通知 | session_id=" + std::to_string(session_id));
                break;
            }
            if (hdr.cmd == sec::CMD_HEARTBEAT) {
                sec::SendPacket(client_sock, sec::CMD_HEARTBEAT, hdr.req_id, sec::SEC_STATUS_OK);
                continue;
            }
            if (hdr.cmd == sec::CMD_FILE_UPLOAD_DATA) {
                if (g_agent_version >= 2 && sec::guard_bridge::IsHookDllLoaded()) {
                    HandleUploadCommandV2(client_sock, session_id, hdr, payload, native_upload_state);
                } else {
                    HandleUploadCommand(client_sock, session_id, hdr, payload, upload_state);
                }
                continue;
            }
            if (hdr.cmd == sec::CMD_FILE_LIST_REQ) {
                HandleFileListCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_FILE_DOWNLOAD_REQ) {
                HandleFileDownloadCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_FILE_EXEC_REQ) {
                HandleFileExecCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_PROC_LIST_REQ) {
                HandleProcListCommand(client_sock, session_id, hdr);
                continue;
            }
            if (hdr.cmd == sec::CMD_PROC_START_REQ) {
                HandleProcStartCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_PROC_KILL_REQ) {
                HandleProcKillCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_SCREEN_CAPTURE_REQ) {
                HandleScreenCaptureCommand(client_sock, session_id, hdr);
                continue;
            }
            if (hdr.cmd == sec::CMD_SCREEN_STREAM_CTRL) {
                HandleScreenStreamCtrlCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_MOUSE_EVENT) {
                HandleMouseEventCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            if (hdr.cmd == sec::CMD_KEYLOG_CTRL) {
                HandleKeylogCtrlCommand(client_sock, session_id, hdr, payload);
                continue;
            }
            sec::SendTextPacket(client_sock, hdr.cmd, hdr.req_id, sec::SEC_STATUS_INVALID_PARAM,
                                "当前版本暂未启用该指令");
        }

        g_screen_streamer.Stop();
        g_keylogger.Stop();
        upload_state.Reset();
        native_upload_state.Reset();
    }

cleanup:
    sec::guard_bridge::ClearContext();
    NotifyGuardSessionEnd(session_id);
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        sec::SafeCloseSocket(g_client_sock);
        g_state = AgentState::LISTENING;
        g_remote_ip.clear();
        g_remote_port = 0;
    }
    NotifyUiRefresh();
    AppendAgentLog("会话结束，已通知 Guard 撤销临时放行并回到监听态 | session_id=" + std::to_string(session_id));
}

void ServerAcceptWorker() {
    SOCKET listen_sock = sec::CreateListenSocket(g_listen_port, g_bind_ip);
    if (listen_sock == INVALID_SOCKET) {
        AppendAgentLog("监听失败！请检查绑定地址 " + g_bind_ip + ":" + std::to_string(g_listen_port));
        return;
    }

    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        g_listen_sock = listen_sock;
    }
    NotifyUiRefresh();
    AppendAgentLog("被管理端开始监听（隔离模式）: " + g_bind_ip + ":" + std::to_string(g_listen_port));

    while (g_running.load()) {
        SOCKET client = ::accept(listen_sock, nullptr, nullptr);
        if (client == INVALID_SOCKET) {
            if (!g_running.load()) break;
            Sleep(50);
            continue;
        }
        HandleClientSession(client);
    }

    std::lock_guard<std::mutex> lk(g_session_mtx);
    sec::SafeCloseSocket(g_listen_sock);
}

void RefreshMainWindowLabels() {
    AgentState state_copy{};
    uint32_t sid = 0;
    std::string rip, lip;
    uint16_t rport = 0, lport = 0;
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        state_copy = g_state;
        sid   = g_session_id;
        rip   = g_remote_ip;
        rport = g_remote_port;
        lip   = g_local_ip.empty() ? g_bind_ip : g_local_ip;
        lport = g_local_port == 0 ? g_listen_port : g_local_port;
    }

    std::wstring listen_text = L"实际监听地址: " + sec::Utf8ToWide(g_bind_ip) + L":" + std::to_wstring(g_listen_port) +
                               L"（默认仅绑定 127.0.0.1 隔离回环）";
    SetWindowTextW(g_listen_lbl, listen_text.c_str());

    std::wstring state_text = L"当前状态: 等待管理端连接";
    std::wstring tuple_text = L"连接四元组: 暂无活动管理会话";
    BOOL can_disconnect = FALSE;

    if (state_copy == AgentState::PENDING_CONSENT) {
        state_text = L"当前状态: 【待用户确认】正在弹窗等待授权 (session_id=" + std::to_wstring(sid) + L")";
        tuple_text = L"待确认来源: " + sec::Utf8ToWide(rip) + L":" + std::to_wstring(rport) +
                     L"  ->  本地: " + sec::Utf8ToWide(lip) + L":" + std::to_wstring(lport);
        can_disconnect = TRUE;
    } else if (state_copy == AgentState::MANAGED) {
        state_text = L"当前状态: 【正被管理】 (session_id=" + std::to_wstring(sid) + L")";
        tuple_text = L"远程管理端 IP: " + sec::Utf8ToWide(rip) +
                     L" | 管理端口: " + std::to_wstring(rport) +
                     L" | 本地 IP: " + sec::Utf8ToWide(lip) +
                     L" | 服务端口: " + std::to_wstring(lport);
        can_disconnect = TRUE;
    }

    SetWindowTextW(g_state_lbl, state_text.c_str());
    SetWindowTextW(g_tuple_lbl, tuple_text.c_str());
    if (g_root_lbl) {
        const std::wstring cur_root = g_file_browser.GetRootDisplayPath();
        const uint64_t cur_ver      = g_file_browser.GetRootVersion();
        std::wstring root_text = cur_root.empty()
            ? L"实验根目录: 未设定（请在下方输入或通过 --root 指定，未设定前拒绝目录浏览）"
            : (L"实验根目录 [root_v" + std::to_wstring(cur_ver) + L"]: " + cur_root);
        SetWindowTextW(g_root_lbl, root_text.c_str());
    }
    EnableWindow(g_disconn_btn, can_disconnect);
}

bool ApplyExperimentRootFromPath(const std::wstring& path, std::string& err_out) {
    if (!g_file_browser.SetRootDir(path, err_out)) {
        return false;
    }

    uint32_t active_sid = 0;
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        if (g_state == AgentState::MANAGED || g_state == AgentState::PENDING_CONSENT) {
            active_sid = g_session_id;
        }
    }
    const uint64_t new_ver          = g_file_browser.GetRootVersion();
    const std::string new_root_utf8 = g_file_browser.GetRootDisplayPathUtf8();
    if (active_sid != 0) {
        NotifyGuardRootChanged(active_sid, new_ver, new_root_utf8);
    }
    AppendAgentLog("已设置实验根目录 [root_v" + std::to_string(new_ver) +
                   "]（并通知撤销旧根授权与作废待决旧请求）: " + new_root_utf8);
    RefreshMainWindowLabels();
    return true;
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HFONT hFont = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));

            g_listen_lbl = CreateWindowExW(
                0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                14, 12, 620, 20, hwnd, CtrlId(IDC_AGENT_LISTEN_LBL), nullptr, nullptr);
            SendMessageW(g_listen_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_state_lbl = CreateWindowExW(
                0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                14, 38, 620, 22, hwnd, CtrlId(IDC_AGENT_STATE_LBL), nullptr, nullptr);
            SendMessageW(g_state_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_tuple_lbl = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                14, 66, 620, 26, hwnd, CtrlId(IDC_AGENT_TUPLE_LBL), nullptr, nullptr);
            SendMessageW(g_tuple_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_disconn_btn = CreateWindowExW(
                0, L"BUTTON", L"断开当前管理", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                648, 36, 152, 34, hwnd, CtrlId(IDC_AGENT_DISCONN_BTN), nullptr, nullptr);
            SendMessageW(g_disconn_btn, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_root_lbl = CreateWindowExW(
                0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_LEFT,
                14, 98, 786, 20, hwnd, CtrlId(IDC_AGENT_ROOT_LBL), nullptr, nullptr);
            SendMessageW(g_root_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_root_edit = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", g_init_root_dir.c_str(),
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                14, 122, 620, 24, hwnd, CtrlId(IDC_AGENT_ROOT_EDIT), nullptr, nullptr);
            SendMessageW(g_root_edit, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            HWND hRootBtn = CreateWindowExW(
                0, L"BUTTON", L"应用实验根目录", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                648, 121, 152, 26, hwnd, CtrlId(IDC_AGENT_ROOT_BTN), nullptr, nullptr);
            SendMessageW(hRootBtn, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_log_edit = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                14, 156, 786, 294, hwnd, CtrlId(IDC_AGENT_LOG_EDIT), nullptr, nullptr);
            SendMessageW(g_log_edit, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            if (!g_init_root_dir.empty()) {
                std::string root_err;
                if (!ApplyExperimentRootFromPath(g_init_root_dir, root_err)) {
                    AppendAgentLog("启动参数 --root 无效: " + root_err);
                }
            }
            RefreshMainWindowLabels();
            return 0;
        }
        case WM_APP_UPDATE_STATE: {
            RefreshMainWindowLabels();
            return 0;
        }
        case WM_APP_SHOW_CONSENT: {
            auto* ctx = reinterpret_cast<ConsentContext*>(lParam);
            RECT rc{};
            GetWindowRect(GetDesktopWindow(), &rc);
            const int w = 532;
            const int h = 258;
            HWND pop = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                L"SecAgentConsentClass",
                L"被管理端明示授权提醒",
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
                (rc.right - w) / 2, (rc.bottom - h) / 2, w, h,
                hwnd, nullptr, GetModuleHandleW(nullptr), ctx);
            if (pop) {
                ShowWindow(pop, SW_SHOW);
                SetForegroundWindow(pop);
            } else if (ctx && ctx->decision_event) {
                ctx->user_allowed = false;
                SetEvent(ctx->decision_event);
            }
            return 0;
        }
        case WM_APP_CLOSE_CONSENT: {
            auto* ctx = reinterpret_cast<ConsentContext*>(lParam);
            if (ctx && ctx->popup_hwnd && IsWindow(ctx->popup_hwnd)) {
                DestroyWindow(ctx->popup_hwnd);
            }
            return 0;
        }
        case WM_APP_APPEND_LOG: {
            auto* text = reinterpret_cast<std::wstring*>(lParam);
            if (text && g_log_edit) {
                int len = GetWindowTextLengthW(g_log_edit);
                SendMessageW(g_log_edit, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
                SendMessageW(g_log_edit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text->c_str()));
            }
            delete text;
            return 0;
        }
        case WM_COMMAND: {
            const int ctrl_id = LOWORD(wParam);
            if (ctrl_id == IDC_AGENT_DISCONN_BTN) {
                std::lock_guard<std::mutex> lk(g_session_mtx);
                if (g_client_sock != INVALID_SOCKET) {
                    sec::SendPacket(g_client_sock, sec::CMD_DISCONNECT, 0, sec::SEC_STATUS_OK);
                    sec::SafeCloseSocket(g_client_sock);
                    AppendAgentLog("被管理端用户主动点击【断开当前管理】");
                }
                if (g_active_consent && g_active_consent->popup_hwnd && IsWindow(g_active_consent->popup_hwnd)) {
                    g_active_consent->user_allowed = false;
                    DestroyWindow(g_active_consent->popup_hwnd);
                }
            } else if (ctrl_id == IDC_AGENT_ROOT_BTN) {
                wchar_t buf[MAX_PATH * 4]{};
                GetWindowTextW(g_root_edit, buf, static_cast<int>(std::size(buf)));
                std::string root_err;
                if (!ApplyExperimentRootFromPath(buf, root_err)) {
                    MessageBoxW(hwnd, sec::Utf8ToWide(root_err).c_str(), L"设置实验根目录失败", MB_ICONWARNING);
                }
            }
            return 0;
        }
        case WM_DESTROY: {
            g_running.store(false);
            {
                std::lock_guard<std::mutex> lk(g_session_mtx);
                sec::SafeCloseSocket(g_client_sock);
                sec::SafeCloseSocket(g_listen_sock);
            }
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ParseArgs(int argc, wchar_t** argv) {
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--v2") == 0) {
            g_agent_version = 2;
        } else if (wcscmp(argv[i], L"--test-auto-consent") == 0) {
            g_test_auto_consent = true;
        } else if (wcscmp(argv[i], L"--keylog-poll") == 0) {
            g_keylog_poll_fallback = true;
        } else if (wcscmp(argv[i], L"--bind") == 0 && i + 1 < argc) {
            g_bind_ip = sec::WideToUtf8(argv[i + 1]);
            ++i;
        } else if (wcscmp(argv[i], L"--port") == 0 && i + 1 < argc) {
            int p = _wtoi(argv[i + 1]);
            if (p > 0 && p <= 65535) {
                g_listen_port = static_cast<uint16_t>(p);
            }
            ++i;
        } else if (wcscmp(argv[i], L"--root") == 0 && i + 1 < argc) {
            g_init_root_dir = argv[i + 1];
            ++i;
        }
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
    sec::WinsockGuard wsa_guard;
    if (!wsa_guard.IsOk()) {
        MessageBoxW(nullptr, L"Winsock 初始化失败", L"错误", MB_ICONERROR);
        return 1;
    }

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        ParseArgs(argc, argv);
        LocalFree(argv);
    }

    WNDCLASSEXW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = MainWndProc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"SecAgentMainClass";
    RegisterClassExW(&wc);

    WNDCLASSEXW pop_wc{};
    pop_wc.cbSize        = sizeof(pop_wc);
    pop_wc.lpfnWndProc   = ConsentPopupProc;
    pop_wc.hInstance     = hInst;
    pop_wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    pop_wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    pop_wc.lpszClassName = L"SecAgentConsentClass";
    RegisterClassExW(&pop_wc);

    const std::wstring agent_title = (g_agent_version >= 2)
        ? L"软件安全大作业 - Agent 被管理端 (V2 原生对抗模式)"
        : L"软件安全大作业 - Agent 被管理端 (V1)";
    g_main_hwnd = CreateWindowExW(
        0, L"SecAgentMainClass", agent_title.c_str(),
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 830, 505,
        nullptr, nullptr, hInst, nullptr);

    if (!g_main_hwnd) return 1;
    ShowWindow(g_main_hwnd, nCmdShow);
    UpdateWindow(g_main_hwnd);

    std::thread net_thread(ServerAcceptWorker);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_running.store(false);
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        sec::SafeCloseSocket(g_client_sock);
        sec::SafeCloseSocket(g_listen_sock);
    }
    if (net_thread.joinable()) {
        net_thread.join();
    }
    return 0;
}
