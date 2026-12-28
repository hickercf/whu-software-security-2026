#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <utility>

#include "pipe_protocol.h"
#include "str_utils.h"
#include "injector.h"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

namespace {

constexpr UINT WM_APP_SHOW_DECISION = WM_APP + 101;
constexpr UINT WM_APP_APPEND_LOG    = WM_APP + 102;
constexpr UINT WM_APP_UPDATE_RULES  = WM_APP + 103;
constexpr UINT WM_APP_CANCEL_PROMPT = WM_APP + 104;

constexpr INT_PTR IDC_GUARD_LOG_EDIT   = 1001;
constexpr INT_PTR IDC_GUARD_STATUS_LBL = 1002;
constexpr INT_PTR IDC_GUARD_CLEAR_BTN  = 1003;

constexpr INT_PTR IDC_POP_INFO_LBL     = 2001;
constexpr INT_PTR IDC_POP_TIMER_LBL    = 2002;
constexpr INT_PTR IDC_POP_REMEMBER_CHK = 2003;
constexpr INT_PTR IDC_POP_ALLOW_BTN    = 2004;
constexpr INT_PTR IDC_POP_DENY_BTN     = 2005;
constexpr UINT_PTR TIMER_ID_COUNTDOWN = 1;

inline HMENU CtrlId(INT_PTR id) {
    return reinterpret_cast<HMENU>(id);
}

// 临时放行键：(pid, session_id, op_type, root_version)，严格绑定当前进程 + 当前会话 + 操作类别 + 实验根版本
using AllowRuleKey  = std::tuple<uint32_t, uint32_t, uint32_t, uint64_t>;
using ProcSessKey   = std::pair<uint32_t, uint32_t>;

struct PendingPromptContext {
    sec::GuardRequest req{};
    HANDLE            done_event = nullptr;
    uint32_t          decision = sec::GUARD_DECISION_TIMEOUT_DENIED;
    bool              remember_session = false;
    int               seconds_left = 30;
    HWND              popup_hwnd = nullptr;
};

HWND                               g_main_hwnd   = nullptr;
HWND                               g_status_lbl  = nullptr;
HWND                               g_log_edit    = nullptr;
std::atomic<bool>                  g_running{true};
int                                g_timeout_sec = 30;
int                                g_test_auto_decision = -1; // -1=人工弹窗；用于隔离自动化验收
uint32_t                           g_startup_inject_pid = 0;
uint32_t                           g_inject_mode = 2;
bool                               g_auto_inject = false;

std::mutex                         g_state_mtx;
std::set<AllowRuleKey>             g_temp_allow_rules;
std::map<ProcSessKey, uint64_t>    g_latest_root_ver;
PendingPromptContext*              g_active_prompt = nullptr;
std::mutex                         g_log_file_mtx;

// 串行化裁决弹窗，确保同一时刻只有一个置顶裁决窗
std::mutex                         g_prompt_mtx;

void PostLogLine(const std::string& line) {
    const std::string full = "[" + sec::CurrentTimestamp() + "] " + line;
    {
        std::lock_guard<std::mutex> lk(g_log_file_mtx);
        std::ofstream ofs("guard_audit.log", std::ios::app | std::ios::binary);
        if (ofs) {
            ofs << full << "\r\n";
        }
    }
    if (g_main_hwnd) {
        auto* copy = new std::wstring(sec::Utf8ToWide(full + "\r\n"));
        if (!PostMessageW(g_main_hwnd, WM_APP_APPEND_LOG, 0, reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    }
}

void UpdateRulesLabelAsync() {
    if (g_main_hwnd) {
        PostMessageW(g_main_hwnd, WM_APP_UPDATE_RULES, 0, 0);
    }
}

LRESULT CALLBACK DecisionPopupProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* ctx = reinterpret_cast<PendingPromptContext*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            ctx = reinterpret_cast<PendingPromptContext*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(ctx));
            ctx->popup_hwnd = hwnd;

            HFONT hFont = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
            std::string info =
                "【防护拦截告警】检测到被管理端敏感操作，请裁决：\r\n\r\n"
                "进程 PID: " + std::to_string(ctx->req.pid) +
                "  |  线程 TID: " + std::to_string(ctx->req.tid) + "\r\n" +
                "会话 ID: " + std::to_string(ctx->req.session_id) +
                "  |  请求 req_id: " + std::to_string(ctx->req.req_id) +
                "  |  root_ver: " + std::to_string(ctx->req.root_version) + "\r\n" +
                "操作类型: " + sec::GuardOpToString(ctx->req.op_type) + "\r\n" +
                "目标对象: " + std::string(ctx->req.target_path) + "\r\n" +
                "附加详情: " + std::string(ctx->req.detail);

            HWND hInfo = CreateWindowExW(
                0, L"STATIC", sec::Utf8ToWide(info).c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                16, 14, 488, 130, hwnd, CtrlId(IDC_POP_INFO_LBL), nullptr, nullptr);
            SendMessageW(hInfo, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            std::wstring timer_text = L"超时倒计时: " + std::to_wstring(ctx->seconds_left) + L" 秒（超时自动拒绝）";
            HWND hTimer = CreateWindowExW(
                0, L"STATIC", timer_text.c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                16, 150, 488, 22, hwnd, CtrlId(IDC_POP_TIMER_LBL), nullptr, nullptr);
            SendMessageW(hTimer, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            std::string chk_label = std::string("记住本次同类操作（仅限当前 PID + 本次会话 + ") +
                                    sec::GuardOpToString(ctx->req.op_type) + "）";
            HWND hChk = CreateWindowExW(
                0, L"BUTTON", sec::Utf8ToWide(chk_label).c_str(),
                WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
                16, 180, 488, 24, hwnd, CtrlId(IDC_POP_REMEMBER_CHK), nullptr, nullptr);
            SendMessageW(hChk, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            HWND hAllow = CreateWindowExW(
                0, L"BUTTON", L"允许 (Allow)",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                130, 218, 115, 32, hwnd, CtrlId(IDC_POP_ALLOW_BTN), nullptr, nullptr);
            SendMessageW(hAllow, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            HWND hDeny = CreateWindowExW(
                0, L"BUTTON", L"拒绝 (Deny)",
                WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                275, 218, 115, 32, hwnd, CtrlId(IDC_POP_DENY_BTN), nullptr, nullptr);
            SendMessageW(hDeny, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            SetTimer(hwnd, TIMER_ID_COUNTDOWN, 1000, nullptr);
            return 0;
        }
        case WM_TIMER: {
            if (wParam == TIMER_ID_COUNTDOWN && ctx) {
                --ctx->seconds_left;
                if (ctx->seconds_left <= 0) {
                    KillTimer(hwnd, TIMER_ID_COUNTDOWN);
                    ctx->decision = sec::GUARD_DECISION_TIMEOUT_DENIED;
                    ctx->remember_session = false;
                    DestroyWindow(hwnd);
                } else {
                    std::wstring timer_text = L"超时倒计时: " + std::to_wstring(ctx->seconds_left) + L" 秒（超时自动拒绝）";
                    SetDlgItemTextW(hwnd, IDC_POP_TIMER_LBL, timer_text.c_str());
                }
            }
            return 0;
        }
        case WM_COMMAND: {
            if (!ctx) break;
            const int id = LOWORD(wParam);
            if (id == IDC_POP_ALLOW_BTN) {
                KillTimer(hwnd, TIMER_ID_COUNTDOWN);
                ctx->decision = sec::GUARD_DECISION_ALLOW;
                ctx->remember_session = (IsDlgButtonChecked(hwnd, IDC_POP_REMEMBER_CHK) == BST_CHECKED);
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDC_POP_DENY_BTN) {
                KillTimer(hwnd, TIMER_ID_COUNTDOWN);
                ctx->decision = sec::GUARD_DECISION_USER_DENIED;
                ctx->remember_session = false;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE: {
            if (ctx) {
                KillTimer(hwnd, TIMER_ID_COUNTDOWN);
                ctx->decision = sec::GUARD_DECISION_USER_DENIED;
                ctx->remember_session = false;
            }
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_DESTROY: {
            {
                std::lock_guard<std::mutex> lk(g_state_mtx);
                if (g_active_prompt == ctx) {
                    g_active_prompt = nullptr;
                }
            }
            if (ctx) {
                ctx->popup_hwnd = nullptr;
                if (ctx->done_event) {
                    SetEvent(ctx->done_event);
                }
            }
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ShowDecisionPopupOnUiThread(PendingPromptContext* ctx) {
    RECT rc{};
    GetWindowRect(GetDesktopWindow(), &rc);
    const int w = 532;
    const int h = 298;
    const int x = (rc.right - w) / 2;
    const int y = (rc.bottom - h) / 2;

    HWND pop = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        L"SecGuardPopupClass",
        L"Guard 防护拦截提示",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
        x, y, w, h,
        g_main_hwnd, nullptr, GetModuleHandleW(nullptr), ctx);
    if (!pop) {
        {
            std::lock_guard<std::mutex> lk(g_state_mtx);
            if (g_active_prompt == ctx) {
                g_active_prompt = nullptr;
            }
        }
        ctx->decision = sec::GUARD_DECISION_UNAVAILABLE;
        SetEvent(ctx->done_event);
        return;
    }
    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        g_active_prompt = ctx;
    }
    ShowWindow(pop, SW_SHOW);
    SetForegroundWindow(pop);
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

bool IsRootScopedOp(uint32_t op_type) {
    return op_type == sec::GUARD_OP_FILE_LIST ||
           op_type == sec::GUARD_OP_FILE_READ ||
           op_type == sec::GUARD_OP_FILE_EXEC;
}

sec::GuardResponse HandleGuardRequest(const sec::GuardRequest& req) {
    sec::GuardResponse resp{};
    resp.magic        = sec::GUARD_PIPE_MAGIC;
    resp.session_id   = req.session_id;
    resp.req_id       = req.req_id;
    resp.root_version = req.root_version;

    const ProcSessKey ps_key{req.pid, req.session_id};

    if (req.op_type == sec::GUARD_OP_SESSION_END || req.op_type == sec::GUARD_OP_ROOT_CHANGED) {
        const bool is_root_change = (req.op_type == sec::GUARD_OP_ROOT_CHANGED);
        size_t removed = 0;
        PendingPromptContext* prompt_to_cancel = nullptr;
        {
            std::lock_guard<std::mutex> lk(g_state_mtx);
            for (auto it = g_temp_allow_rules.begin(); it != g_temp_allow_rules.end();) {
                if (std::get<0>(*it) == req.pid && std::get<1>(*it) == req.session_id) {
                    it = g_temp_allow_rules.erase(it);
                    ++removed;
                } else {
                    ++it;
                }
            }
            if (is_root_change) {
                auto& ver_ref = g_latest_root_ver[ps_key];
                if (req.root_version > ver_ref) {
                    ver_ref = req.root_version;
                }
                if (g_active_prompt &&
                    g_active_prompt->req.pid == req.pid &&
                    g_active_prompt->req.session_id == req.session_id &&
                    IsRootScopedOp(g_active_prompt->req.op_type) &&
                    g_active_prompt->req.root_version < req.root_version) {
                    prompt_to_cancel = g_active_prompt;
                }
            } else {
                g_latest_root_ver.erase(ps_key);
                if (g_active_prompt &&
                    g_active_prompt->req.pid == req.pid &&
                    g_active_prompt->req.session_id == req.session_id) {
                    prompt_to_cancel = g_active_prompt;
                }
            }
        }
        if (prompt_to_cancel && g_main_hwnd) {
            PostMessageW(g_main_hwnd, WM_APP_CANCEL_PROMPT,
                         static_cast<WPARAM>(is_root_change ? sec::GUARD_DECISION_STALE_ROOT
                                                            : sec::GUARD_DECISION_USER_DENIED),
                         reinterpret_cast<LPARAM>(prompt_to_cancel));
        }
        UpdateRulesLabelAsync();
        resp.decision = sec::GUARD_DECISION_ALLOW;
        std::snprintf(resp.reason, sizeof(resp.reason),
                      is_root_change ? "实验根目录变更，已撤销旧根临时授权 (%zu 条)"
                                     : "已撤销该会话临时放行规则 (%zu 条)",
                      removed);
        PostLogLine(std::string(is_root_change ? "ROOT_CHANGED" : "SESSION_END") +
                    " | pid=" + std::to_string(req.pid) +
                    " | session_id=" + std::to_string(req.session_id) +
                    " | root_ver=" + std::to_string(req.root_version) +
                    " | removed_rules=" + std::to_string(removed) +
                    (is_root_change ? (" | new_root=" + std::string(req.target_path)) : ""));
        return resp;
    }

    const uint64_t rule_root_ver = IsRootScopedOp(req.op_type) ? req.root_version : 0ULL;
    const AllowRuleKey rule_key{req.pid, req.session_id, req.op_type, rule_root_ver};
    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        if (IsRootScopedOp(req.op_type)) {
            auto it_ver = g_latest_root_ver.find(ps_key);
            if (it_ver != g_latest_root_ver.end() && it_ver->second > req.root_version) {
                resp.decision = sec::GUARD_DECISION_STALE_ROOT;
                std::snprintf(resp.reason, sizeof(resp.reason), "实验根目录已变更，旧请求已失效");
                PostLogLine("DENY(STALE_ROOT) | session_id=" + std::to_string(req.session_id) +
                            " | req_id=" + std::to_string(req.req_id) +
                            " | pid=" + std::to_string(req.pid) +
                            " | req_root_ver=" + std::to_string(req.root_version) +
                            " | latest_root_ver=" + std::to_string(it_ver->second));
                return resp;
            }
        }
        if (g_temp_allow_rules.find(rule_key) != g_temp_allow_rules.end()) {
            resp.decision   = sec::GUARD_DECISION_ALLOW;
            resp.cached_hit = 1;
            std::snprintf(resp.reason, sizeof(resp.reason), "命中本次会话同类操作临时放行规则");
            PostLogLine("ALLOW(CACHED) | session_id=" + std::to_string(req.session_id) +
                        " | req_id=" + std::to_string(req.req_id) +
                        " | pid=" + std::to_string(req.pid) +
                        " | root_ver=" + std::to_string(rule_root_ver) +
                        " | op=" + sec::GuardOpToString(req.op_type) +
                        " | target=" + std::string(req.target_path));
            return resp;
        }
    }

    // 未命中临时规则，串行化弹出人工裁决窗口
    std::lock_guard<std::mutex> prompt_lk(g_prompt_mtx);
    if (g_test_auto_decision >= 0) {
        resp.decision   = static_cast<uint32_t>(g_test_auto_decision);
        resp.cached_hit = 0;
        std::snprintf(resp.reason, sizeof(resp.reason), "%s（测试自动裁决）",
                      sec::GuardDecisionToString(resp.decision));
        PostLogLine(std::string(resp.decision == sec::GUARD_DECISION_ALLOW ? "ALLOW" : "DENY") +
                    "(AUTO-TEST) | session_id=" + std::to_string(req.session_id) +
                    " | req_id=" + std::to_string(req.req_id) +
                    " | pid=" + std::to_string(req.pid) +
                    " | root_ver=" + std::to_string(req.root_version) +
                    " | op=" + sec::GuardOpToString(req.op_type) +
                    " | decision=" + sec::GuardDecisionToString(resp.decision) +
                    " | target=" + std::string(req.target_path));
        return resp;
    }
    PendingPromptContext ctx{};
    ctx.req          = req;
    ctx.seconds_left = g_timeout_sec;
    ctx.done_event   = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    if (!ctx.done_event || !g_main_hwnd ||
        !PostMessageW(g_main_hwnd, WM_APP_SHOW_DECISION, 0, reinterpret_cast<LPARAM>(&ctx))) {
        if (ctx.done_event) CloseHandle(ctx.done_event);
        resp.decision = sec::GUARD_DECISION_UNAVAILABLE;
        std::snprintf(resp.reason, sizeof(resp.reason), "Guard 界面不可用，安全失败拒绝");
        return resp;
    }

    WaitForSingleObject(ctx.done_event, INFINITE);
    CloseHandle(ctx.done_event);

    // 裁决完成后的二次核验：若等待人工选择期间实验根已切换，则强制判定旧请求失效且绝不写入临时放行
    bool became_stale = false;
    {
        std::lock_guard<std::mutex> lk(g_state_mtx);
        if (IsRootScopedOp(req.op_type)) {
            auto it_ver = g_latest_root_ver.find(ps_key);
            if (it_ver != g_latest_root_ver.end() && it_ver->second > req.root_version) {
                became_stale = true;
            }
        }
        if (became_stale) {
            ctx.decision         = sec::GUARD_DECISION_STALE_ROOT;
            ctx.remember_session = false;
        } else if (ctx.decision == sec::GUARD_DECISION_ALLOW && ctx.remember_session) {
            g_temp_allow_rules.insert(rule_key);
        }
    }

    resp.decision   = ctx.decision;
    resp.cached_hit = 0;

    if (ctx.decision == sec::GUARD_DECISION_ALLOW && ctx.remember_session) {
        UpdateRulesLabelAsync();
        std::snprintf(resp.reason, sizeof(resp.reason), "用户允许并记住本次会话同类操作");
    } else {
        std::snprintf(resp.reason, sizeof(resp.reason), "%s", sec::GuardDecisionToString(ctx.decision));
    }

    PostLogLine(std::string(ctx.decision == sec::GUARD_DECISION_ALLOW ? "ALLOW" : "DENY") +
                " | session_id=" + std::to_string(req.session_id) +
                " | req_id=" + std::to_string(req.req_id) +
                " | pid=" + std::to_string(req.pid) +
                " | root_ver=" + std::to_string(req.root_version) +
                " | op=" + sec::GuardOpToString(req.op_type) +
                " | decision=" + sec::GuardDecisionToString(ctx.decision) +
                " | target=" + std::string(req.target_path));
    return resp;
}

void HandlePipeClient(HANDLE hPipe) {
    sec::GuardRequest req{};
    if (ReadExactPipe(hPipe, &req, sizeof(req)) && req.magic == sec::GUARD_PIPE_MAGIC) {
        req.target_path[sizeof(req.target_path) - 1] = '\0';
        req.detail[sizeof(req.detail) - 1]           = '\0';
        sec::GuardResponse resp = HandleGuardRequest(req);
        WriteExactPipe(hPipe, &resp, sizeof(resp));
        FlushFileBuffers(hPipe);
    }
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
}

void PipeServerWorker() {
    PostLogLine("Guard 命名管道服务已启动: \\\\.\\pipe\\SecGuardPipe (超时策略=" +
                std::to_string(g_timeout_sec) + "s, Fail-Closed)");

    while (g_running.load()) {
        HANDLE hPipe = CreateNamedPipeW(
            sec::GUARD_PIPE_NAME,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            sizeof(sec::GuardResponse),
            sizeof(sec::GuardRequest),
            0,
            nullptr);

        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(200);
            continue;
        }

        BOOL connected = ConnectNamedPipe(hPipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (!connected || !g_running.load()) {
            CloseHandle(hPipe);
            continue;
        }

        // 并发分发每个管道连接，确保换根/断连撤销请求不会被人工裁决弹窗阻塞
        std::thread(HandlePipeClient, hPipe).detach();
    }
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            HFONT hFont = reinterpret_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
            std::wstring status = L"防护状态: 运行中 | 管道: \\\\.\\pipe\\SecGuardPipe | 超时: " +
                                  std::to_wstring(g_timeout_sec) + L"s | 当前会话临时放行规则数: 0";
            g_status_lbl = CreateWindowExW(
                0, L"STATIC", status.c_str(),
                WS_CHILD | WS_VISIBLE | SS_LEFT,
                12, 10, 620, 22, hwnd, CtrlId(IDC_GUARD_STATUS_LBL), nullptr, nullptr);
            SendMessageW(g_status_lbl, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            HWND hClearBtn = CreateWindowExW(
                0, L"BUTTON", L"清空所有临时放行规则",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                640, 6, 170, 26, hwnd, CtrlId(IDC_GUARD_CLEAR_BTN), nullptr, nullptr);
            SendMessageW(hClearBtn, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);

            g_log_edit = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                12, 40, 798, 390, hwnd, CtrlId(IDC_GUARD_LOG_EDIT), nullptr, nullptr);
            SendMessageW(g_log_edit, WM_SETFONT, reinterpret_cast<WPARAM>(hFont), TRUE);
            return 0;
        }
        case WM_APP_SHOW_DECISION: {
            auto* ctx = reinterpret_cast<PendingPromptContext*>(lParam);
            ShowDecisionPopupOnUiThread(ctx);
            return 0;
        }
        case WM_APP_CANCEL_PROMPT: {
            auto* target_ctx = reinterpret_cast<PendingPromptContext*>(lParam);
            const uint32_t cancel_decision = static_cast<uint32_t>(wParam);
            HWND pop_to_close = nullptr;
            {
                std::lock_guard<std::mutex> lk(g_state_mtx);
                if (g_active_prompt && g_active_prompt == target_ctx &&
                    g_active_prompt->popup_hwnd && IsWindow(g_active_prompt->popup_hwnd)) {
                    g_active_prompt->decision         = cancel_decision;
                    g_active_prompt->remember_session = false;
                    pop_to_close                      = g_active_prompt->popup_hwnd;
                }
            }
            if (pop_to_close) {
                KillTimer(pop_to_close, TIMER_ID_COUNTDOWN);
                DestroyWindow(pop_to_close);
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
        case WM_APP_UPDATE_RULES: {
            size_t cnt = 0;
            {
                std::lock_guard<std::mutex> lk(g_state_mtx);
                cnt = g_temp_allow_rules.size();
            }
            std::wstring status = L"防护状态: 运行中 | 管道: \\\\.\\pipe\\SecGuardPipe | 超时: " +
                                  std::to_wstring(g_timeout_sec) + L"s | 当前会话临时放行规则数: " +
                                  std::to_wstring(cnt);
            SetWindowTextW(g_status_lbl, status.c_str());
            return 0;
        }
        case WM_COMMAND: {
            if (LOWORD(wParam) == IDC_GUARD_CLEAR_BTN) {
                {
                    std::lock_guard<std::mutex> lk(g_state_mtx);
                    g_temp_allow_rules.clear();
                }
                UpdateRulesLabelAsync();
                PostLogLine("用户手动清空了所有临时放行规则");
            }
            return 0;
        }
        case WM_DESTROY: {
            g_running.store(false);
            // 唤醒阻塞在 ConnectNamedPipe 的工作线程以优雅退出
            HANDLE hDummy = CreateFileW(sec::GUARD_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
            if (hDummy != INVALID_HANDLE_VALUE) CloseHandle(hDummy);
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ParseArgs(int argc, wchar_t** argv) {
    for (int i = 1; i < argc; ++i) {
        if (wcscmp(argv[i], L"--timeout") == 0 && i + 1 < argc) {
            int val = _wtoi(argv[i + 1]);
            if (val >= 2 && val <= 300) {
                g_timeout_sec = val;
            }
            ++i;
        } else if (wcscmp(argv[i], L"--auto-allow") == 0) {
            g_test_auto_decision = sec::GUARD_DECISION_ALLOW;
        } else if (wcscmp(argv[i], L"--auto-deny") == 0) {
            g_test_auto_decision = sec::GUARD_DECISION_USER_DENIED;
        } else if (wcscmp(argv[i], L"--inject") == 0 && i + 1 < argc) {
            g_startup_inject_pid = static_cast<uint32_t>(wcstoul(argv[i + 1], nullptr, 10));
            ++i;
        } else if (wcscmp(argv[i], L"--hook-mode") == 0 && i + 1 < argc) {
            g_inject_mode = wcscmp(argv[i + 1], L"v1") == 0 ? 1u : 2u;
            ++i;
        } else if (wcscmp(argv[i], L"--auto-inject") == 0 && i + 1 < argc) {
            g_auto_inject = true;
            g_inject_mode = wcscmp(argv[i + 1], L"v1") == 0 ? 1u : 2u;
            ++i;
        }
    }
}

void InjectionWorker() {
    if (g_startup_inject_pid != 0) {
        std::string err;
        if (sec::InjectGuardHook(g_startup_inject_pid, g_inject_mode, err)) {
            PostLogLine("HOOK_INSTALLED | pid=" + std::to_string(g_startup_inject_pid) +
                        " | mode=V" + std::to_string(g_inject_mode));
        } else {
            PostLogLine("HOOK_INSTALL_FAILED | pid=" + std::to_string(g_startup_inject_pid) +
                        " | mode=V" + std::to_string(g_inject_mode) + " | " + err);
        }
        return;
    }
    if (!g_auto_inject) return;
    uint32_t last_pid = 0;
    while (g_running.load()) {
        uint32_t pid = 0;
        std::string err;
        if (sec::FindProcessByName(L"Agent.exe", pid, err)) {
            if (pid != last_pid) {
                if (sec::InjectGuardHook(pid, g_inject_mode, err)) {
                    last_pid = pid;
                    PostLogLine("HOOK_AUTO_INSTALLED | pid=" + std::to_string(pid) +
                                " | mode=V" + std::to_string(g_inject_mode));
                } else {
                    PostLogLine("HOOK_AUTO_INSTALL_RETRY | pid=" + std::to_string(pid) + " | " + err);
                }
            }
        }
        for (int i = 0; i < 20 && g_running.load(); ++i) Sleep(100);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nCmdShow) {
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
    wc.lpszClassName = L"SecGuardMainClass";
    RegisterClassExW(&wc);

    WNDCLASSEXW pop_wc{};
    pop_wc.cbSize        = sizeof(pop_wc);
    pop_wc.lpfnWndProc   = DecisionPopupProc;
    pop_wc.hInstance     = hInst;
    pop_wc.hCursor       = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));
    pop_wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
    pop_wc.lpszClassName = L"SecGuardPopupClass";
    RegisterClassExW(&pop_wc);

    g_main_hwnd = CreateWindowExW(
        0, L"SecGuardMainClass", L"软件安全大作业 - Guard 防护/监测软件 (Stage 1)",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 836, 480,
        nullptr, nullptr, hInst, nullptr);

    if (!g_main_hwnd) return 1;
    ShowWindow(g_main_hwnd, nCmdShow);
    UpdateWindow(g_main_hwnd);

    std::thread pipe_thread(PipeServerWorker);
    std::thread inject_thread(InjectionWorker);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    g_running.store(false);
    if (inject_thread.joinable()) {
        inject_thread.join();
    }
    if (pipe_thread.joinable()) {
        pipe_thread.join();
    }
    return 0;
}
