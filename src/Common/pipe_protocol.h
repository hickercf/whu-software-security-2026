#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>

// ============================================================================
// 《软件安全》课程大作业 - Guard 命名管道同步裁决协议 (x64)
// 说明：
//   1. 用于 Agent / GuardHookDll 向防护软件 Guard.exe 同步请求行为裁决，
//      并由 Guard.exe 直接返回结构化裁决结果 (GuardDecision)。
//   2. 这样即使 Guard 异常退出或来不及写盘日志，Agent 也能准确区分：
//      用户拒绝 / 等待超时 / 防护端不可用，并与系统原生 ERROR_ACCESS_DENIED 区分。
// ============================================================================

namespace sec {

constexpr wchar_t GUARD_PIPE_NAME[] = L"\\\\.\\pipe\\SecGuardPipe";
constexpr uint32_t GUARD_PIPE_MAGIC = 0x47524431; // "GRD1"

enum GuardOpType : uint32_t {
    GUARD_OP_FILE_WRITE   = 1,   // 文件创建/写入/覆盖
    GUARD_OP_FILE_EXEC    = 2,   // 远程执行文件
    GUARD_OP_PROC_KILL    = 3,   // 结束进程
    GUARD_OP_FILE_LIST    = 4,   // 目录浏览（列出实验目录直接子项）
    GUARD_OP_FILE_READ    = 5,   // 文件下载/读取
    GUARD_OP_PROC_LIST    = 6,   // 枚举进程列表
    GUARD_OP_PROC_START   = 7,   // 启动新进程
    GUARD_OP_SESSION_END  = 100, // 会话断开通知：撤销该 (pid, session_id) 的全部临时放行
    GUARD_OP_ROOT_CHANGED = 101, // 实验根目录变更通知：撤销该 (pid, session_id) 的旧根授权
};

enum GuardDecision : uint32_t {
    GUARD_DECISION_ALLOW          = 0, // 允许放行
    GUARD_DECISION_USER_DENIED    = 1, // Guard 弹窗用户主动拒绝
    GUARD_DECISION_TIMEOUT_DENIED = 2, // Guard 弹窗无人响应超时，按安全失败拒绝
    GUARD_DECISION_UNAVAILABLE    = 3, // Guard 未启动或命名管道断开，按安全失败拒绝
    GUARD_DECISION_STALE_ROOT     = 4, // 实验根目录已变更，旧请求已失效
};

#pragma pack(push, 1)

struct GuardRequest {
    uint32_t magic;            // 必须为 GUARD_PIPE_MAGIC
    uint32_t pid;              // 发起操作的目标进程 PID
    uint32_t tid;              // 发起操作的线程 TID
    uint32_t session_id;       // Agent 会话序号，用于关联单次连接并隔离临时授权
    uint32_t req_id;           // 网络层请求序号，用于三端对齐审计
    uint32_t op_type;          // GuardOpType
    uint64_t root_version;     // 当时的实验根目录版本号（用于目录授权绑定与换根作废）
    char     target_path[260]; // 目标路径或对象标识 (UTF-8, '\0' 结尾)
    char     detail[128];      // 附加说明（如覆盖写入长度等，UTF-8）
};

struct GuardResponse {
    uint32_t magic;            // 必须为 GUARD_PIPE_MAGIC
    uint32_t session_id;       // 回显 session_id
    uint32_t req_id;           // 回显 req_id
    uint32_t decision;         // GuardDecision
    uint64_t root_version;     // 回显 root_version
    uint8_t  cached_hit;       // 1=命中本次会话临时放行规则，0=人工/超时/异常即时裁决
    char     reason[128];      // 可读裁决说明 (UTF-8, '\0' 结尾)
};

#pragma pack(pop)

inline const char* GuardDecisionToString(uint32_t decision) {
    switch (decision) {
        case GUARD_DECISION_ALLOW:          return "允许放行";
        case GUARD_DECISION_USER_DENIED:    return "Guard用户拒绝";
        case GUARD_DECISION_TIMEOUT_DENIED: return "Guard等待超时拒绝";
        case GUARD_DECISION_UNAVAILABLE:    return "Guard不可用/管道断开";
        case GUARD_DECISION_STALE_ROOT:     return "实验根目录已变更(旧请求失效)";
        default:                            return "未知裁决";
    }
}

inline const char* GuardOpToString(uint32_t op_type) {
    switch (op_type) {
        case GUARD_OP_FILE_WRITE:   return "文件写入/覆盖";
        case GUARD_OP_FILE_EXEC:    return "执行文件";
        case GUARD_OP_PROC_KILL:    return "结束进程";
        case GUARD_OP_FILE_LIST:    return "目录浏览";
        case GUARD_OP_FILE_READ:    return "文件下载/读取";
        case GUARD_OP_PROC_LIST:    return "枚举进程列表";
        case GUARD_OP_PROC_START:   return "启动新进程";
        case GUARD_OP_SESSION_END:  return "会话结束撤销授权";
        case GUARD_OP_ROOT_CHANGED: return "实验根目录变更撤销授权";
        default:                    return "未知操作";
    }
}

} // namespace sec
