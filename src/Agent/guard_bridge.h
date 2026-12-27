#pragma once

#include <cstdint>
#include <string>

namespace sec {
namespace guard_bridge {

// GuardHookDll.dll 只有在被 Guard.exe 注入后才存在于当前进程。
bool IsHookDllLoaded();

// 设置当前线程所属的管理会话；它不会自动传播到新线程。
void SetContext(uint32_t session_id, uint32_t req_id, uint64_t root_version);
void SetRequestId(uint32_t req_id);
void ClearContext();

// GuardHook 回调调用 Guard 时，跳过自身产生的日志/管道 API 重入。
class ScopedBypass {
public:
    ScopedBypass();
    ~ScopedBypass();
    ScopedBypass(const ScopedBypass&) = delete;
    ScopedBypass& operator=(const ScopedBypass&) = delete;
private:
    void* previous_ = nullptr;
    bool active_ = false;
};

// 当前线程最近一次 Guard 裁决；没有经过 Hook 时返回 0xFFFFFFFF。
uint32_t LastDecision();

} // namespace guard_bridge
} // namespace sec
