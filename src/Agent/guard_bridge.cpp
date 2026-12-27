#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "guard_bridge.h"

namespace sec {
namespace guard_bridge {
namespace {

HMODULE HookModule() {
    return GetModuleHandleW(L"GuardHookDll.dll");
}

using SetContextFn = void (WINAPI *)(uint32_t, uint32_t, uint64_t);
using SetRequestFn = void (WINAPI *)(uint32_t);
using ClearContextFn = void (WINAPI *)();
using BypassFn = void (WINAPI *)(int);
using LastDecisionFn = uint32_t (WINAPI *)();

template <typename T>
T Proc(const char* name) {
    HMODULE module = HookModule();
    if (!module) return nullptr;
    return reinterpret_cast<T>(GetProcAddress(module, name));
}

} // namespace

bool IsHookDllLoaded() { return HookModule() != nullptr; }

void SetContext(uint32_t session_id, uint32_t req_id, uint64_t root_version) {
    if (auto fn = Proc<SetContextFn>("SecGuardSetContext")) fn(session_id, req_id, root_version);
}

void SetRequestId(uint32_t req_id) {
    if (auto fn = Proc<SetRequestFn>("SecGuardSetRequestId")) fn(req_id);
}

void ClearContext() {
    if (auto fn = Proc<ClearContextFn>("SecGuardClearContext")) fn();
}

ScopedBypass::ScopedBypass() {
    auto fn = Proc<BypassFn>("SecGuardSetBypass");
    if (fn) {
        fn(1);
        active_ = true;
    }
}

ScopedBypass::~ScopedBypass() {
    if (active_) {
        if (auto fn = Proc<BypassFn>("SecGuardSetBypass")) fn(0);
    }
}

uint32_t LastDecision() {
    if (auto fn = Proc<LastDecisionFn>("SecGuardGetLastDecision")) return fn();
    return 0xFFFFFFFFu;
}

} // namespace guard_bridge
} // namespace sec
