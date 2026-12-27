#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>

namespace guard_hook {
bool Install(uint32_t mode);
void Uninstall();
void SetContext(uint32_t session_id, uint32_t req_id, uint64_t root_version);
void SetRequestId(uint32_t req_id);
void ClearContext();
void SetBypass(int bypass);
uint32_t GetLastDecision();
}

extern "C" __declspec(dllexport) BOOL WINAPI SecGuardInstall(uint32_t mode) {
    return guard_hook::Install(mode) ? TRUE : FALSE;
}

extern "C" __declspec(dllexport) void WINAPI SecGuardUninstall() {
    guard_hook::Uninstall();
}

extern "C" __declspec(dllexport) void WINAPI SecGuardSetContext(uint32_t session_id,
                                                                  uint32_t req_id,
                                                                  uint64_t root_version) {
    guard_hook::SetContext(session_id, req_id, root_version);
}

extern "C" __declspec(dllexport) void WINAPI SecGuardSetRequestId(uint32_t req_id) {
    guard_hook::SetRequestId(req_id);
}

extern "C" __declspec(dllexport) void WINAPI SecGuardClearContext() {
    guard_hook::ClearContext();
}

extern "C" __declspec(dllexport) void WINAPI SecGuardSetBypass(int bypass) {
    guard_hook::SetBypass(bypass);
}

extern "C" __declspec(dllexport) uint32_t WINAPI SecGuardGetLastDecision() {
    return guard_hook::GetLastDecision();
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        // 不在加载器锁内创建 Thread、安装 Hook 或做管道 I/O。
    }
    return TRUE;
}
