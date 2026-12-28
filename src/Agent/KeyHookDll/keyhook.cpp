#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

namespace {

using KeyCallback = void (WINAPI *)(DWORD vk, DWORD scan, DWORD flags);
HINSTANCE g_instance = nullptr;
KeyCallback g_callback = nullptr;

LRESULT CALLBACK HookProc(int code, WPARAM wparam, LPARAM lparam) {
    if (code == HC_ACTION && g_callback &&
        (wparam == WM_KEYDOWN || wparam == WM_SYSKEYDOWN)) {
        const auto* key = reinterpret_cast<const KBDLLHOOKSTRUCT*>(lparam);
        g_callback(key->vkCode, key->scanCode, key->flags);
    }
    return CallNextHookEx(nullptr, code, wparam, lparam);
}

} // namespace

extern "C" __declspec(dllexport) HHOOK WINAPI SecKeyHookInstall(KeyCallback callback) {
    g_callback = callback;
    // low-level hook 在安装线程上下文中执行，但 hook 过程必须位于模块中，
    // 这样 user32 才能合法地建立线程级输入回调，而不是把 EXE 当作全局 DLL。
    return SetWindowsHookExW(WH_KEYBOARD_LL, HookProc, g_instance, 0);
}

extern "C" __declspec(dllexport) void WINAPI SecKeyHookUninstall(HHOOK hook) {
    if (hook) UnhookWindowsHookEx(hook);
    g_callback = nullptr;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_instance = instance;
        DisableThreadLibraryCalls(instance);
    }
    return TRUE;
}
