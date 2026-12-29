# -*- coding: utf-8 -*-
"""
自动化无干扰抓取三端最新版本高清运行效果截图，并验证 V1(GDI) 与 V2(DXGI) 远控单次截屏画面。
"""

import ctypes
import ctypes.wintypes as wt
import shutil
import subprocess
import sys
import time
from pathlib import Path

from PIL import Image, ImageStat

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin" / "x64"
OUT_DIR = ROOT / "build" / "validation" / "screenshots-20261229"

user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    user32.SetProcessDPIAware()

WM_COMMAND = 0x0111
WM_SETTEXT = 0x000C
BN_CLICKED = 0
PW_RENDERFULLCONTENT = 0x00000002

user32.FindWindowW.argtypes = [wt.LPCWSTR, wt.LPCWSTR]
user32.FindWindowW.restype = wt.HWND
user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
user32.GetDlgItem.restype = wt.HWND
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostMessageW.restype = wt.BOOL
user32.GetWindowRect.argtypes = [wt.HWND, ctypes.POINTER(wt.RECT)]
user32.GetWindowRect.restype = wt.BOOL
user32.PrintWindow.argtypes = [wt.HWND, wt.HDC, wt.UINT]
user32.PrintWindow.restype = wt.BOOL
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL
user32.SetWindowTextW.argtypes = [wt.HWND, wt.LPCWSTR]
user32.SetWindowTextW.restype = wt.BOOL


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD),
        ("biWidth", wt.LONG),
        ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD),
        ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", wt.LONG),
        ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD),
        ("biClrImportant", wt.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]


def find_window_by_class(class_name: str, pid: int | None = None, timeout: float = 8.0) -> int:
    deadline = time.time() + timeout
    WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    class_buf = ctypes.create_unicode_buffer(256)

    while time.time() < deadline:
        found_hwnd = 0

        def enum_cb(hwnd, _lparam):
            nonlocal found_hwnd
            if not user32.IsWindowVisible(hwnd):
                return True
            user32.GetClassNameW(hwnd, class_buf, 256)
            if class_buf.value != class_name:
                return True
            if pid is not None:
                wpid = wt.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
                if wpid.value != pid:
                    return True
            found_hwnd = hwnd
            return False

        user32.EnumWindows(WNDENUMPROC(enum_cb), 0)
        if found_hwnd:
            return found_hwnd
        time.sleep(0.15)
    return 0


def click_dlg_button(parent_hwnd: int, ctrl_id: int):
    btn = user32.GetDlgItem(parent_hwnd, ctrl_id)
    wparam = (BN_CLICKED << 16) | (ctrl_id & 0xFFFF)
    user32.PostMessageW(parent_hwnd, WM_COMMAND, wparam, btn)


def set_dlg_edit_text(parent_hwnd: int, ctrl_id: int, text: str):
    edit = user32.GetDlgItem(parent_hwnd, ctrl_id)
    user32.SetWindowTextW(edit, text)


def capture_hwnd_png(hwnd: int, out_path: Path) -> tuple[int, int]:
    rect = wt.RECT()
    user32.GetWindowRect(hwnd, ctypes.byref(rect))
    w = max(1, rect.right - rect.left)
    h = max(1, rect.bottom - rect.top)

    hdc_win = user32.GetWindowDC(hwnd)
    hdc_mem = gdi32.CreateCompatibleDC(hdc_win)
    hbmp = gdi32.CreateCompatibleBitmap(hdc_win, w, h)
    old = gdi32.SelectObject(hdc_mem, hbmp)

    ok = user32.PrintWindow(hwnd, hdc_mem, PW_RENDERFULLCONTENT)
    if not ok:
        user32.PrintWindow(hwnd, hdc_mem, 0)

    bmi = BITMAPINFO()
    bmi.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.bmiHeader.biWidth = w
    bmi.bmiHeader.biHeight = -h
    bmi.bmiHeader.biPlanes = 1
    bmi.bmiHeader.biBitCount = 32
    bmi.bmiHeader.biCompression = 0  # BI_RGB

    buf = ctypes.create_string_buffer(w * h * 4)
    gdi32.GetDIBits(hdc_mem, hbmp, 0, h, buf, ctypes.byref(bmi), 0)

    gdi32.SelectObject(hdc_mem, old)
    gdi32.DeleteObject(hbmp)
    gdi32.DeleteDC(hdc_mem)
    user32.ReleaseDC(hwnd, hdc_win)

    img = Image.frombuffer("RGBA", (w, h), buf, "raw", "BGRA", 0, 1).convert("RGB")
    img.save(str(out_path), "PNG")
    return w, h


def kill_quiet(proc):
    if proc and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def run_controller_cli(port: int, cmds: list[str], cwd: Path) -> str:
    p = subprocess.Popen(
        [str(BIN_DIR / "Controller.exe"), "--ip", "127.0.0.1", "--port", str(port)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=str(cwd),
    )
    script = "\n".join(cmds + ["disconnect"]) + "\n"
    out, _ = p.communicate(script.encode("utf-8"), timeout=25)
    return out.decode("utf-8", errors="replace")


def check_image_non_black(path: Path) -> tuple[bool, float, tuple[int, int]]:
    if not path.exists():
        return False, 0.0, (0, 0)
    with Image.open(path) as im:
        rgb = im.convert("RGB")
        stat = ImageStat.Stat(rgb)
        mean_luma = sum(stat.mean) / 3.0
        return mean_luma > 3.0, mean_luma, rgb.size


def main():
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    exp_root = OUT_DIR / "exp_root"
    (exp_root / "空目录").mkdir(parents=True, exist_ok=True)
    (exp_root / "子目录").mkdir(parents=True, exist_ok=True)
    (exp_root / "课程 说明.txt").write_bytes(b"hello")
    (exp_root / "零字节.txt").write_bytes(b"")
    (exp_root / "子目录" / "标记.bin").write_bytes(b"ABC")

    # ------------------------------------------------------------------
    # 第一部分：三端 GUI 真实交互截图（Agent 弹窗/四元组、Guard 弹窗/日志、ControllerGui 双视图）
    # ------------------------------------------------------------------
    agent = guard = ctrl_gui = None
    try:
        agent = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "9527", "--root", str(exp_root)],
            cwd=str(OUT_DIR),
        )
        time.sleep(0.8)
        guard = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--inject", str(agent.pid), "--hook-mode", "v1"],
            cwd=str(OUT_DIR),
        )
        time.sleep(1.0)
        ctrl_gui = subprocess.Popen([str(BIN_DIR / "ControllerGui.exe")], cwd=str(OUT_DIR))
        time.sleep(0.8)

        hwnd_agent = find_window_by_class("SecAgentMainClass", agent.pid)
        hwnd_guard = find_window_by_class("SecGuardMainClass", guard.pid)
        hwnd_gui = find_window_by_class("SecControllerGuiClass", ctrl_gui.pid)
        assert hwnd_agent and hwnd_guard and hwnd_gui, "三端主窗口未全部找到"

        # 默认端口已是 9527，直接点击“发起连接”
        time.sleep(0.2)
        click_dlg_button(hwnd_gui, 5005)

        # 1. 截取 Agent 明示授权确认弹窗
        hwnd_consent = find_window_by_class("SecAgentConsentClass", agent.pid, timeout=6.0)
        assert hwnd_consent, "未弹出 Agent 明示确认窗口"
        time.sleep(0.3)
        w, h = capture_hwnd_png(hwnd_consent, OUT_DIR / "01_agent_consent_popup.png")
        print(f"[OK] 01_agent_consent_popup.png ({w}x{h})")

        # 点击 Agent 弹窗“允许”
        click_dlg_button(hwnd_consent, 4003)
        time.sleep(0.8)

        # 2. 截取 Agent 常驻【正被管理】与四元组主窗口
        w, h = capture_hwnd_png(hwnd_agent, OUT_DIR / "02_agent_managed_state.png")
        print(f"[OK] 02_agent_managed_state.png ({w}x{h})")

        # 在 ControllerGui 点击“浏览目录”触发 GuardHookDll 弹窗
        click_dlg_button(hwnd_gui, 5012)
        hwnd_gpop = find_window_by_class("SecGuardPopupClass", guard.pid, timeout=6.0)
        assert hwnd_gpop, "未弹出 Guard 拦截裁决窗口"
        time.sleep(0.3)

        # 3. 截取 Guard 拦截裁决弹窗
        w, h = capture_hwnd_png(hwnd_gpop, OUT_DIR / "03_guard_decision_popup.png")
        print(f"[OK] 03_guard_decision_popup.png ({w}x{h})")

        # 点击 Guard 弹窗“允许”
        click_dlg_button(hwnd_gpop, 2004)
        time.sleep(0.8)

        # 4. 截取最新版 ControllerGui 文件管理视图
        w, h = capture_hwnd_png(hwnd_gui, OUT_DIR / "04_controller_gui_files.png")
        print(f"[OK] 04_controller_gui_files.png ({w}x{h})")

        # 切换到“进程控制”标签页并刷新进程列表
        click_dlg_button(hwnd_gui, 5009)
        time.sleep(0.3)
        click_dlg_button(hwnd_gui, 5030)
        hwnd_gpop2 = find_window_by_class("SecGuardPopupClass", guard.pid, timeout=6.0)
        assert hwnd_gpop2, "刷新进程列表未弹出 Guard 裁决窗口"
        time.sleep(0.2)
        click_dlg_button(hwnd_gpop2, 2004)
        time.sleep(1.0)

        # 5. 截取最新版 ControllerGui 进程控制视图
        w, h = capture_hwnd_png(hwnd_gui, OUT_DIR / "05_controller_gui_procs.png")
        print(f"[OK] 05_controller_gui_procs.png ({w}x{h})")

        # 6. 截取 Guard 主窗口与实时审计日志
        w, h = capture_hwnd_png(hwnd_guard, OUT_DIR / "06_guard_main_audit.png")
        print(f"[OK] 06_guard_main_audit.png ({w}x{h})")

    finally:
        kill_quiet(ctrl_gui)
        kill_quiet(agent)
        kill_quiet(guard)
        time.sleep(0.5)

    # ------------------------------------------------------------------
    # 第二部分：验证远控单次截屏 V1 (GDI) 与 V2 (DXGI) 真实桌面画面
    # ------------------------------------------------------------------
    v1_jpg = OUT_DIR / "07_remote_screen_v1_gdi.jpg"
    agent1 = guard1 = None
    try:
        agent1 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "19802", "--root", str(exp_root), "--test-auto-consent"],
            cwd=str(OUT_DIR),
        )
        time.sleep(0.7)
        guard1 = subprocess.Popen([str(BIN_DIR / "Guard.exe"), "--auto-allow"], cwd=str(OUT_DIR))
        time.sleep(0.7)
        out1 = run_controller_cli(19802, [f'screen "{v1_jpg}"'], OUT_DIR)
        ok1, luma1, size1 = check_image_non_black(v1_jpg)
        print(f"[{'OK' if ok1 else 'WARN'}] 07_remote_screen_v1_gdi.jpg size={size1} mean_luma={luma1:.1f}")
        if not ok1:
            print("V1 screen output:", out1)
    finally:
        kill_quiet(agent1)
        kill_quiet(guard1)
        time.sleep(0.4)

    v2_jpg = OUT_DIR / "08_remote_screen_v2_dxgi.jpg"
    agent2 = guard2 = None
    try:
        agent2 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--v2", "--port", "19803", "--root", str(exp_root), "--test-auto-consent"],
            cwd=str(OUT_DIR),
        )
        time.sleep(0.7)
        guard2 = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-allow", "--inject", str(agent2.pid), "--hook-mode", "v2"],
            cwd=str(OUT_DIR),
        )
        time.sleep(1.0)
        out2 = run_controller_cli(19803, [f'screen "{v2_jpg}"'], OUT_DIR)
        ok2, luma2, size2 = check_image_non_black(v2_jpg)
        print(f"[{'OK' if ok2 else 'WARN'}] 08_remote_screen_v2_dxgi.jpg size={size2} mean_luma={luma2:.1f}")
        if not ok2:
            print("V2 screen output:", out2)
    finally:
        kill_quiet(agent2)
        kill_quiet(guard2)
        time.sleep(0.3)

    return 0


if __name__ == "__main__":
    sys.exit(main())
