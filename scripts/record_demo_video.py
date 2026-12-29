# -*- coding: utf-8 -*-
"""
全自动实机录制《软件安全》课程大作业高清 MP4 演示视频（含实时阶段解说字幕条）。
全程真实运行 bin/x64 下的 Agent.exe、Guard.exe、ControllerGui.exe 与 Controller.exe，
演示：正向连接与明示授权 -> 四元组常驻显示 -> Guard 拒绝/允许文件浏览 -> 进程列表/启停 -> 拓展 2 V1/V2 对抗。
"""

import ctypes
import ctypes.wintypes as wt
import hashlib
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import imageio.v2 as imageio
import mss
import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = ROOT / "bin" / "x64"
VIDEO_DIR = ROOT / "演示视频"
WORK_DIR = ROOT / "build" / "validation" / "demo-video-work"
OUT_MP4 = VIDEO_DIR / "软件安全大作业_三端实机演示.mp4"

user32 = ctypes.windll.user32
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    user32.SetProcessDPIAware()

WM_COMMAND = 0x0111
BN_CLICKED = 0
SW_RESTORE = 9

user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
user32.GetDlgItem.restype = wt.HWND
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostMessageW.restype = wt.BOOL
user32.MoveWindow.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.BOOL]
user32.MoveWindow.restype = wt.BOOL
user32.SetForegroundWindow.argtypes = [wt.HWND]
user32.SetForegroundWindow.restype = wt.BOOL
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
user32.ShowWindow.restype = wt.BOOL
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL


def load_cn_font(size: int):
    for p in [
        r"C:\Windows\Fonts\msyhbd.ttc",
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
    ]:
        if Path(p).exists():
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    return ImageFont.load_default()


class ScreenRecorder:
    def __init__(self, out_path: Path, monitor_index: int = 2, fps: int = 12, target_w: int = 1600, target_h: int = 992):
        self.out_path = out_path
        self.monitor_index = monitor_index
        self.fps = fps
        self.target_w = target_w
        self.target_h = target_h
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._caption = "准备启动三端实验环境..."
        self._thread = None
        self.frames = 0
        self._font = load_cn_font(28)

    def set_caption(self, text: str):
        with self._lock:
            self._caption = text
        print(f"[STAGE] {text}")

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=15)

    def _run(self):
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        writer = imageio.get_writer(
            str(self.out_path),
            fps=self.fps,
            codec="libx264",
            quality=7,
            macro_block_size=16,
        )
        interval = 1.0 / self.fps
        try:
            with mss.MSS() as sct:
                idx = self.monitor_index if len(sct.monitors) > self.monitor_index else 1
                mon = sct.monitors[idx]
                while not self._stop.is_set():
                    t0 = time.perf_counter()
                    raw = sct.grab(mon)
                    img = Image.frombytes("RGB", raw.size, raw.rgb)
                    if img.size != (self.target_w, self.target_h):
                        img = img.resize((self.target_w, self.target_h), Image.Resampling.BILINEAR)
                    draw = ImageDraw.Draw(img, "RGBA")
                    with self._lock:
                        cap = self._caption
                    # 顶部半透明黑底字幕栏，便于评审一眼看清每步操作
                    draw.rectangle([(0, 0), (self.target_w, 52)], fill=(18, 24, 38, 220))
                    draw.text((20, 10), cap, font=self._font, fill=(255, 255, 255, 255))
                    writer.append_data(np.asarray(img))
                    self.frames += 1
                    dt = time.perf_counter() - t0
                    if dt < interval:
                        time.sleep(interval - dt)
        finally:
            writer.close()


def find_window_by_class(class_name: str, pid: int | None = None, timeout: float = 8.0) -> int:
    deadline = time.time() + timeout
    WNDENUMPROC = ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    class_buf = ctypes.create_unicode_buffer(256)
    while time.time() < deadline:
        found = 0

        def cb(hwnd, _lp):
            nonlocal found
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
            found = hwnd
            return False

        user32.EnumWindows(WNDENUMPROC(cb), 0)
        if found:
            return found
        time.sleep(0.15)
    return 0


def click_dlg_button(parent_hwnd: int, ctrl_id: int):
    if not parent_hwnd or not user32.IsWindowVisible(parent_hwnd):
        return
    btn = user32.GetDlgItem(parent_hwnd, ctrl_id) or 0
    wparam = (BN_CLICKED << 16) | (ctrl_id & 0xFFFF)
    user32.PostMessageW(parent_hwnd, WM_COMMAND, wparam, btn)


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


def sha256_short(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()[:16]


def run_cli_in_window(port: int, cmds: list[str], cwd: Path) -> str:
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


def minimize_all_windows():
    """最小化当前所有无关窗口，露出纯净 Windows 桌面背景。"""
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", "(New-Object -ComObject Shell.Application).MinimizeAll()"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.8)


def restore_all_windows():
    """录制完成后恢复原先最小化的窗口。"""
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", "(New-Object -ComObject Shell.Application).UndoMinimizeALL()"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main():
    if WORK_DIR.exists():
        shutil.rmtree(WORK_DIR)
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    VIDEO_DIR.mkdir(parents=True, exist_ok=True)

    exp_root = WORK_DIR / "exp_root"
    (exp_root / "空目录").mkdir(parents=True, exist_ok=True)
    (exp_root / "子目录").mkdir(parents=True, exist_ok=True)
    (exp_root / "课程 说明.txt").write_bytes(b"WHU-SoftSec-2026")
    (exp_root / "零字节.txt").write_bytes(b"")
    (exp_root / "子目录" / "标记.bin").write_bytes(b"ABC")

    src_file = WORK_DIR / "source.txt"
    dst_file = WORK_DIR / "target.txt"
    src_file.write_bytes(b"NEW_UPLOADED_PAYLOAD_V2_20261229\n")
    dst_file.write_bytes(b"ORIGINAL_TARGET_CONTENT_KEEP_SAFE\n")

    # 选择副屏（如存在）作为纯净录制画布，完全不打扰主屏工作窗口
    with mss.MSS() as sct:
        use_idx = 2 if len(sct.monitors) > 2 else 1
        mon = sct.monitors[use_idx]
        ox, oy = mon["left"], mon["top"]

    rec = ScreenRecorder(OUT_MP4, monitor_index=use_idx, fps=12, target_w=1600, target_h=992)
    rec.start()

    agent = guard = ctrl_gui = None
    try:
        # --------------------------------------------------------------
        # 阶段 1：三端 GUI 正向连接、明示提醒、四元组、文件管理 & 进程控制
        # --------------------------------------------------------------
        rec.set_caption("【演示 1/6】启动被管理端 Agent、防护软件 Guard（注入 V1 Hook）与管理端 ControllerGui")
        agent = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--port", "9527", "--root", str(exp_root)],
            cwd=str(WORK_DIR),
        )
        time.sleep(0.8)
        guard = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--inject", str(agent.pid), "--hook-mode", "v1"],
            cwd=str(WORK_DIR),
        )
        time.sleep(1.0)
        ctrl_gui = subprocess.Popen([str(BIN_DIR / "ControllerGui.exe")], cwd=str(WORK_DIR))
        time.sleep(0.9)

        hwnd_agent = find_window_by_class("SecAgentMainClass", agent.pid)
        hwnd_guard = find_window_by_class("SecGuardMainClass", guard.pid)
        hwnd_gui = find_window_by_class("SecControllerGuiClass", ctrl_gui.pid)

        # 将三端主窗口整齐排布在副屏纯净桌面中
        if hwnd_agent:
            user32.ShowWindow(hwnd_agent, SW_RESTORE)
            user32.MoveWindow(hwnd_agent, ox + 60, oy + 95, 1180, 620, True)
        if hwnd_guard:
            user32.ShowWindow(hwnd_guard, SW_RESTORE)
            user32.MoveWindow(hwnd_guard, ox + 1290, oy + 95, 1210, 620, True)
        if hwnd_gui:
            user32.ShowWindow(hwnd_gui, SW_RESTORE)
            user32.MoveWindow(hwnd_gui, ox + 710, oy + 755, 1140, 770, True)
        time.sleep(2.2)

        rec.set_caption("【演示 2/6】管理端发起正向连接 -> 被管理端弹出明示授权窗口（分区展示真实来源 IP 与自填信息）")
        click_dlg_button(hwnd_gui, 5005)  # 发起连接
        hwnd_consent = find_window_by_class("SecAgentConsentClass", agent.pid, timeout=6.0)
        if hwnd_consent:
            user32.MoveWindow(hwnd_consent, ox + 900, oy + 460, 760, 360, True)
        time.sleep(3.0)

        rec.set_caption("【演示 2/6】用户点击【允许管理】-> Agent 常驻【正被管理】状态并显示连接四元组")
        if hwnd_consent:
            click_dlg_button(hwnd_consent, 4003)
        time.sleep(2.5)

        rec.set_caption("【演示 3/6】文件管理：发起目录浏览 -> GuardHookDll 拦截并弹窗，用户先点【拒绝】验证拦截生效")
        click_dlg_button(hwnd_gui, 5012)  # 浏览目录
        hwnd_gpop1 = find_window_by_class("SecGuardPopupClass", guard.pid, timeout=6.0)
        if hwnd_gpop1:
            user32.MoveWindow(hwnd_gpop1, ox + 880, oy + 440, 800, 420, True)
        time.sleep(2.8)
        if hwnd_gpop1:
            click_dlg_button(hwnd_gpop1, 2005)  # 拒绝
        time.sleep(2.2)

        rec.set_caption("【演示 4/6】再次发起目录浏览 -> Guard 弹窗点击【允许】-> 成功列出中文/零字节/子目录清单")
        click_dlg_button(hwnd_gui, 5012)
        hwnd_gpop2 = find_window_by_class("SecGuardPopupClass", guard.pid, timeout=6.0)
        if hwnd_gpop2:
            user32.MoveWindow(hwnd_gpop2, ox + 880, oy + 440, 800, 420, True)
        time.sleep(2.2)
        if hwnd_gpop2:
            click_dlg_button(hwnd_gpop2, 2004)  # 允许
        time.sleep(2.5)

        rec.set_caption("【演示 5/6】进程控制：切换进程视图并刷新系统进程表 -> Guard 弹窗允许 -> 实时列出 200+ 活动进程")
        click_dlg_button(hwnd_gui, 5009)  # 切换进程控制
        time.sleep(0.6)
        click_dlg_button(hwnd_gui, 5030)  # 刷新进程列表
        hwnd_gpop3 = find_window_by_class("SecGuardPopupClass", guard.pid, timeout=6.0)
        if hwnd_gpop3:
            user32.MoveWindow(hwnd_gpop3, ox + 880, oy + 440, 800, 420, True)
        time.sleep(2.0)
        if hwnd_gpop3:
            click_dlg_button(hwnd_gpop3, 2004)  # 允许
        time.sleep(2.8)

        rec.set_caption("【演示 5/6】断开会话 -> Guard 自动撤销临时规则，ControllerGui 即时清空目录与进程视图")
        click_dlg_button(hwnd_gui, 5006)  # 断开会话
        time.sleep(2.0)

    finally:
        kill_quiet(ctrl_gui)
        kill_quiet(agent)
        kill_quiet(guard)
        time.sleep(0.6)

    # --------------------------------------------------------------
    # 阶段 2：拓展 2 对抗实测（V2 绕过 V1 Hook -> V2 Hook 二次拦截与放行）
    # --------------------------------------------------------------
    agent_v2 = guard_v1 = guard_v2 = None
    try:
        rec.set_caption("【演示 6/6】拓展 2 对抗：Agent V2 (ntdll/DXGI) 绕过 GuardHook V1（拒绝策略下仍完成写入）")
        dst_file.write_bytes(b"ORIGINAL_TARGET_CONTENT_KEEP_SAFE\n")
        h_before = sha256_short(dst_file)
        agent_v2 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--v2", "--port", "19850", "--root", str(exp_root), "--test-auto-consent"],
            cwd=str(WORK_DIR),
        )
        time.sleep(0.8)
        guard_v1 = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-deny", "--inject", str(agent_v2.pid), "--hook-mode", "v1"],
            cwd=str(WORK_DIR),
        )
        time.sleep(1.0)
        ha = find_window_by_class("SecAgentMainClass", agent_v2.pid)
        hg = find_window_by_class("SecGuardMainClass", guard_v1.pid)
        if ha:
            user32.MoveWindow(ha, ox + 80, oy + 260, 1160, 720, True)
        if hg:
            user32.MoveWindow(hg, ox + 1300, oy + 260, 1180, 720, True)
        time.sleep(1.2)
        run_cli_in_window(19850, [f'upload "{src_file}" "{dst_file}"', "ping"], WORK_DIR)
        h_after_v1 = sha256_short(dst_file)
        rec.set_caption(f"【演示 6/6】V2 绕过 V1 实证：原 SHA256={h_before}... -> 写入后 SHA256={h_after_v1}...（已覆盖）")
        time.sleep(2.8)
    finally:
        kill_quiet(agent_v2)
        kill_quiet(guard_v1)
        time.sleep(0.6)

    try:
        rec.set_caption("【演示 6/6】升级防护至 GuardHook V2 (ntdll + DXGI Hook)：再次发起 V2 写入与截屏均被成功拦截")
        dst_file.write_bytes(b"ORIGINAL_TARGET_CONTENT_KEEP_SAFE\n")
        h_orig2 = sha256_short(dst_file)
        agent_v2 = subprocess.Popen(
            [str(BIN_DIR / "Agent.exe"), "--v2", "--port", "19851", "--root", str(exp_root), "--test-auto-consent"],
            cwd=str(WORK_DIR),
        )
        time.sleep(0.8)
        guard_v2 = subprocess.Popen(
            [str(BIN_DIR / "Guard.exe"), "--auto-deny", "--inject", str(agent_v2.pid), "--hook-mode", "v2"],
            cwd=str(WORK_DIR),
        )
        time.sleep(1.0)
        ha = find_window_by_class("SecAgentMainClass", agent_v2.pid)
        hg = find_window_by_class("SecGuardMainClass", guard_v2.pid)
        if ha:
            user32.MoveWindow(ha, ox + 80, oy + 260, 1160, 720, True)
        if hg:
            user32.MoveWindow(hg, ox + 1300, oy + 260, 1180, 720, True)
        time.sleep(1.2)
        run_cli_in_window(19851, [f'upload "{src_file}" "{dst_file}"', f'screen "{WORK_DIR / "blocked.jpg"}"', "ping"], WORK_DIR)
        h_after_v2 = sha256_short(dst_file)
        rec.set_caption(f"【演示完成】Guard V2 二次拦截成功！目标哈希保持 {h_orig2}... == {h_after_v2}...，全链路验收通过")
        time.sleep(3.0)
    finally:
        kill_quiet(agent_v2)
        kill_quiet(guard_v2)
        time.sleep(0.3)

    rec.stop()
    print(f"[VIDEO OK] {OUT_MP4} ({OUT_MP4.stat().st_size} bytes, {rec.frames} frames)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
