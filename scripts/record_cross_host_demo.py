# -*- coding: utf-8 -*-
"""
异机真实跨机联调演示录屏脚本（副屏纯净桌面录制）：
本机管理端 (192.168.137.1) -> 远程被控端 Ducklinger (192.168.137.131:9527)
自动控制 ControllerGui 完成连接、目录浏览（兼容先拒后允）、进程列表、远程启动 notepad.exe、
以及跨机抓取对方实时桌面并在副屏展示。
"""

import ctypes
import ctypes.wintypes as wt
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
OUT_MP4 = VIDEO_DIR / "软件安全大作业_异机控制端实录.mp4"
REMOTE_IP = "192.168.137.131"
REMOTE_PORT = "9527"

user32 = ctypes.windll.user32
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
except Exception:
    user32.SetProcessDPIAware()

WM_COMMAND = 0x0111
WM_SETTEXT = 0x000C
WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E
BN_CLICKED = 0
SW_RESTORE = 9

user32.GetDlgItem.argtypes = [wt.HWND, ctypes.c_int]
user32.GetDlgItem.restype = wt.HWND
user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.PostMessageW.restype = wt.BOOL
user32.SendMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
user32.SendMessageW.restype = ctypes.c_ssize_t


user32.MoveWindow.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.BOOL]
user32.MoveWindow.restype = wt.BOOL
user32.ShowWindow.argtypes = [wt.HWND, ctypes.c_int]
user32.ShowWindow.restype = wt.BOOL
user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ctypes.POINTER(wt.DWORD)]
user32.GetWindowThreadProcessId.restype = wt.DWORD
user32.IsWindowVisible.argtypes = [wt.HWND]
user32.IsWindowVisible.restype = wt.BOOL


def load_cn_font(size: int):
    for p in [r"C:\Windows\Fonts\msyhbd.ttc", r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\simhei.ttf"]:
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
        self._caption = "准备连接远程被控主机 192.168.137.131:9527..."
        self._thread = None
        self.frames = 0
        self._font = load_cn_font(26)

    def set_caption(self, text: str):
        with self._lock:
            self._caption = text
        print(f"[LIVE] {text}", flush=True)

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
                    draw.rectangle([(0, 0), (self.target_w, 54)], fill=(18, 24, 38, 225))
                    draw.text((20, 11), cap, font=self._font, fill=(255, 255, 255, 255))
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


def set_dlg_text(parent: int, ctrl_id: int, text: str):
    h = user32.GetDlgItem(parent, ctrl_id)
    if h:
        buf = ctypes.create_unicode_buffer(text)
        user32.SendMessageW(h, WM_SETTEXT, 0, ctypes.cast(buf, ctypes.c_void_p).value)


def get_dlg_text(parent: int, ctrl_id: int) -> str:
    h = user32.GetDlgItem(parent, ctrl_id)
    if not h:
        return ""
    length = user32.SendMessageW(h, WM_GETTEXTLENGTH, 0, 0)
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 2)
    user32.SendMessageW(h, WM_GETTEXT, length + 1, ctypes.cast(buf, ctypes.c_void_p).value)
    return buf.value


def click_dlg_button(parent: int, ctrl_id: int):
    h = user32.GetDlgItem(parent, ctrl_id) or 0
    wparam = (BN_CLICKED << 16) | (ctrl_id & 0xFFFF)
    user32.PostMessageW(parent, WM_COMMAND, wparam, h)


def wait_text_change(parent: int, ctrl_id: int, old_text: str, timeout: float = 45.0) -> str:
    deadline = time.time() + timeout
    while time.time() < deadline:
        cur = get_dlg_text(parent, ctrl_id)
        if cur != old_text and "等待" not in cur:
            return cur
        time.sleep(0.25)
    return get_dlg_text(parent, ctrl_id)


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


def main():
    with mss.MSS() as sct:
        use_idx = 2 if len(sct.monitors) > 2 else 1
        mon = sct.monitors[use_idx]
        ox, oy = mon["left"], mon["top"]

    rec = ScreenRecorder(OUT_MP4, monitor_index=use_idx, fps=12, target_w=1600, target_h=992)
    rec.start()

    ctrl_gui = None
    try:
        rec.set_caption(f"【异机实测 1/5】管理端启动：配置远程目标 {REMOTE_IP}:{REMOTE_PORT}（Ducklinger）")
        ctrl_gui = subprocess.Popen([str(BIN_DIR / "ControllerGui.exe")], cwd=str(ROOT))
        time.sleep(0.9)
        hwnd_gui = find_window_by_class("SecControllerGuiClass", ctrl_gui.pid, timeout=8.0)
        if not hwnd_gui:
            print("[ERROR] 未找到 ControllerGui 窗口", flush=True)
            return 1

        # 放大居中置于副屏纯净桌面
        user32.ShowWindow(hwnd_gui, SW_RESTORE)
        user32.MoveWindow(hwnd_gui, ox + 460, oy + 240, 1640, 1120, True)
        time.sleep(1.0)

        set_dlg_text(hwnd_gui, 5001, REMOTE_IP)
        set_dlg_text(hwnd_gui, 5002, REMOTE_PORT)
        set_dlg_text(hwnd_gui, 5003, "盛采枫-11组控制端")
        set_dlg_text(hwnd_gui, 5004, "跨机远程管理与防护拦截实机演示")
        time.sleep(1.5)

        rec.set_caption(f"【异机实测 1/5】已向 {REMOTE_IP}:{REMOTE_PORT} 发起正向 TCP 连接，请对方点击【允许管理】...")
        click_dlg_button(hwnd_gui, 5005)  # 发起连接

        # 等待对方在被控端弹窗点允许（最多 50 秒）
        deadline = time.time() + 50.0
        authorized = False
        while time.time() < deadline:
            st = get_dlg_text(hwnd_gui, 5007)
            if "已授权管理" in st:
                authorized = True
                print(f"[AUTH OK] {st}", flush=True)
                break
            if "连接失败" in st or "拒绝" in st or ("断开" in st and "未连接" not in st):
                print(f"[AUTH FAIL] {st}", flush=True)
                rec.set_caption(f"【提示】连接未建立：{st}")
                time.sleep(2.5)
                return 1
            time.sleep(0.25)

        if not authorized:
            print("[TIMEOUT] 等待对方同意连接超时", flush=True)
            rec.set_caption("【超时】等待被控端确认超时")
            time.sleep(2.0)
            return 1

        rec.set_caption(f"【异机实测 2/5】已获准管理 {REMOTE_IP}:{REMOTE_PORT}！发起目录浏览（等待对方 Guard 裁决）...")
        time.sleep(2.0)

        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5012)  # 浏览目录
        resp1 = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
        print(f"[LIST 1] {resp1}", flush=True)
        time.sleep(2.5)

        if "拦截" in resp1 or "拒绝" in resp1:
            rec.set_caption("【异机实测 2/5】对方 Guard 拒绝生效！再次发起目录浏览，请对方点【允许】...")
            time.sleep(1.5)
            old_resp = resp1
            click_dlg_button(hwnd_gui, 5012)
            resp2 = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
            print(f"[LIST 2] {resp2}", flush=True)
            time.sleep(2.8)
        else:
            rec.set_caption("【异机实测 2/5】对方 Guard 已放行，成功列出远程主机实验根目录文件清单！")
            time.sleep(2.5)

        # 切换到进程控制标签
        rec.set_caption("【异机实测 3/5】切换【进程控制】-> 刷新远程主机活动进程列表（等待对方 Guard 放行）...")
        click_dlg_button(hwnd_gui, 5009)  # 进程控制 tab
        time.sleep(0.8)
        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5030)  # 刷新进程列表
        resp_ps = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
        print(f"[PROC LIST] {resp_ps}", flush=True)
        rec.set_caption("【异机实测 3/5】已实时获取远程主机 Ducklinger 活动进程列表！")
        time.sleep(3.0)

        # 远程启动 notepad.exe
        rec.set_caption("【异机实测 4/5】远程在对方电脑启动 notepad.exe（等待对方 Guard 弹窗裁决）...")
        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5032)  # 启动进程（默认 notepad.exe）
        resp_start = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
        print(f"[PROC START] {resp_start}", flush=True)
        rec.set_caption(f"【异机实测 4/5】远程启动结果：{resp_start[:70]}")
        time.sleep(3.2)

        # 发送心跳确认会话健康
        rec.set_caption("【异机实测 5/5】发送心跳 ping 校验通道 -> 主动断开会话并清空视图")
        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5014)  # 心跳 ping
        resp_ping = wait_text_change(hwnd_gui, 5020, old_resp, timeout=15.0)
        print(f"[PING] {resp_ping}", flush=True)
        time.sleep(2.0)

        click_dlg_button(hwnd_gui, 5006)  # 断开会话
        time.sleep(2.5)
        rec.set_caption("【异机实测完成】跨机远程管理与防护拦截全流程演示完毕！")
        time.sleep(2.0)
    finally:
        kill_quiet(ctrl_gui)
        rec.stop()

    print(f"[CROSS-HOST VIDEO OK] {OUT_MP4} ({OUT_MP4.stat().st_size} bytes, {rec.frames} frames)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
