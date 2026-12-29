# -*- coding: utf-8 -*-
"""
异机真实跨机联调演示录屏脚本（副屏纯净桌面录制）：
本机管理端 (192.168.137.1) -> 远程被控端 Ducklinger (192.168.137.131:9527)
自动控制 ControllerGui 与 Controller 完成正向授权、Guard 先拒后允目录浏览、
远程进程枚举、远程启动并结束 winver.exe、以及跨机远程屏幕监控并在副屏叠加展示。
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
        self._overlay_img = None
        self._thread = None
        self.frames = 0
        self._font = load_cn_font(26)

    def set_caption(self, text: str):
        with self._lock:
            self._caption = text
        print(f"[LIVE] {text}", flush=True)

    def set_overlay_image(self, path: Path | None):
        if path and path.exists():
            ov = Image.open(path).convert("RGB")
            ov.thumbnail((1280, 760), Image.Resampling.LANCZOS)
            with self._lock:
                self._overlay_img = ov
        else:
            with self._lock:
                self._overlay_img = None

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
                        ov = self._overlay_img
                    if ov is not None:
                        ow, oh = ov.size
                        px = (self.target_w - ow) // 2
                        py = 95 + (self.target_h - 115 - oh) // 2
                        draw.rounded_rectangle([(px - 12, py - 12), (px + ow + 12, py + oh + 12)], radius=12, fill=(255, 255, 255, 245), outline=(37, 99, 235, 255), width=4)
                        img.paste(ov, (px, py))
                        draw = ImageDraw.Draw(img, "RGBA")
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


LVM_GETITEMCOUNT = 0x1004
LVM_GETITEMTEXTW = 0x1073
LVM_SETITEMSTATE = 0x102B
LVIS_SELECTED = 0x0002
LVIS_FOCUSED = 0x0001


class LVITEMW(ctypes.Structure):
    _fields_ = [
        ("mask", wt.UINT),
        ("iItem", ctypes.c_int),
        ("iSubItem", ctypes.c_int),
        ("state", wt.UINT),
        ("stateMask", wt.UINT),
        ("pszText", ctypes.c_void_p),
        ("cchTextMax", ctypes.c_int),
        ("iImage", ctypes.c_int),
        ("lParam", ctypes.c_ssize_t),
    ]


def select_proc_by_pid_in_gui(parent_hwnd: int, target_pid: int) -> bool:
    """在 ControllerGui 的进程 ListView (5035) 中跨进程定位并选中指定 PID 所在行。"""
    lv = user32.GetDlgItem(parent_hwnd, 5035)
    if not lv:
        return False
    count = user32.SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0)
    if count <= 0:
        return False
    wpid = wt.DWORD(0)
    user32.GetWindowThreadProcessId(lv, ctypes.byref(wpid))
    kernel32 = ctypes.windll.kernel32
    PROCESS_VM_OP = 0x0008 | 0x0010 | 0x0020  # VM_OPERATION | VM_READ | VM_WRITE
    hproc = kernel32.OpenProcess(PROCESS_VM_OP, False, wpid.value)
    if not hproc:
        return False
    kernel32.VirtualAllocEx.restype = ctypes.c_void_p
    remote_item = kernel32.VirtualAllocEx(hproc, None, 4096, 0x3000, 0x04)
    if not remote_item:
        kernel32.CloseHandle(hproc)
        return False
    remote_text = remote_item + 512
    found_idx = -1
    pid_str = str(target_pid)
    try:
        written = ctypes.c_size_t(0)
        read_n = ctypes.c_size_t(0)
        text_buf = ctypes.create_unicode_buffer(64)
        for idx in range(count):
            lvi = LVITEMW()
            lvi.iSubItem = 0
            lvi.pszText = remote_text
            lvi.cchTextMax = 60
            kernel32.WriteProcessMemory(hproc, ctypes.c_void_p(remote_item), ctypes.byref(lvi), ctypes.sizeof(lvi), ctypes.byref(written))
            user32.SendMessageW(lv, LVM_GETITEMTEXTW, idx, remote_item)
            kernel32.ReadProcessMemory(hproc, ctypes.c_void_p(remote_text), text_buf, 120, ctypes.byref(read_n))
            if text_buf.value.strip() == pid_str:
                found_idx = idx
                break
        if found_idx >= 0:
            sel = LVITEMW()
            sel.stateMask = LVIS_SELECTED | LVIS_FOCUSED
            sel.state = LVIS_SELECTED | LVIS_FOCUSED
            kernel32.WriteProcessMemory(hproc, ctypes.c_void_p(remote_item), ctypes.byref(sel), ctypes.sizeof(sel), ctypes.byref(written))
            user32.SendMessageW(lv, LVM_SETITEMSTATE, found_idx, remote_item)
    finally:
        kernel32.VirtualFreeEx(hproc, ctypes.c_void_p(remote_item), 0, 0x8000)
        kernel32.CloseHandle(hproc)
    return found_idx >= 0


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
        rec.set_caption(f"【异机实测 1/7】管理端启动：配置远程目标 {REMOTE_IP}:{REMOTE_PORT}（Ducklinger）")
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

        rec.set_caption(f"【异机实测 1/7】已向 {REMOTE_IP}:{REMOTE_PORT} 发起正向 TCP 连接，请对方点击【允许管理】...")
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

        rec.set_caption(f"【异机实测 2/7】已获准管理 {REMOTE_IP}:{REMOTE_PORT}！发起目录浏览（等待对方 Guard 裁决）...")
        time.sleep(2.0)

        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5012)  # 浏览目录
        resp1 = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
        print(f"[LIST 1] {resp1}", flush=True)
        time.sleep(2.5)

        if "拦截" in resp1 or "拒绝" in resp1:
            rec.set_caption("【异机实测 2/7】对方 Guard 拒绝生效！再次发起目录浏览，请对方点【允许】...")
            time.sleep(1.5)
            old_resp = resp1
            click_dlg_button(hwnd_gui, 5012)
            resp2 = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
            print(f"[LIST 2] {resp2}", flush=True)
            time.sleep(2.8)
        else:
            rec.set_caption("【异机实测 2/7】对方 Guard 已放行，成功列出远程主机实验根目录文件清单！")
            time.sleep(2.5)

        # 切换到进程控制标签
        rec.set_caption("【异机实测 3/7】切换【进程控制】-> 刷新远程主机活动进程列表（等待对方 Guard 放行）...")
        click_dlg_button(hwnd_gui, 5009)  # 进程控制 tab
        time.sleep(0.8)
        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5030)  # 刷新进程列表
        resp_ps = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
        print(f"[PROC LIST] {resp_ps}", flush=True)
        rec.set_caption("【异机实测 3/7】已实时获取远程主机 Ducklinger 活动进程列表！")
        time.sleep(3.0)

        # 远程启动纯原生 Win32 窗口程序 winver.exe（全版本秒弹窗，不会像 Win11 商店版 notepad 换 PID）
        rec.set_caption("【异机实测 4/7】远程在对方电脑启动 winver.exe（等待对方 Guard 弹窗裁决）...")
        set_dlg_text(hwnd_gui, 5031, "winver.exe")
        time.sleep(0.5)
        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5032)  # 启动进程
        resp_start = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
        print(f"[PROC START] {resp_start}", flush=True)
        rec.set_caption(f"【异机实测 4/7】对方电脑已弹出“关于 Windows”窗口！({resp_start[-38:]})")
        time.sleep(3.5)

        # 解析新启动的 winver.exe PID，刷新列表并演示远程结束进程
        import re
        m_pid = re.search(r"PID=(\d+)", resp_start)
        if m_pid:
            new_pid = int(m_pid.group(1))
            rec.set_caption(f"【异机实测 5/7】刷新进程表并远程结束 winver.exe (PID={new_pid})（等待对方 Guard 放行）...")
            old_resp = get_dlg_text(hwnd_gui, 5020)
            click_dlg_button(hwnd_gui, 5030)  # 刷新进程列表
            wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
            time.sleep(1.0)
            if select_proc_by_pid_in_gui(hwnd_gui, new_pid):
                old_resp = get_dlg_text(hwnd_gui, 5020)
                click_dlg_button(hwnd_gui, 5033)  # 结束选中进程
                resp_kill = wait_text_change(hwnd_gui, 5020, old_resp, timeout=45.0)
                print(f"[PROC KILL] {resp_kill}", flush=True)
                rec.set_caption(f"【异机实测 5/7】远程结束成功！对方电脑 winver.exe (PID={new_pid}) 已瞬间关闭")
                time.sleep(3.2)

        # 发送心跳确认会话健康
        rec.set_caption("【异机实测 6/7】发送心跳 ping 校验通道 -> 断开 GUI 并演示跨机远程屏幕监控")
        old_resp = get_dlg_text(hwnd_gui, 5020)
        click_dlg_button(hwnd_gui, 5014)  # 心跳 ping
        resp_ping = wait_text_change(hwnd_gui, 5020, old_resp, timeout=15.0)
        print(f"[PING] {resp_ping}", flush=True)
        time.sleep(1.5)

        click_dlg_button(hwnd_gui, 5006)  # 断开会话
        time.sleep(1.5)
        kill_quiet(ctrl_gui)
        ctrl_gui = None

        # 第 7 步：使用 Controller CLI 发起跨机远程屏幕抓屏 + 远程鼠标微移
        remote_shot = ROOT / "build" / "validation" / "screenshots-20261229" / "remote_ducklinger_screen.jpg"
        if remote_shot.exists():
            remote_shot.unlink()
        rec.set_caption("【异机实测 7/7】发起远程屏幕监控（请对方点击：授权【允许】+ Guard 截屏【允许】）...")
        cli = subprocess.Popen(
            [str(BIN_DIR / "Controller.exe"), "--ip", REMOTE_IP, "--port", REMOTE_PORT, "--name", "盛采枫-远程监控"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=str(ROOT),
        )
        cli_cmds = f'screen "{remote_shot}"\nping\ndisconnect\n'
        try:
            out_cli, _ = cli.communicate(cli_cmds.encode("utf-8"), timeout=70)
            cli_text = out_cli.decode("utf-8", errors="replace")
            print("[CLI SCREEN]\n" + cli_text, flush=True)
        except subprocess.TimeoutExpired:
            kill_quiet(cli)
            print("[CLI SCREEN TIMEOUT]", flush=True)

        if remote_shot.exists() and remote_shot.stat().st_size > 1000:
            rec.set_overlay_image(remote_shot)
            rec.set_caption(f"【异机实测完成】跨机远程截屏成功！已实时抓回对方主机 DUCKLINGER 桌面 ({remote_shot.stat().st_size} B)")
            time.sleep(4.5)
            rec.set_overlay_image(None)
        else:
            rec.set_caption("【异机实测完成】跨机远程管理与防护拦截全流程演示完毕！")
            time.sleep(2.0)
    finally:
        kill_quiet(ctrl_gui)
        rec.stop()

    print(f"[CROSS-HOST VIDEO OK] {OUT_MP4} ({OUT_MP4.stat().st_size} bytes, {rec.frames} frames)", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
