# -*- coding: utf-8 -*-
"""
使用 Pillow (2x 超采样抗锯齿) 为《概要设计文档》与《拓展1逆向分析报告》生成 4 张高清中文技术流程图 PNG，
用于在生成 Word (.docx) 时替换原始 Mermaid 源码块。
"""

import math
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
FIG_DIR = ROOT / "docs" / "figures"
FIG_DIR.mkdir(parents=True, exist_ok=True)


def get_font(size: int, bold: bool = False):
    candidates = (
        [r"C:\Windows\Fonts\msyhbd.ttc", r"C:\Windows\Fonts\msyh.ttc"]
        if bold
        else [r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\simhei.ttf"]
    )
    for p in candidates:
        if Path(p).exists():
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    return ImageFont.load_default()


class Canvas:
    """2x 超采样绘图画布，坐标均按逻辑像素传入。"""

    def __init__(self, w: int, h: int, bg="#FFFFFF"):
        self.w = w
        self.h = h
        self.s = 2
        self.img = Image.new("RGB", (w * self.s, h * self.s), bg)
        self.d = ImageDraw.Draw(self.img)

    def _p(self, v):
        return int(round(v * self.s))

    def title(self, text: str, y: int = 18):
        font = get_font(self._p(22), bold=True)
        bbox = self.d.textbbox((0, 0), text, font=font)
        tw = bbox[2] - bbox[0]
        self.d.text(((self.w * self.s - tw) // 2, self._p(y)), text, fill="#1B365D", font=font)

    def group_box(self, x, y, w, h, title, fill="#F8FAFC", border="#94A3B8", title_bg="#1F4E79", title_fg="#FFFFFF"):
        s = self.s
        self.d.rounded_rectangle(
            [x * s, y * s, (x + w) * s, (y + h) * s],
            radius=12 * s,
            fill=fill,
            outline=border,
            width=2 * s,
        )
        bar_h = 34
        self.d.rounded_rectangle(
            [x * s, y * s, (x + w) * s, (y + bar_h) * s],
            radius=12 * s,
            fill=title_bg,
        )
        self.d.rectangle([x * s, (y + bar_h - 12) * s, (x + w) * s, (y + bar_h) * s], fill=title_bg)
        font = get_font(15 * s, bold=True)
        bbox = self.d.textbbox((0, 0), title, font=font)
        tw = bbox[2] - bbox[0]
        th = bbox[3] - bbox[1]
        self.d.text((x * s + (w * s - tw) // 2, y * s + (bar_h * s - th) // 2 - 2), title, fill=title_fg, font=font)

    def node(self, x, y, w, h, lines, fill="#FFFFFF", border="#2563EB", text_color="#0F172A", bold_first=True, font_size=13):
        s = self.s
        self.d.rounded_rectangle(
            [x * s, y * s, (x + w) * s, (y + h) * s],
            radius=8 * s,
            fill=fill,
            outline=border,
            width=2 * s,
        )
        if isinstance(lines, str):
            lines = lines.split("\n")
        f_bold = get_font(font_size * s, bold=True)
        f_norm = get_font((font_size - 1) * s, bold=False)

        heights = []
        widths = []
        fonts = []
        for idx, line in enumerate(lines):
            f = f_bold if (idx == 0 and bold_first) else f_norm
            bb = self.d.textbbox((0, 0), line, font=f)
            widths.append(bb[2] - bb[0])
            heights.append(bb[3] - bb[1])
            fonts.append(f)

        gap = 5 * s
        total_h = sum(heights) + gap * (len(lines) - 1)
        cy = y * s + (h * s - total_h) // 2
        for idx, line in enumerate(lines):
            cx = x * s + (w * s - widths[idx]) // 2
            color = text_color if idx == 0 else "#334155"
            self.d.text((cx, cy), line, fill=color, font=fonts[idx])
            cy += heights[idx] + gap

    def arrow(self, x1, y1, x2, y2, color="#334155", label=None, lx=None, ly=None, bidir=False, dashed=False):
        s = self.s
        p1 = (x1 * s, y1 * s)
        p2 = (x2 * s, y2 * s)
        if dashed:
            dx = p2[0] - p1[0]
            dy = p2[1] - p1[1]
            dist = math.hypot(dx, dy)
            step = 12 * s
            n = max(1, int(dist / step))
            for i in range(0, n, 2):
                t0 = i / n
                t1 = min(1.0, (i + 1) / n)
                self.d.line(
                    [(p1[0] + dx * t0, p1[1] + dy * t0), (p1[0] + dx * t1, p1[1] + dy * t1)],
                    fill=color,
                    width=2 * s,
                )
        else:
            self.d.line([p1, p2], fill=color, width=2 * s)

        def draw_head(tx, ty, fx, fy):
            ang = math.atan2(ty - fy, tx - fx)
            alen = 11 * s
            a1 = ang + math.radians(152)
            a2 = ang - math.radians(152)
            pts = [
                (tx, ty),
                (tx + alen * math.cos(a1), ty + alen * math.sin(a1)),
                (tx + alen * math.cos(a2), ty + alen * math.sin(a2)),
            ]
            self.d.polygon(pts, fill=color)

        draw_head(p2[0], p2[1], p1[0], p1[1])
        if bidir:
            draw_head(p1[0], p1[1], p2[0], p2[1])

        if label:
            f = get_font(12 * s, bold=False)
            lines = label.split("\n")
            max_w = 0
            tot_h = 0
            for ln in lines:
                bb = self.d.textbbox((0, 0), ln, font=f)
                max_w = max(max_w, bb[2] - bb[0])
                tot_h += (bb[3] - bb[1]) + 3 * s
            mx = (lx * s) if lx is not None else (p1[0] + p2[0]) // 2
            my = (ly * s) if ly is not None else (p1[1] + p2[1]) // 2
            pad = 4 * s
            self.d.rounded_rectangle(
                [mx - max_w // 2 - pad, my - tot_h // 2 - pad, mx + max_w // 2 + pad, my + tot_h // 2 + pad],
                radius=4 * s,
                fill="#FFFFFF",
                outline="#CBD5E1",
                width=1 * s,
            )
            cy = my - tot_h // 2
            for ln in lines:
                bb = self.d.textbbox((0, 0), ln, font=f)
                tw = bb[2] - bb[0]
                self.d.text((mx - tw // 2, cy), ln, fill="#1E293B", font=f)
                cy += (bb[3] - bb[1]) + 3 * s

    def save(self, path: Path):
        out = self.img.resize((self.w, self.h), Image.Resampling.LANCZOS)
        out.save(str(path), "PNG")
        print(f"[FIG OK] {path.name} ({self.w}x{self.h})")


def build_arch_overview():
    c = Canvas(1280, 620)
    c.title("系统三端总体架构与通信裁决流程")

    # 左侧：管理端
    c.group_box(24, 65, 300, 520, "管理端 (Controller / ControllerGui)", fill="#EFF6FF", border="#60A5FA", title_bg="#1D4ED8")
    c.node(48, 130, 252, 95, ["Win32 双视图界面 / CLI", "文件管理(浏览/上传/下载/执行)", "进程控制(列表/启动/结束) + P1"], border="#3B82F6")
    c.node(48, 285, 252, 95, ["网络帧编解码与客户端", "20B 定长包头 + 变长载荷", "严格校验 cmd 与 req_id"], border="#3B82F6")
    c.node(48, 440, 252, 95, ["会话状态与视图管理", "session_gen 隔离迟到回执", "断连立即清空目录与进程视图"], border="#3B82F6")
    c.arrow(174, 225, 174, 285, bidir=True, color="#1D4ED8")
    c.arrow(174, 380, 174, 440, bidir=True, color="#1D4ED8")

    # 中间：被管理端
    c.group_box(400, 65, 430, 520, "被管理端 (Agent.exe - Windows x64)", fill="#F0FDF4", border="#4ADE80", title_bg="#15803D")
    c.node(424, 118, 382, 82, ["正向 TCP 监听与明示授权状态机", "默认仅绑 127.0.0.1:9527 | 弹窗分离真实来源与自填信息", "获准后常驻【正被管理】及两端四元组"], border="#16A34A")
    c.node(424, 225, 180, 92, ["P0 文件管理", "实验根沙箱 + root_ver", "分片上传原子替换"], border="#16A34A")
    c.node(626, 225, 180, 92, ["P0 进程控制", "Toolhelp32 枚举", "0x100001 安全终止"], border="#16A34A")
    c.node(424, 342, 180, 88, ["P1 扩展模块", "GDI/DXGI 单次截屏", "鼠标输入与键盘记录"], border="#16A34A")
    c.node(626, 342, 180, 88, ["V2 原生路径 (拓展2)", "NtCreateFile / NtTerminate", "DXGI / RawInput 通道"], border="#0D9488")
    c.node(424, 462, 382, 95, ["注入拦截模块: GuardHookDll.dll (MinHook)", "V1 钩住 CreateFileW / FindFirstFileW / TerminateProcess 等", "V2 下沉至 ntdll + DXGI VTable + RawInput (含 BypassScope)"], fill="#FFFBEB", border="#D97706")
    c.arrow(514, 200, 514, 225, color="#15803D")
    c.arrow(716, 200, 716, 225, color="#15803D")
    c.arrow(514, 317, 514, 342, color="#15803D")
    c.arrow(716, 317, 716, 342, color="#15803D")
    c.arrow(615, 430, 615, 462, color="#D97706", dashed=True, label="API 拦截")

    # 右侧：防护软件
    c.group_box(910, 65, 346, 520, "主动防护软件 (Guard.exe)", fill="#FEF2F2", border="#F87171", title_bg="#B91C1C")
    c.node(934, 125, 298, 92, ["跨进程 DLL 注入器 (injector)", "CreateRemoteThread + LoadLibraryW", "支持手动 --inject 或 --auto-inject v1/v2"], border="#DC2626")
    c.node(934, 275, 298, 96, ["并发命名管道服务端", "\\\\.\\pipe\\SecGuardPipe", "按四元组(pid,sid,op,root_ver)校验"], border="#DC2626")
    c.node(934, 435, 298, 118, ["置顶裁决弹窗与审计日志", "用户选择【允许】/【拒绝】", "30 秒超时自动拒绝 | 断连/换根自动撤销", "全量落盘 guard_audit.log"], border="#DC2626")
    c.arrow(1083, 371, 1083, 435, color="#B91C1C")

    # 跨模块连线
    c.arrow(300, 332, 424, 160, bidir=True, color="#1D4ED8", label="TCP 正向连接\n(二进制帧)", lx=362, ly=250)
    c.arrow(934, 171, 806, 485, color="#B91C1C", dashed=True, label="挂载 V1/V2", lx=872, ly=260)
    c.arrow(806, 515, 934, 335, bidir=True, color="#B45309", label="命名管道\n同步裁决", lx=872, ly=455)

    c.save(FIG_DIR / "fig_arch_overview.png")


def build_auth_state():
    c = Canvas(1180, 460)
    c.title("被管理端 (Agent.exe) 正向连接与明示授权状态机")

    c.node(40, 175, 240, 110, ["LISTENING (监听等待)", "默认绑定 127.0.0.1:9527", "拒绝任何未授权业务指令"], fill="#F1F5F9", border="#475569")
    c.node(440, 175, 300, 110, ["PENDING_CONSENT (待确认)", "已回 SEC_STATUS_PENDING", "置顶弹窗分区展示真实来源与自填声明"], fill="#FFFBEB", border="#D97706")
    c.node(890, 175, 250, 110, ["MANAGED (正被管理)", "主窗常驻四元组与断开按钮", "业务指令均经 Guard 裁决"], fill="#ECFDF5", border="#15803D")

    # 转移边
    c.arrow(280, 205, 440, 205, color="#2563EB", label="收到 CMD_AUTH_REQ", lx=360, ly=175)
    c.arrow(440, 255, 280, 255, color="#DC2626", label="点【拒绝】或等待期断连\n自动销毁旧弹窗作废会话", lx=360, ly=305)
    c.arrow(740, 205, 890, 205, color="#15803D", label="用户点【允许】\n回 SEC_STATUS_OK", lx=815, ly=170)

    # 下方回环：MANAGED -> LISTENING
    c.d.line([(1015 * 2, 285 * 2), (1015 * 2, 395 * 2), (160 * 2, 395 * 2)], fill="#475569", width=4)
    c.arrow(160, 395, 160, 285, color="#475569", label="任一方断开连接 -> 停止 P1 采集并通知 Guard 撤销该会话所有临时放行规则", lx=590, ly=395)

    # 起始点
    c.d.ellipse([148 * 2, 85 * 2, 172 * 2, 109 * 2], fill="#1B365D")
    c.arrow(160, 109, 160, 175, color="#1B365D", label="启动 Agent", lx=225, ly=138)

    c.save(FIG_DIR / "fig_auth_state.png")


def build_ext1_file_flow():
    c = Canvas(1260, 540)
    c.title("拓展 1：三款程序「文件管理」模块核心流程对比（基于 IDA Pro 8.3 逆向实证）")

    # 列 1：本组 Agent
    c.group_box(24, 65, 385, 450, "本组 Agent.exe (MSVC x64)", fill="#F0FDF4", border="#4ADE80", title_bg="#15803D")
    c.node(48, 120, 337, 74, ["1. 沙箱与符号链接校验", "sec_ResolveRelativeFile @ 0x14002EE60", "GetFinalPathNameByHandleW 防越界"], border="#16A34A")
    c.node(48, 224, 337, 74, ["2. Guard 同步裁决与换根检查", "sec_QueryGuard @ 0x140001B40", "拒绝/超时/换根即中止，不碰原文件"], border="#16A34A")
    c.node(48, 328, 337, 74, ["3. 单层枚举或临时文件写入", "sec_EnumerateDirEntries @ 0x14002F9F0", "FindFirstFileW / 写 .sec_tmp_*"], border="#16A34A")
    c.node(48, 430, 337, 68, ["4. 核验总长并原子提交", "MoveFileExW(REPLACE_EXISTING) @ 0x14000512E"], fill="#DCFCE7", border="#15803D")
    c.arrow(216, 194, 216, 224, color="#15803D")
    c.arrow(216, 298, 216, 328, color="#15803D")
    c.arrow(216, 402, 216, 430, color="#15803D")

    # 列 2：MeshAgent
    c.group_box(437, 65, 385, 450, "对比样本 1: MeshService64.exe (C x64)", fill="#EFF6FF", border="#60A5FA", title_bg="#1D4ED8")
    c.node(461, 120, 337, 74, ["1. 嵌入式脚本下发文件指令", "Duktape JS 引擎调用底层 C 文件接口", "管理员权限全盘路径直接访问"], border="#2563EB")
    c.node(461, 224, 337, 74, ["2. 宽字符目录首项枚举", "ext_FileList_FindFirstW @ 0x14005E62C", "call cs:FindFirstFileW @ 0x14005E684"], border="#2563EB")
    c.node(461, 328, 337, 74, ["3. 空目录回退探测分支", "检测通配符 '*' (0x2A)，失败时调用", "CreateFileW(BACKUP_SEMANTICS, access=0)"], border="#2563EB")
    c.node(461, 430, 337, 68, ["4. 循环枚举并回传条目", "FindNextFileW @ 0x14005E7F0 封装回传"], fill="#DBEAFE", border="#1D4ED8")
    c.arrow(629, 194, 629, 224, color="#1D4ED8")
    c.arrow(629, 298, 629, 328, color="#1D4ED8")
    c.arrow(629, 402, 629, 430, color="#1D4ED8")

    # 列 3：Aspia Host
    c.group_box(850, 65, 385, 450, "对比样本 2: aspia_host.exe (C++ x64)", fill="#FEF3C7", border="#FBBF24", title_bg="#B45309")
    c.node(874, 120, 337, 74, ["1. Protobuf FileTransfer 请求", "Host 服务接收跨会话文件传输指令", "支持全卷遍历与目录创建/移动"], border="#D97706")
    c.node(874, 224, 337, 74, ["2. 高性能批量拉取遍历", "ext_FileList_FindFirstExW @ 0x140603C70", "FindFirstFileExW(InfoBasic=1, LargeFetch=2)"], border="#D97706")
    c.node(874, 328, 337, 74, ["3. 原子计数管理宽字符串", "FindNextFileW @ 0x140604245 循环读取", "配合 lock xadd 管理 Qt 字符串引用"], border="#D97706")
    c.node(874, 430, 337, 68, ["4. 序列化列表与文件移动", "MoveFileExW @ 0x140735769 / 返回列表"], fill="#FDE68A", border="#B45309")
    c.arrow(1042, 194, 1042, 224, color="#B45309")
    c.arrow(1042, 298, 1042, 328, color="#B45309")
    c.arrow(1042, 402, 1042, 430, color="#B45309")

    c.save(FIG_DIR / "fig_ext1_file_flow.png")


def build_ext1_proc_flow():
    c = Canvas(1260, 540)
    c.title("拓展 1：三款程序「进程控制」模块核心流程对比（基于 IDA Pro 8.3 逆向实证）")

    # 列 1：本组 Agent
    c.group_box(24, 65, 385, 450, "本组 Agent.exe (纯用户态最小权限)", fill="#F0FDF4", border="#4ADE80", title_bg="#15803D")
    c.node(48, 120, 337, 74, ["1. 保护名单前置校验", "排除 PID 0 / PID 4 / Agent 自身 PID", "绝不申请 AdjustTokenPrivileges 提权"], border="#16A34A")
    c.node(48, 224, 337, 74, ["2. Guard 人工裁决拦截", "弹窗展示 PID + 进程名，拒绝则进程存活", "V2 对抗路径下走 NtOpen/NtTerminate"], border="#16A34A")
    c.node(48, 328, 337, 74, ["3. 快照枚举 / 最小权限打开", "sec_EnumerateProcesses @ 0x1400341A0", "sec_TerminateProcessByPid @ 0x140034A40"], border="#16A34A")
    c.node(48, 430, 337, 68, ["4. 终止并等待退出确认", "OpenProcess(0x100001) -> Terminate(1) -> Wait(3s)"], fill="#DCFCE7", border="#15803D")
    c.arrow(216, 194, 216, 224, color="#15803D")
    c.arrow(216, 298, 216, 328, color="#15803D")
    c.arrow(216, 402, 216, 430, color="#15803D")

    # 列 2：MeshAgent
    c.group_box(437, 65, 385, 450, "对比样本 1: MeshService64.exe (SYSTEM服务)", fill="#EFF6FF", border="#60A5FA", title_bg="#1D4ED8")
    c.node(461, 120, 337, 74, ["1. SYSTEM 服务令牌管理", "导入 OpenProcessToken / AdjustTokenPrivileges", "支持跨用户桌面会话拉起子进程"], border="#2563EB")
    c.node(461, 224, 337, 74, ["2. 双通道进程启动", "ext_Proc_CreateW @ 0x1400AA1E8 (1923B)", "分支调 CreateProcessW / CreateProcessAsUserW"], border="#2563EB")
    c.node(461, 328, 337, 74, ["3. 紧凑型进程句柄打开与终止", "sub_14008F940 (70B): Open + Terminate", "ext_Proc_Terminate @ 0x1400113B8"], border="#2563EB")
    c.node(461, 430, 337, 68, ["4. 特定退出码清理子进程", "TerminateProcess(..., uExitCode=0x42B)"], fill="#DBEAFE", border="#1D4ED8")
    c.arrow(629, 194, 629, 224, color="#1D4ED8")
    c.arrow(629, 298, 629, 328, color="#1D4ED8")
    c.arrow(629, 402, 629, 430, color="#1D4ED8")

    # 列 3：Aspia Host
    c.group_box(850, 65, 385, 450, "对比样本 2: aspia_host.exe (SYSTEM服务)", fill="#FEF3C7", border="#FBBF24", title_bg="#B45309")
    c.node(874, 120, 337, 74, ["1. Toolhelp32 进程快照枚举", "ext_ProcList_Snapshot @ 0x1404C9B10", "CreateToolhelp32Snapshot(2, 0), dwSize=0x238"], border="#D97706")
    c.node(874, 224, 337, 74, ["2. /O2 无分支句柄有效性校验", "dec rax; cmp rax, -3; ja error", "单指令同时拦截 NULL(0) 与 INVALID(-1)"], border="#D97706")
    c.node(874, 328, 337, 74, ["3. 路径查询与跨会话启动", "QueryFullProcessImageNameW @ 0x1405C7713", "CreateProcessAsUserW @ 0x14054704E"], border="#D97706")
    c.node(874, 430, 337, 68, ["4. 打开并终止目标进程", "OpenProcess -> TerminateProcess(uExitCode=0)"], fill="#FDE68A", border="#B45309")
    c.arrow(1042, 194, 1042, 224, color="#B45309")
    c.arrow(1042, 298, 1042, 328, color="#B45309")
    c.arrow(1042, 402, 1042, 430, color="#B45309")

    c.save(FIG_DIR / "fig_ext1_proc_flow.png")


if __name__ == "__main__":
    build_arch_overview()
    build_auth_state()
    build_ext1_file_flow()
    build_ext1_proc_flow()
