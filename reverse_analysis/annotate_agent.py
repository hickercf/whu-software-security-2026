# -*- coding: utf-8 -*-
"""
IDAPython 自动逆向辅助标注脚本（适配 IDA Pro 7.x / 8.x / 9.x，目标：bin/x64/Agent.exe）
用途：
  1. 扫描本组 Agent.exe 导入表中与“文件管理”、“进程控制”、“网络通信”、“防护协作”、
     “屏幕监控”、“键盘记录”相关的关键 Win32 API；
  2. 通过交叉引用 (XrefsTo) 自动定位调用点所在函数，为其添加中文功能分类注释与调用点备注；
  3. 根据唯一 API / 字符串指纹自动为关键模块函数赋予语义化名称，并导出精确地址与反汇编清单；
  4. 支持 GUI 交互运行，也支持 idat64.exe 批处理模式（设置环境变量 IDA_BATCH_EXIT=1 自动保存退出）。
"""

import os
from collections import defaultdict

import ida_auto
import ida_funcs
import ida_lines
import ida_name
import ida_pro
import ida_xref
import idaapi
import idautils
import idc

TARGET_APIS = {
    # 模块 A：文件管理
    "FindFirstFileW": ("文件管理-目录遍历", "开始枚举实验目录直接子项 (单层)"),
    "FindNextFileW": ("文件管理-目录遍历", "继续遍历目录子项"),
    "GetFinalPathNameByHandleW": ("文件管理-沙箱校验", "内核最终路径校验，防止目录越界与链接逃逸"),
    "CreateFileW": ("文件管理-文件I/O与管道", "打开/创建目标文件、临时文件或连接 Guard 命名管道"),
    "ReadFile": ("文件管理-读取", "读取文件分片或 Guard 管道响应"),
    "WriteFile": ("文件管理-写入", "写入上传分片或 Guard 管道请求"),
    "MoveFileExW": ("文件管理-原子提交", "MOVEFILE_REPLACE_EXISTING|WRITE_THROUGH 原子替换目标文件"),
    "DeleteFileW": ("文件管理-临时文件清理", "上传失败/中断时删除临时文件保全原文件"),
    # 模块 B：进程控制
    "CreateToolhelp32Snapshot": ("进程控制-快照枚举", "TH32CS_SNAPPROCESS 枚举活动进程"),
    "Process32FirstW": ("进程控制-快照枚举", "读取进程快照首项"),
    "Process32NextW": ("进程控制-快照枚举", "遍历后续活动进程"),
    "QueryFullProcessImageNameW": ("进程控制-路径查询", "获取目标进程完整镜像路径"),
    "OpenProcess": ("进程控制-句柄打开", "PROCESS_TERMINATE|SYNCHRONIZE (0x100001) 打开目标进程"),
    "TerminateProcess": ("进程控制-终止进程", "终止指定目标进程"),
    "CreateProcessW": ("进程控制/文件执行", "启动新进程或执行实验根目录内程序"),
    # 模块 C：正向网络通信与明示提醒
    "accept": ("网络通信-正向监听", "接收来自 Controller 管理端的正向 TCP 连接"),
    "getpeername": ("明示提醒-来源验证", "由内核 Socket 获取真实管理端 IP 与端口"),
    "getsockname": ("明示提醒-本地端点", "获取被管理端本地 IP 与监听服务端口"),
    # 模块 D：P1 屏幕监控与键盘记录
    "BitBlt": ("屏幕监控-V1抓屏", "GDI 屏幕位图拷贝"),
    "SendInput": ("屏幕监控-鼠标控制", "归一化坐标远程鼠标注入"),
    "RegisterRawInputDevices": ("键盘记录-V2原始输入", "注册 RIDEV_INPUTSINK 键盘原始输入通道"),
    "SetWindowsHookExW": ("键盘记录-V1钩子", "安装 WH_KEYBOARD_LL 低层键盘钩子"),
}

# 基于“函数内同时调用的关键 API 集合”或“唯一特征 API”推导语义函数名
SEMANTIC_RULES = [
    ("sec_EnumerateDirEntries", {"FindFirstFileW", "FindNextFileW"}, "文件管理：单层枚举实验目录并排序"),
    ("sec_TerminateProcessByPid", {"OpenProcess", "TerminateProcess"}, "进程控制：按最小权限 0x100001 打开并终止目标进程"),
    ("sec_EnumerateProcesses", {"CreateToolhelp32Snapshot", "Process32FirstW", "QueryFullProcessImageNameW"}, "进程控制：快照枚举全系统活动进程与镜像路径"),
    ("sec_CaptureDesktopGdiV1", {"BitBlt"}, "屏幕监控 V1：GDI BitBlt 抓取主屏并转 JPEG"),
    ("sec_InjectMouseInput", {"SendInput"}, "屏幕监控：归一化坐标远程鼠标输入"),
    ("sec_KeylogV2_RawInput", {"RegisterRawInputDevices"}, "键盘记录 V2：注册 Raw Input 原始键盘输入"),
    ("sec_ServerAcceptWorker", {"accept"}, "正向监听工作线程：接受管理端连接并进入明示授权"),
    ("sec_HandleClientSession", {"getpeername", "getsockname"}, "管理会话主循环：明示授权、状态机切换与业务指令分发"),
]


def find_import_eas():
    found = {}

    def cb(ea, name, ordinal):
        if name:
            clean = name.split("@")[0]
            if clean in TARGET_APIS:
                found[clean] = ea
        return True

    qty = idaapi.get_import_module_qty()
    for i in range(qty):
        idaapi.enum_import_names(i, cb)
    return found


def safe_rename(ea, desired_name):
    cur = ida_name.get_name(ea) or ""
    if cur == desired_name:
        return desired_name
    if ida_name.set_name(ea, desired_name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
        return desired_name
    # 若重名则附带地址后缀
    fallback = f"{desired_name}_{ea:X}"
    if ida_name.set_name(ea, fallback, ida_name.SN_NOWARN | ida_name.SN_NOCHECK):
        return fallback
    return cur


def dump_func_disasm(func, max_insns=65):
    lines = []
    count = 0
    for head in idautils.FuncItems(func.start_ea):
        dis = ida_lines.tag_remove(idc.generate_disasm_line(head, 0))
        cmt = idc.get_cmt(head, 0) or ""
        suffix = f"   ; {cmt}" if cmt else ""
        lines.append(f"  0x{head:016X}: {dis}{suffix}")
        count += 1
        if count >= max_insns:
            lines.append(f"  ... (函数共 {func.size()} 字节，其余指令略，完整内容见 Agent.i64)")
            break
    return lines


def main():
    ida_auto.auto_wait()
    imports = find_import_eas()
    report_lines = []
    report_lines.append("=== Agent.exe (x64 MSVC) IDA Pro 自动逆向标注与定位报告 ===")
    report_lines.append(f"镜像基址: 0x{idaapi.get_imagebase():X}")
    report_lines.append(f"匹配到关键导入 API 数量: {len(imports)}")
    report_lines.append("")

    func_apis = defaultdict(set)
    annotated_pairs = set()

    for api_name, imp_ea in sorted(imports.items()):
        category, desc = TARGET_APIS[api_name]
        xrefs = list(ida_xref.XrefsTo(imp_ea, 0))
        report_lines.append(f"[API] {api_name:28s} @ 0x{imp_ea:X} | {category} | xrefs={len(xrefs)}")
        for xr in xrefs:
            call_ea = xr.frm
            idc.set_cmt(call_ea, f"[{category}] 调用 {api_name}: {desc}", 0)
            func = ida_funcs.get_func(call_ea)
            if func:
                f_ea = func.start_ea
                func_apis[f_ea].add(api_name)
                if (f_ea, category) not in annotated_pairs:
                    annotated_pairs.add((f_ea, category))
                    old_cmt = idc.get_func_cmt(f_ea, 1) or ""
                    tag = f"自动识别功能归属: {category} (含 {api_name})"
                    if tag not in old_cmt:
                        new_cmt = (old_cmt + "\n" + tag).strip()
                        idc.set_func_cmt(f_ea, new_cmt, 1)
                    report_lines.append(
                        f"    -> {ida_name.get_name(f_ea)} @ 0x{f_ea:X} (size={func.size()}B, call@0x{call_ea:X})"
                    )

    report_lines.append("")
    report_lines.append("=== 核心功能函数语义识别与重命名清单 ===")
    renamed_targets = []
    for f_ea, apis in sorted(func_apis.items()):
        func = ida_funcs.get_func(f_ea)
        if not func:
            continue
        matched_name = None
        matched_desc = None
        for sem_name, req_apis, sem_desc in SEMANTIC_RULES:
            if req_apis.issubset(apis):
                matched_name = sem_name
                matched_desc = sem_desc
                break
        if not matched_name:
            if "GetFinalPathNameByHandleW" in apis and "CreateFileW" in apis:
                matched_name = "sec_ResolveSandboxCanonicalPath"
                matched_desc = "文件管理-沙箱校验：通过内核最终路径核实未逃逸实验根目录"
            elif "MoveFileExW" in apis and "WriteFile" in apis:
                matched_name = "sec_HandleUploadAndAtomicCommit"
                matched_desc = "文件管理-上传写入：先写临时文件再 MoveFileExW 原子替换"
            elif "CreateProcessW" in apis:
                matched_name = "sec_CreateProcessWrapper"
                matched_desc = "进程控制/文件执行：CreateProcessW 创建新进程"

        if matched_name:
            final_name = safe_rename(f_ea, matched_name)
            old_cmt = idc.get_func_cmt(f_ea, 1) or ""
            header = f"【语义识别】{matched_desc}"
            if header not in old_cmt:
                idc.set_func_cmt(f_ea, (header + "\n" + old_cmt).strip(), 1)
            renamed_targets.append((final_name, f_ea, func, sorted(apis), matched_desc))
            report_lines.append(
                f"  - {final_name:34s} @ 0x{f_ea:016X} | size={func.size():4d}B | APIs={', '.join(sorted(apis))}"
            )

    # 补充导出“文件管理-目录遍历”与“进程控制-终止进程”两处代表性核心函数的真实 IDA 反汇编
    report_lines.append("")
    report_lines.append("=== 关键核心函数真实 IDA 反汇编片段（供拓展 1 指令级对比引用） ===")
    key_prefixes = ("sec_EnumerateDirEntries", "sec_TerminateProcessByPid", "sec_EnumerateProcesses")
    for final_name, f_ea, func, apis, desc in renamed_targets:
        if any(final_name.startswith(p) for p in key_prefixes):
            report_lines.append("")
            report_lines.append(f"--- {final_name} @ 0x{f_ea:016X} ({desc}) ---")
            report_lines.extend(dump_func_disasm(func, max_insns=65))

    out_report = os.environ.get("IDA_REPORT_PATH")
    if out_report:
        with open(out_report, "w", encoding="utf-8") as fp:
            fp.write("\n".join(report_lines) + "\n")

    print("\n".join(report_lines[:60]))
    print(f"=== IDA 标注完成：共标记 {len(annotated_pairs)} 处函数归属，重命名 {len(renamed_targets)} 个核心函数 ===")

    if os.environ.get("IDA_BATCH_EXIT") == "1":
        ida_pro.qexit(0)


if __name__ == "__main__":
    main()
