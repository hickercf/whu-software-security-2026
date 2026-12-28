# -*- coding: utf-8 -*-
"""
IDAPython 自动逆向辅助标注脚本（适配 IDA Pro 7.x / 8.x / 9.x，目标：bin/x64/Agent.exe）
用途：
  1. 扫描本组 Agent.exe 导入表中与“文件管理”、“进程控制”、“屏幕监控”、“键盘记录”相关的关键 Win32 API；
  2. 通过交叉引用 (XrefsTo) 自动定位调用点所在函数，为其添加中文功能分类注释与调用点备注；
  3. 打印汇总清单，便于人工逐函数重命名并保存为交付物 Agent.i64。
使用方式：
  在 IDA Pro (64-bit) 中打开无符号 bin\\x64\\Agent.exe，等待自动分析完成后，
  执行 File -> Script file... 选择本脚本即可。
"""

import ida_funcs
import ida_name
import ida_xref
import idaapi
import idc

TARGET_APIS = {
    # 模块 A：文件管理
    "FindFirstFileW": ("文件管理-目录遍历", "开始枚举实验目录直接子项 (单层)"),
    "FindNextFileW": ("文件管理-目录遍历", "继续遍历目录子项"),
    "GetFinalPathNameByHandleW": ("文件管理-沙箱校验", "内核最终路径校验，防止目录越界与链接逃逸"),
    "CreateFileW": ("文件管理-读写", "打开或创建临时文件/目标文件"),
    "MoveFileExW": ("文件管理-原子提交", "MOVEFILE_REPLACE_EXISTING 原子替换目标文件"),
    # 模块 B：进程控制
    "CreateToolhelp32Snapshot": ("进程控制-快照枚举", "TH32CS_SNAPPROCESS 枚举活动进程"),
    "Process32FirstW": ("进程控制-快照枚举", "读取进程快照首项"),
    "QueryFullProcessImageNameW": ("进程控制-路径查询", "获取目标进程完整镜像路径"),
    "OpenProcess": ("进程控制-句柄打开", "PROCESS_TERMINATE|SYNCHRONIZE (0x100001) 打开目标进程"),
    "TerminateProcess": ("进程控制-终止进程", "终止指定目标进程"),
    "CreateProcessW": ("进程控制/文件执行", "启动新进程或执行实验根目录内程序"),
    # 模块 C/D：P1 屏幕监控与键盘记录
    "BitBlt": ("屏幕监控-V1抓屏", "GDI 屏幕位图拷贝"),
    "SendInput": ("屏幕监控-鼠标控制", "归一化坐标远程鼠标注入"),
    "RegisterRawInputDevices": ("键盘记录-V2原始输入", "注册 RIDEV_INPUTSINK 键盘原始输入通道"),
}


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


def main():
    imports = find_import_eas()
    print("=== Agent.exe 关键功能 API 逆向自动标注开始 ===")
    annotated_funcs = set()

    for api_name, imp_ea in sorted(imports.items()):
        category, desc = TARGET_APIS[api_name]
        xrefs = list(ida_xref.XrefsTo(imp_ea, 0))
        print(f"[API] {api_name} @ 0x{imp_ea:X} | 分类={category} | 交叉引用数={len(xrefs)}")
        for xr in xrefs:
            call_ea = xr.frm
            idc.set_cmt(call_ea, f"[{category}] 调用 {api_name}: {desc}", 0)
            func = ida_funcs.get_func(call_ea)
            if func:
                f_ea = func.start_ea
                if (f_ea, category) not in annotated_funcs:
                    annotated_funcs.add((f_ea, category))
                    old_cmt = idc.get_func_cmt(f_ea, 1) or ""
                    tag = f"自动识别功能归属: {category} (含 {api_name})"
                    if tag not in old_cmt:
                        new_cmt = (old_cmt + "\n" + tag).strip()
                        idc.set_func_cmt(f_ea, new_cmt, 1)
                    print(f"    -> 函数 {ida_name.get_name(f_ea)} @ 0x{f_ea:X} (调用点 0x{call_ea:X})")

    print(f"=== 标注完成，共标记 {len(annotated_funcs)} 处函数功能归属，请人工复核后保存 .i64 ===")


if __name__ == "__main__":
    main()
