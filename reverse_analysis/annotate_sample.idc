// 通用 IDA Pro 8.3 原生 IDC 静态逆向标注与对比提取脚本（适配拓展 1 外部开源远程管理对比样本）
// 通过环境变量 IDA_SAMPLE_TAG 和 IDA_OUT_REPORT 指定样本名与输出路径（兼容直接运行）

#include <idc.idc>

static find_api_ea(api_name) {
    auto ea;
    ea = get_name_ea_simple(api_name);
    if (ea == BADADDR) ea = get_name_ea_simple("__imp_" + api_name);
    if (ea == BADADDR) ea = get_name_ea_simple("_" + api_name);
    return ea;
}

static annotate_one(fp, api_name, category, desc, rename_prefix) {
    auto ea, xr, f_ea, f_end, f_name, old_cmt, tag, cnt, renamed;
    ea = find_api_ea(api_name);
    if (ea == BADADDR) return 0;

    cnt = 0;
    renamed = 0;
    for (xr = get_first_dref_to(ea); xr != BADADDR; xr = get_next_dref_to(ea, xr)) {
        if (!is_code(get_flags(xr))) continue;
        set_cmt(xr, sprintf("[%s] 调用 %s: %s", category, api_name, desc), 0);
        f_ea = get_func_attr(xr, FUNCATTR_START);
        if (f_ea != BADADDR) {
            f_end = get_func_attr(xr, FUNCATTR_END);
            old_cmt = get_func_cmt(f_ea, 1);
            tag = sprintf("[%s] 关键调用: %s (%s)", category, api_name, desc);
            if (old_cmt == "" || strstr(old_cmt, tag) == -1) {
                if (old_cmt == "") set_func_cmt(f_ea, tag, 1);
                else set_func_cmt(f_ea, old_cmt + "\n" + tag, 1);
            }
            if (rename_prefix != "" && renamed == 0) {
                f_name = get_func_name(f_ea);
                if (strstr(f_name, "sub_") == 0) {
                    set_name(f_ea, rename_prefix, SN_NOWARN);
                    renamed = 1;
                }
            }
            f_name = get_func_name(f_ea);
            if (cnt < 8) {
                fprintf(fp, "  [XREF] %-26s @ 0x%X -> %-34s @ 0x%X (size=%dB, call@0x%X) | %s\n",
                        api_name, ea, f_name, f_ea, f_end - f_ea, xr, category);
            }
            cnt = cnt + 1;
        }
    }
    if (cnt == 0) {
        for (xr = get_first_cref_to(ea); xr != BADADDR; xr = get_next_cref_to(ea, xr)) {
            if (!is_code(get_flags(xr))) continue;
            set_cmt(xr, sprintf("[%s] 调用 %s: %s", category, api_name, desc), 0);
            f_ea = get_func_attr(xr, FUNCATTR_START);
            if (f_ea != BADADDR) {
                f_end = get_func_attr(xr, FUNCATTR_END);
                old_cmt = get_func_cmt(f_ea, 1);
                tag = sprintf("[%s] 关键调用: %s (%s)", category, api_name, desc);
                if (old_cmt == "" || strstr(old_cmt, tag) == -1) {
                    if (old_cmt == "") set_func_cmt(f_ea, tag, 1);
                    else set_func_cmt(f_ea, old_cmt + "\n" + tag, 1);
                }
                if (rename_prefix != "" && renamed == 0) {
                    f_name = get_func_name(f_ea);
                    if (strstr(f_name, "sub_") == 0) {
                        set_name(f_ea, rename_prefix, SN_NOWARN);
                        renamed = 1;
                    }
                }
                f_name = get_func_name(f_ea);
                if (cnt < 8) {
                    fprintf(fp, "  [XREF] %-26s @ 0x%X -> %-34s @ 0x%X (size=%dB, call@0x%X) | %s\n",
                            api_name, ea, f_name, f_ea, f_end - f_ea, xr, category);
                }
                cnt = cnt + 1;
            }
        }
    }
    if (cnt > 8) {
        fprintf(fp, "  ... (%s 共有 %d 处交叉引用，完整列表见 .i64)\n", api_name, cnt);
    }
    return cnt;
}

static dump_around_api(fp, api_name, max_before, max_after) {
    auto ea, xr, f_ea, f_end, f_name, cur, start_ea, n, dis, cmt;
    ea = find_api_ea(api_name);
    if (ea == BADADDR) return;

    xr = get_first_dref_to(ea);
    while (xr != BADADDR && !is_code(get_flags(xr))) xr = get_next_dref_to(ea, xr);
    if (xr == BADADDR) {
        xr = get_first_cref_to(ea);
        while (xr != BADADDR && !is_code(get_flags(xr))) xr = get_next_cref_to(ea, xr);
    }
    if (xr == BADADDR) return;

    f_ea = get_func_attr(xr, FUNCATTR_START);
    if (f_ea == BADADDR) return;
    f_end = get_func_attr(xr, FUNCATTR_END);
    f_name = get_func_name(f_ea);

    fprintf(fp, "\n--- 关键调用上下文: %s -> 函数 %s @ 0x%X (size=%dB, call@0x%X) ---\n",
            api_name, f_name, f_ea, f_end - f_ea, xr);
    cur = xr;
    n = 0;
    while (n < max_before && cur > f_ea) {
        cur = prev_head(cur, f_ea);
        if (cur == BADADDR) { cur = f_ea; break; }
        n = n + 1;
    }
    start_ea = cur;
    n = 0;
    while (cur != BADADDR && cur < f_end && n < (max_before + max_after + 1)) {
        dis = generate_disasm_line(cur, 0);
        cmt = get_cmt(cur, 0);
        if (cmt != "") fprintf(fp, "  0x%016X: %-46s ; %s\n", cur, dis, cmt);
        else fprintf(fp, "  0x%016X: %s\n", cur, dis);
        cur = next_head(cur, f_end);
        n = n + 1;
    }
}

static main() {
    auto fp, out_path, tag, total;
    auto_wait();

    out_path = "reverse_analysis\\ida_external_report.txt";
    fp = fopen(out_path, "w");
    fprintf(fp, "=== 外部对比样本 IDA Pro 8.3 静态逆向定位与注释报告 ===\n");
    fprintf(fp, "输入文件: %s\n", get_input_file_path());
    fprintf(fp, "镜像基址: 0x%X\n\n", get_imagebase());

    total = 0;
    fprintf(fp, "【一、文件管理模块关键 API 定位】\n");
    total = total + annotate_one(fp, "FindFirstFileW",     "文件管理-目录遍历", "枚举目录首项(宽字符)", "ext_FileList_FindFirstW");
    total = total + annotate_one(fp, "FindFirstFileExW",   "文件管理-目录遍历", "扩展枚举目录首项(宽字符)", "ext_FileList_FindFirstExW");
    total = total + annotate_one(fp, "FindFirstFileA",     "文件管理-目录遍历", "枚举目录首项(ANSI)", "ext_FileList_FindFirstA");
    total = total + annotate_one(fp, "FindNextFileW",      "文件管理-目录遍历", "继续遍历目录后续项", "");
    total = total + annotate_one(fp, "FindNextFileA",      "文件管理-目录遍历", "继续遍历目录后续项(ANSI)", "");
    total = total + annotate_one(fp, "CreateFileW",        "文件管理-读写",     "打开或创建远程管理目标文件", "");
    total = total + annotate_one(fp, "MoveFileExW",        "文件管理-移动替换", "移动或替换文件", "ext_File_MoveExW");
    total = total + annotate_one(fp, "DeleteFileW",        "文件管理-删除",     "删除目标文件", "");
    total = total + annotate_one(fp, "CreateDirectoryW",   "文件管理-建目录",   "创建远程目录", "");

    fprintf(fp, "\n【二、进程控制模块关键 API 定位】\n");
    total = total + annotate_one(fp, "CreateToolhelp32Snapshot",   "进程控制-快照枚举", "创建系统进程快照", "ext_ProcList_Snapshot");
    total = total + annotate_one(fp, "Process32FirstW",            "进程控制-快照枚举", "读取进程快照首项(宽字符)", "");
    total = total + annotate_one(fp, "Process32First",             "进程控制-快照枚举", "读取进程快照首项(ANSI)", "");
    total = total + annotate_one(fp, "Process32NextW",             "进程控制-快照枚举", "遍历后续进程(宽字符)", "");
    total = total + annotate_one(fp, "EnumProcesses",              "进程控制-PSAPI枚举","通过PSAPI枚举PID列表", "ext_ProcList_EnumProcs");
    total = total + annotate_one(fp, "QueryFullProcessImageNameW", "进程控制-路径查询", "获取进程完整镜像路径", "");
    total = total + annotate_one(fp, "OpenProcess",                "进程控制-打开句柄", "按指定权限打开目标进程", "ext_Proc_OpenProcess");
    total = total + annotate_one(fp, "TerminateProcess",           "进程控制-终止进程", "强制终止指定进程", "ext_Proc_Terminate");
    total = total + annotate_one(fp, "CreateProcessW",             "进程控制-启动进程", "创建新进程", "ext_Proc_CreateW");
    total = total + annotate_one(fp, "CreateProcessAsUserW",       "进程控制-用户态启动","在指定用户会话中启动进程", "ext_Proc_CreateAsUserW");

    fprintf(fp, "\n共自动标注交叉引用: %d 处\n", total);

    fprintf(fp, "\n【三、关键功能真实反汇编上下文片段】\n");
    dump_around_api(fp, "FindFirstFileW", 12, 14);
    dump_around_api(fp, "FindFirstFileExW", 12, 14);
    dump_around_api(fp, "CreateToolhelp32Snapshot", 10, 14);
    dump_around_api(fp, "TerminateProcess", 14, 10);
    dump_around_api(fp, "OpenProcess", 12, 12);

    fclose(fp);
    qexit(0);
}
