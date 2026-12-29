// IDA Pro 原生 IDC 自动逆向标注脚本（零外部 Python 依赖，适配 IDA 7.x / 8.x / 9.x）
// 目标：本组 bin\x64\Agent.exe，自动定位文件管理、进程控制、网络明示提醒与 P1 模块，
// 添加调用点/函数注释、按唯一特征精准重命名全部核心函数并导出精确虚拟地址清单。

#include <idc.idc>

static rename_and_comment(fp, ea, name, desc) {
    auto f_ea, f_end, old_cmt;
    f_ea = get_func_attr(ea, FUNCATTR_START);
    if (f_ea == BADADDR) return;
    f_end = get_func_attr(ea, FUNCATTR_END);
    set_name(f_ea, name, SN_NOWARN);
    old_cmt = get_func_cmt(f_ea, 1);
    if (old_cmt == "" || strstr(old_cmt, desc) == -1) {
        if (old_cmt == "") set_func_cmt(f_ea, desc, 1);
        else set_func_cmt(f_ea, desc + "\n" + old_cmt, 1);
    }
    fprintf(fp, "  [FUNC] %-32s @ 0x%016X (size=%4dB) | %s\n", name, f_ea, f_end - f_ea, desc);
}

static annotate_api(fp, api_name, category, desc) {
    auto ea, xr, f_ea, f_end, f_name, old_cmt, tag, cnt;
    ea = get_name_ea_simple(api_name);
    if (ea == BADADDR) {
        ea = get_name_ea_simple("__imp_" + api_name);
    }
    if (ea == BADADDR) {
        fprintf(fp, "[MISS] %s\n", api_name);
        return 0;
    }

    cnt = 0;
    for (xr = get_first_dref_to(ea); xr != BADADDR; xr = get_next_dref_to(ea, xr)) {
        if (!is_code(get_flags(xr))) continue;
        set_cmt(xr, sprintf("[%s] 调用 %s: %s", category, api_name, desc), 0);
        f_ea = get_func_attr(xr, FUNCATTR_START);
        if (f_ea != BADADDR) {
            f_end = get_func_attr(xr, FUNCATTR_END);
            old_cmt = get_func_cmt(f_ea, 1);
            tag = sprintf("[%s] 关键调用: %s", category, api_name);
            if (old_cmt == "" || strstr(old_cmt, tag) == -1) {
                if (old_cmt == "") set_func_cmt(f_ea, tag, 1);
                else set_func_cmt(f_ea, old_cmt + "\n" + tag, 1);
            }
            f_name = get_func_name(f_ea);
            fprintf(fp, "  [XREF] %-26s @ 0x%X -> %-30s @ 0x%X (call@0x%X) | %s\n",
                    api_name, ea, f_name, f_ea, xr, category);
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
                tag = sprintf("[%s] 关键调用: %s", category, api_name);
                if (old_cmt == "" || strstr(old_cmt, tag) == -1) {
                    if (old_cmt == "") set_func_cmt(f_ea, tag, 1);
                    else set_func_cmt(f_ea, old_cmt + "\n" + tag, 1);
                }
                f_name = get_func_name(f_ea);
                fprintf(fp, "  [XREF] %-26s @ 0x%X -> %-30s @ 0x%X (call@0x%X) | %s\n",
                        api_name, ea, f_name, f_ea, xr, category);
                cnt = cnt + 1;
            }
        }
    }
    return cnt;
}

static dump_func_asm(fp, func_name, max_lines) {
    auto ea, cur, end_ea, n, dis, cmt;
    ea = get_name_ea_simple(func_name);
    if (ea == BADADDR) return;
    end_ea = get_func_attr(ea, FUNCATTR_END);
    fprintf(fp, "\n--- %s @ 0x%X (size=%dB) ---\n", func_name, ea, end_ea - ea);
    cur = ea;
    n = 0;
    while (cur != BADADDR && cur < end_ea && n < max_lines) {
        dis = generate_disasm_line(cur, 0);
        cmt = get_cmt(cur, 0);
        if (cmt != "") {
            fprintf(fp, "  0x%016X: %-46s ; %s\n", cur, dis, cmt);
        } else {
            fprintf(fp, "  0x%016X: %s\n", cur, dis);
        }
        cur = next_head(cur, end_ea);
        n = n + 1;
    }
    if (cur < end_ea) {
        fprintf(fp, "  ... (其余指令见 Agent.i64 数据库)\n");
    }
}

static main() {
    auto fp, total;
    auto_wait();

    fp = fopen("reverse_analysis\\ida_agent_report.txt", "w");
    fprintf(fp, "=== 本组 Agent.exe (x64 MSVC) IDA Pro 8.3 真实逆向定位与注释报告 ===\n");
    fprintf(fp, "数据库基址: 0x%X\n", get_imagebase());
    fprintf(fp, "入口 WinMain: 0x%X\n\n", get_name_ea_simple("WinMain"));

    // 1. 为全部已精确核验的 18 个核心模块函数赋予语义名称与完整中文说明
    fprintf(fp, "【一、核心业务函数定位与命名汇总（已写入 Agent.i64）】\n");
    // P0 模块 1：文件管理
    rename_and_comment(fp, 0x14002F9F0, "sec_EnumerateDirEntries",    "【P0文件管理】ExperimentFileBrowser::EnumerateDirEntries 单层目录遍历并按类型字典序排序");
    rename_and_comment(fp, 0x14002EE60, "sec_ResolveRelativeFile",    "【P0文件管理】ExperimentFileBrowser::ResolveRelativeFile 沙箱相对文件路径与符号链接拦截校验");
    rename_and_comment(fp, 0x14002FEB0, "sec_GetCanonicalDirPath",    "【P0文件管理】GetCanonicalDirPath 调用 GetFinalPathNameByHandleW 获取内核规范路径");
    rename_and_comment(fp, 0x140003B50, "sec_HandleUploadCommand",    "【P0文件管理】HandleUploadCommand 分片上传：先写 .sec_tmp_* 临时文件再 MoveFileExW 原子替换");
    rename_and_comment(fp, 0x140007690, "sec_HandleFileDownload",     "【P0文件管理】HandleFileDownloadCommand 分片读取沙箱文件回传管理端");
    rename_and_comment(fp, 0x14002C390, "sec_ReplaceFileAtomically",  "【拓展2-V2文件】ReplaceFileAtomically 原生写入完成后原子替换目标文件");
    // P0 模块 2：进程控制
    rename_and_comment(fp, 0x1400341A0, "sec_EnumerateProcesses",     "【P0进程控制】ProcessManager::EnumerateProcesses 快照枚举系统活动进程及镜像路径");
    rename_and_comment(fp, 0x140034520, "sec_LookupProcessNameByPid", "【P0进程控制】ProcessManager::LookupProcessNameByPid 按 PID 反查进程名称用于审计");
    rename_and_comment(fp, 0x1400346A0, "sec_StartProcess",           "【P0进程控制】ProcessManager::StartProcess 通过 CreateProcessW 启动远程进程");
    rename_and_comment(fp, 0x140034910, "sec_ExecuteFile",            "【P0文件执行】ProcessManager::ExecuteFile 执行实验根目录内可执行文件");
    rename_and_comment(fp, 0x140034A40, "sec_TerminateProcessByPid",  "【P0进程控制】ProcessManager::TerminateProcessByPid 以最小权限 0x100001 打开并终止目标进程");
    // 正向连接、明示授权与防护协作
    rename_and_comment(fp, 0x1400119A0, "sec_ServerAcceptWorker",     "【正向监听】ServerAcceptWorker 监听 127.0.0.1:9527 并接受管理端 TCP 连接");
    rename_and_comment(fp, 0x14002DDA0, "sec_GetPeerEndpoint",        "【明示提醒】GetPeerEndpoint 调用 getpeername 获取内核验证的真实管理端 IP/端口");
    rename_and_comment(fp, 0x14002DE30, "sec_GetLocalEndpoint",       "【明示提醒】GetLocalEndpoint 调用 getsockname 获取被管理端本地 IP/服务端口");
    rename_and_comment(fp, 0x140001B40, "sec_QueryGuard",             "【防护协作】QueryGuard 通过 \\\\.\\pipe\\SecGuardPipe 同步询问 Guard 裁决（Fail-Closed）");
    // P1 屏幕监控与键盘记录
    rename_and_comment(fp, 0x140023C80, "sec_CaptureDesktopGdiV1",    "【P1屏幕监控V1】CaptureGdi 调用 BitBlt 捕获主屏并转 JPEG");
    rename_and_comment(fp, 0x140022930, "sec_InjectMouseInput",       "【P1鼠标控制】InjectMouseInput 调用 SendInput 注入归一化远程鼠标事件");
    rename_and_comment(fp, 0x140027DA0, "sec_KeylogV2_RawInput",      "【P1键盘记录V2】注册 RegisterRawInputDevices(RIDEV_INPUTSINK) 捕获键盘原始输入");

    // 2. 自动为所有目标 Win32 API 交叉引用添加中文调用点注释
    fprintf(fp, "\n【二、关键 Win32 API 导入交叉引用自动标注明细】\n");
    total = 0;
    total = total + annotate_api(fp, "FindFirstFileW",             "文件管理-目录遍历",   "单层枚举实验目录直接子项");
    total = total + annotate_api(fp, "FindNextFileW",              "文件管理-目录遍历",   "继续遍历目录子项");
    total = total + annotate_api(fp, "GetFinalPathNameByHandleW",  "文件管理-沙箱校验",   "内核规范路径校验防止越界与链接逃逸");
    total = total + annotate_api(fp, "CreateFileW",                "文件管理-文件I/O与管道", "打开目标/临时文件或连接Guard命名管道");
    total = total + annotate_api(fp, "ReadFile",                   "文件管理-读取",       "分片读取下载文件或读取Guard裁决");
    total = total + annotate_api(fp, "WriteFile",                  "文件管理-写入",       "分片写入临时文件或发送Guard请求");
    total = total + annotate_api(fp, "MoveFileExW",                "文件管理-原子提交",   "MOVEFILE_REPLACE_EXISTING原子替换保全原文件");
    total = total + annotate_api(fp, "DeleteFileW",                "文件管理-临时文件清理", "上传失败或中断时删除临时文件");
    total = total + annotate_api(fp, "CreateToolhelp32Snapshot",   "进程控制-快照枚举",   "TH32CS_SNAPPROCESS创建系统进程快照");
    total = total + annotate_api(fp, "Process32FirstW",            "进程控制-快照枚举",   "读取进程快照首项");
    total = total + annotate_api(fp, "Process32NextW",             "进程控制-快照枚举",   "遍历进程快照后续项");
    total = total + annotate_api(fp, "QueryFullProcessImageNameW", "进程控制-路径查询",   "获取进程完整镜像路径");
    total = total + annotate_api(fp, "OpenProcess",                "进程控制-句柄打开",   "以最小权限打开目标进程");
    total = total + annotate_api(fp, "TerminateProcess",           "进程控制-终止进程",   "终止目标PID进程");
    total = total + annotate_api(fp, "CreateProcessW",             "进程控制/文件执行",   "远程启动进程或执行实验目录内文件");
    total = total + annotate_api(fp, "accept",                     "网络通信-正向监听",   "接收来自Controller的正向TCP连接");
    total = total + annotate_api(fp, "getpeername",                "明示提醒-来源验证",   "由内核Socket获取真实管理端IP和端口");
    total = total + annotate_api(fp, "getsockname",                "明示提醒-本地端点",   "获取被管理端本地监听IP和端口");
    total = total + annotate_api(fp, "BitBlt",                     "屏幕监控-V1抓屏",     "GDI BitBlt捕获主桌面位图");
    total = total + annotate_api(fp, "SendInput",                  "屏幕监控-鼠标控制",   "归一化坐标注入远程鼠标事件");
    total = total + annotate_api(fp, "RegisterRawInputDevices",    "键盘记录-V2原始输入", "注册RIDEV_INPUTSINK键盘原始输入");

    fprintf(fp, "\n共自动标注关键 API 调用点: %d 处\n", total);

    // 3. 导出拓展 1 代表性核心函数的真实 IDA 反汇编
    fprintf(fp, "\n【三、关键核心函数真实 IDA 8.3 反汇编片段】\n");
    dump_func_asm(fp, "sec_TerminateProcessByPid", 60);
    dump_func_asm(fp, "sec_EnumerateProcesses", 45);
    dump_func_asm(fp, "sec_EnumerateDirEntries", 45);

    fclose(fp);
    qexit(0);
}
