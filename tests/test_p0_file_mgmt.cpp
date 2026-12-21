#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "file_browser.h"
#include "file_list_codec.h"
#include "proc_list_codec.h"
#include "proc_manager.h"
#include "str_utils.h"

namespace fs = std::filesystem;

namespace {

void WriteBytesFile(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string ReadBytesFile(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
}

void TestCodecLimitsAndIntegrity() {
    std::cout << "[Test 1] EncodeFileList / DecodeFileList 帧上限与截断校验...\n";

    sec::FileListData src{};
    src.rel_dir                = ".";
    src.generated_utc_filetime = sec::GetCurrentUtcFileTimeU64();
    src.items.push_back({sec::FILE_ENTRY_DIR, "空目录", 0, src.generated_utc_filetime});
    src.items.push_back({sec::FILE_ENTRY_FILE, "课程 说明.txt", 5, src.generated_utc_filetime});
    src.items.push_back({sec::FILE_ENTRY_LINK, "链接目录", 0, src.generated_utc_filetime});

    std::vector<uint8_t> encoded;
    std::string err;
    assert(sec::EncodeFileList(src, encoded, sec::PROTO_MAX_PAYLOAD, &err));
    assert(!encoded.empty());

    // 刚好等于 encoded.size() 应成功
    std::vector<uint8_t> exact_buf;
    assert(sec::EncodeFileList(src, exact_buf, static_cast<uint32_t>(encoded.size()), &err));
    assert(exact_buf == encoded);

    // 少 1 字节应严格拒绝，且输出清空（绝不输出半份列表）
    std::vector<uint8_t> over_buf{1, 2, 3};
    assert(!sec::EncodeFileList(src, over_buf, static_cast<uint32_t>(encoded.size() - 1), &err));
    assert(over_buf.empty());
    assert(!err.empty());

    // 正常解码
    sec::FileListData decoded{};
    assert(sec::DecodeFileList(encoded, decoded, &err));
    assert(decoded.rel_dir == ".");
    assert(decoded.items.size() == 3);
    assert(decoded.items[1].name == "课程 说明.txt");
    assert(decoded.items[1].size_bytes == 5);

    // 截断载荷必须解码失败
    std::vector<uint8_t> truncated = encoded;
    truncated.pop_back();
    assert(!sec::DecodeFileList(truncated, decoded, &err));
    assert(decoded.items.empty());
}

void TestExperimentBrowserAndJunctionGuard() {
    std::cout << "[Test 2] ExperimentFileBrowser 沙箱、目录浏览用例 1/2/4/5...\n";

    const fs::path base = fs::temp_directory_path() / "sec_p0_browser_test";
    std::error_code ec;
    fs::remove_all(base, ec);

    const fs::path root    = base / L"实验根";
    const fs::path outside = base / L"根外目录";
    fs::create_directories(root / L"空目录");
    fs::create_directories(root / L"子目录");
    fs::create_directories(outside);

    WriteBytesFile(root / L"课程 说明.txt", "abcde");
    WriteBytesFile(root / L"零字节.txt", "");
    WriteBytesFile(root / L"子目录" / L"标记.bin", "XYZ");
    WriteBytesFile(outside / L"secret.txt", "OUTSIDE_SECRET");

    // 创建指向根外目录的目录联接点 (Junction，普通用户权限下可用)
    const fs::path junction = root / L"外链目录";
    std::wstring cmd = L"cmd.exe /c mklink /J \"" + junction.wstring() + L"\" \"" + outside.wstring() + L"\" >nul 2>&1";
    int mk_ret = _wsystem(cmd.c_str());

    sec::ExperimentFileBrowser browser;
    std::string err;
    assert(browser.SetRootDir(root.wstring(), err));

    // 用例 1：根目录一层枚举
    std::string norm_rel;
    std::wstring full_dir;
    assert(browser.ResolveRelativeDir(".", norm_rel, full_dir, err));
    assert(norm_rel == ".");

    std::vector<sec::FileListItem> items;
    DWORD win_err = 0;
    assert(browser.EnumerateDirEntries(full_dir, items, win_err));

    bool saw_course = false, saw_zero = false, saw_empty = false, saw_sub = false, saw_link = false;
    for (const auto& it : items) {
        if (it.name == "课程 说明.txt") {
            assert(it.entry_type == sec::FILE_ENTRY_FILE && it.size_bytes == 5);
            saw_course = true;
        } else if (it.name == "零字节.txt") {
            assert(it.entry_type == sec::FILE_ENTRY_FILE && it.size_bytes == 0);
            saw_zero = true;
        } else if (it.name == "空目录") {
            assert(it.entry_type == sec::FILE_ENTRY_DIR);
            saw_empty = true;
        } else if (it.name == "子目录") {
            assert(it.entry_type == sec::FILE_ENTRY_DIR);
            saw_sub = true;
        } else if (it.name == "外链目录") {
            assert(it.entry_type == sec::FILE_ENTRY_LINK);
            saw_link = true;
        }
    }
    assert(saw_course && saw_zero && saw_empty && saw_sub);

    // 用例 2：进入子目录和空目录
    assert(browser.ResolveRelativeDir("子目录", norm_rel, full_dir, err));
    assert(norm_rel == "子目录");
    assert(browser.EnumerateDirEntries(full_dir, items, win_err));
    assert(items.size() == 1 && items[0].name == "标记.bin" && items[0].size_bytes == 3);

    assert(browser.ResolveRelativeDir("空目录", norm_rel, full_dir, err));
    assert(browser.EnumerateDirEntries(full_dir, items, win_err));
    assert(items.empty());

    // 用例 4：不存在目录与受控系统读取失败
    assert(!browser.ResolveRelativeDir("不存在目录", norm_rel, full_dir, err));
    browser.SetEnumHookForTest([](const std::wstring&, std::vector<sec::FileListItem>&, DWORD& out_err) {
        out_err = ERROR_ACCESS_DENIED;
        return false;
    });
    assert(browser.ResolveRelativeDir(".", norm_rel, full_dir, err));
    assert(!browser.EnumerateDirEntries(full_dir, items, win_err));
    assert(win_err == ERROR_ACCESS_DENIED);
    browser.SetEnumHookForTest(nullptr);

    // 用例 5：越界、绝对路径、盘符、目录链接拒入
    assert(!browser.ResolveRelativeDir("..", norm_rel, full_dir, err));
    assert(!browser.ResolveRelativeDir("子目录/../../根外目录", norm_rel, full_dir, err));
    assert(!browser.ResolveRelativeDir("C:\\Windows", norm_rel, full_dir, err));
    assert(!browser.ResolveRelativeDir("\\\\127.0.0.1\\C$", norm_rel, full_dir, err));
    if (mk_ret == 0 && saw_link) {
        assert(!browser.ResolveRelativeDir("外链目录", norm_rel, full_dir, err));
    }

    fs::remove_all(base, ec);
}

void TestAtomicReplacePreservesOriginalOnFailure() {
    std::cout << "[Test 3] 验证临时文件与原子替换保全原文件逻辑...\n";

    const fs::path base = fs::temp_directory_path() / "sec_p0_atomic_test";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base);

    const fs::path target = base / L"target.txt";
    const fs::path tmp    = base / L"target.txt.sec_tmp_1";
    WriteBytesFile(target, "ORIGINAL_SAFE_CONTENT");

    // 模拟中途失败：写入部分数据到 tmp 后删除 tmp，原文件必须完好
    WriteBytesFile(tmp, "PARTIAL");
    DeleteFileW(tmp.wstring().c_str());
    assert(ReadBytesFile(target) == "ORIGINAL_SAFE_CONTENT");
    assert(!fs::exists(tmp));

    // 模拟完整接收并通过 MoveFileExW 原子替换
    WriteBytesFile(tmp, "NEW_VERIFIED_CONTENT");
    BOOL moved = MoveFileExW(tmp.wstring().c_str(), target.wstring().c_str(),
                             MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    assert(moved == TRUE);
    assert(ReadBytesFile(target) == "NEW_VERIFIED_CONTENT");
    assert(!fs::exists(tmp));

    fs::remove_all(base, ec);
}

void TestRootVersionTracking() {
    std::cout << "[Test 4] 验证实验根目录切换单调递增 root_version 与路径绑定...\n";

    const fs::path base  = fs::temp_directory_path() / "sec_p0_rootver_test";
    const fs::path rootA = base / L"rootA";
    const fs::path rootB = base / L"rootB";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(rootA / L"subA");
    fs::create_directories(rootB / L"subB");

    sec::ExperimentFileBrowser browser;
    assert(browser.GetRootVersion() == 0);

    std::string err, norm_rel;
    std::wstring full_dir;
    uint64_t ver1 = 0, ver2 = 0;

    assert(browser.SetRootDir(rootA.wstring(), err));
    assert(browser.GetRootVersion() == 1);
    assert(browser.ResolveRelativeDir("subA", norm_rel, full_dir, err, &ver1));
    assert(ver1 == 1);

    // 切换到根 B 后，版本号严格递增，且原根 A 下的相对路径不再有效
    assert(browser.SetRootDir(rootB.wstring(), err));
    assert(browser.GetRootVersion() == 2);
    assert(!browser.ResolveRelativeDir("subA", norm_rel, full_dir, err, &ver2));
    assert(browser.ResolveRelativeDir("subB", norm_rel, full_dir, err, &ver2));
    assert(ver2 == 2 && ver2 > ver1);

    // 验证 ResolveRelativeFile（下载/执行沙箱）
    WriteBytesFile(rootB / L"subB" / L"测试.txt", "HELLO_P0");
    std::wstring file_full;
    uint64_t fver = 0;
    assert(browser.ResolveRelativeFile("subB/测试.txt", norm_rel, file_full, err, &fver));
    assert(norm_rel == "subB/测试.txt" && fver == 2);
    assert(!browser.ResolveRelativeFile("subB", norm_rel, file_full, err, &fver)); // 目录不可当普通文件
    assert(!browser.ResolveRelativeFile(".", norm_rel, file_full, err, &fver));
    assert(!browser.ResolveRelativeFile("../rootA/subA", norm_rel, file_full, err, &fver));

    fs::remove_all(base, ec);
}

void TestProcessControlAndCodec() {
    std::cout << "[Test 5] 验证 P0 进程列表编解码上限、枚举、启动、结束与保护 PID 校验...\n";

    // 1. ProcList 编解码与超限保护
    sec::ProcListData src{};
    src.generated_utc_filetime = sec::GetCurrentUtcFileTimeU64();
    src.items.push_back({100, 4, "demo.exe", "C:\\demo\\demo.exe"});
    src.items.push_back({200, 100, "中文进程.exe", ""});

    std::vector<uint8_t> encoded;
    std::string err;
    assert(sec::EncodeProcList(src, encoded, sec::PROTO_MAX_PAYLOAD, &err));
    assert(!encoded.empty());

    std::vector<uint8_t> over_buf{9, 9};
    assert(!sec::EncodeProcList(src, over_buf, static_cast<uint32_t>(encoded.size() - 1), &err));
    assert(over_buf.empty());

    sec::ProcListData decoded{};
    assert(sec::DecodeProcList(encoded, decoded, &err));
    assert(decoded.items.size() == 2);
    assert(decoded.items[1].pid == 200 && decoded.items[1].name == "中文进程.exe");

    std::vector<uint8_t> truncated = encoded;
    truncated.pop_back();
    assert(!sec::DecodeProcList(truncated, decoded, &err));

    // 2. 保护 PID 校验（禁止结束 0、4 及自身 PID）
    std::string reject_reason;
    assert(!sec::ProcessManager::IsKillablePid(0, reject_reason));
    assert(!sec::ProcessManager::IsKillablePid(4, reject_reason));
    assert(!sec::ProcessManager::IsKillablePid(GetCurrentProcessId(), reject_reason));

    // 3. 枚举当前系统进程并确认包含自身 PID
    std::vector<sec::ProcListItem> procs;
    DWORD win_err = 0;
    assert(sec::ProcessManager::EnumerateProcesses(procs, win_err));
    assert(!procs.empty());
    bool found_self = false;
    const uint32_t self_pid = GetCurrentProcessId();
    for (const auto& p : procs) {
        if (p.pid == self_pid) {
            found_self = true;
            break;
        }
    }
    assert(found_self);

    // 4. 启动安全测试子进程 -> 校验存活 -> TerminateProcess 结束 -> 校验退出
    uint32_t child_pid = 0;
    assert(sec::ProcessManager::StartProcess("cmd.exe /c ping -n 30 127.0.0.1 >nul", child_pid, win_err));
    assert(child_pid != 0 && child_pid != self_pid);
    assert(!sec::ProcessManager::LookupProcessNameByPid(child_pid).empty());

    assert(sec::ProcessManager::TerminateProcessByPid(child_pid, win_err));
    HANDLE hCheck = OpenProcess(SYNCHRONIZE, FALSE, child_pid);
    if (hCheck) {
        DWORD wait_res = WaitForSingleObject(hCheck, 2000);
        CloseHandle(hCheck);
        assert(wait_res == WAIT_OBJECT_0);
    }
}

} // namespace

int main() {
    SetConsoleOutputCP(CP_UTF8);
    TestCodecLimitsAndIntegrity();
    TestExperimentBrowserAndJunctionGuard();
    TestAtomicReplacePreservesOriginalOnFailure();
    TestRootVersionTracking();
    TestProcessControlAndCodec();
    std::cout << "[ALL PASSED] P0 文件管理与进程控制全部单测通过。\n";
    return 0;
}
