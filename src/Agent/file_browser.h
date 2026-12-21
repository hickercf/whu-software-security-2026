#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "file_list_codec.h"

namespace sec {

// 实验根目录沙箱与单层目录浏览器
// 安全不变量：
//   1. 未设置有效实验根目录前拒绝一切浏览请求。
//   2. 严格拦截绝对路径、UNC 路径、盘符、通配符与 ".." 路径穿越。
//   3. 逐段检查重解析点 (FILE_ATTRIBUTE_REPARSE_POINT)，关闭目录符号链接/联接点继续导航。
//   4. 纵深校验：通过 GetFinalPathNameByHandleW 验证最终内核路径必须位于实验根之内。
class ExperimentFileBrowser {
public:
    using EnumHookFn = std::function<bool(const std::wstring& full_dir,
                                          std::vector<FileListItem>& out_items,
                                          DWORD& out_win32_err)>;

    bool SetRootDir(const std::wstring& root_path, std::string& err);
    bool HasRoot() const;
    uint64_t GetRootVersion() const;
    std::wstring GetRootDisplayPath() const;
    std::string  GetRootDisplayPathUtf8() const;

    // 解析并校验相对目录，输出规范相对路径 (根目录统一为 ".")、完整本地路径及快照版本号
    bool ResolveRelativeDir(const std::string& raw_rel,
                            std::string& normalized_rel,
                            std::wstring& full_target_path,
                            std::string& err,
                            uint64_t* out_root_version = nullptr) const;

    // 解析并校验实验根目录内的普通文件（用于文件下载与远程执行），禁止越界与符号链接穿透
    bool ResolveRelativeFile(const std::string& raw_rel,
                             std::string& normalized_rel,
                             std::wstring& full_target_path,
                             std::string& err,
                             uint64_t* out_root_version = nullptr) const;

    // 仅枚举目标目录的直接子项（单层），并支持测试注入受控枚举失败
    bool EnumerateDirEntries(const std::wstring& full_target_path,
                             std::vector<FileListItem>& out_items,
                             DWORD& out_win32_err) const;

    // 仅供可控测试使用：模拟“Guard 放行后系统枚举失败”
    void SetEnumHookForTest(EnumHookFn hook);

private:
    mutable std::mutex mtx_;
    uint64_t           root_version_ = 0;
    std::wstring       root_display_;
    std::wstring       root_canonical_;
    EnumHookFn         enum_hook_;
};

// 规范化最终路径与包含关系判定辅助函数
bool GetCanonicalDirPath(const std::wstring& dir_path, std::wstring& out_canonical, DWORD& out_err);
bool IsSubPathOrEqualI(const std::wstring& child_canonical, const std::wstring& root_canonical);

} // namespace sec
