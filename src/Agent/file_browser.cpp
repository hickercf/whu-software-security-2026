#include "file_browser.h"

#include <algorithm>
#include <cwctype>

#include "str_utils.h"

namespace sec {

namespace {

std::wstring ToLowerCopy(std::wstring s) {
    for (auto& ch : s) {
        ch = static_cast<wchar_t>(std::towlower(ch));
    }
    return s;
}

std::wstring TrimTrailingBackslashes(std::wstring s) {
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) {
        s.pop_back();
    }
    // 处理 "\\?\C:\dir\" 或普通相对形式
    while (!s.empty() && s.back() == L'\\') {
        // 保留形如 "C:\" 或 "\\?\C:\" 的盘符根反斜杠
        if (s.size() == 3 && s[1] == L':') break;
        if (s.size() == 7 && s.rfind(L"\\\\?\\", 0) == 0 && s[5] == L':') break;
        s.pop_back();
    }
    return s;
}

bool SplitAndValidateRelativeSegments(const std::string& raw_rel,
                                      std::vector<std::string>& out_segments,
                                      std::string& err) {
    out_segments.clear();
    if (raw_rel.empty()) {
        err = "相对路径不能为空（根目录请使用 \".\"）";
        return false;
    }

    for (unsigned char ch : raw_rel) {
        if (ch < 0x20 || ch == '<' || ch == '>' || ch == ':' ||
            ch == '"' || ch == '|' || ch == '?' || ch == '*') {
            err = "相对路径包含非法字符（禁止盘符、通配符或控制字符）";
            return false;
        }
    }

    if (raw_rel[0] == '/' || raw_rel[0] == '\\') {
        err = "禁止使用绝对路径或 UNC 路径，请传入相对实验根目录的路径";
        return false;
    }

    size_t i = 0;
    while (i < raw_rel.size()) {
        while (i < raw_rel.size() && (raw_rel[i] == '/' || raw_rel[i] == '\\')) {
            ++i;
        }
        if (i >= raw_rel.size()) break;

        size_t next = i;
        while (next < raw_rel.size() && raw_rel[next] != '/' && raw_rel[next] != '\\') {
            ++next;
        }
        std::string seg = raw_rel.substr(i, next - i);
        i = next;

        if (seg == ".") {
            continue;
        }
        if (seg == "..") {
            err = "禁止使用 \"..\" 越界访问实验根目录之外";
            return false;
        }
        out_segments.push_back(std::move(seg));
    }

    return true;
}

} // namespace

bool GetCanonicalDirPath(const std::wstring& dir_path, std::wstring& out_canonical, DWORD& out_err) {
    out_canonical.clear();
    out_err = ERROR_SUCCESS;

    HANDLE hDir = CreateFileW(
        dir_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);

    if (hDir == INVALID_HANDLE_VALUE) {
        out_err = GetLastError();
        return false;
    }

    DWORD needed = GetFinalPathNameByHandleW(hDir, nullptr, 0, FILE_NAME_NORMALIZED);
    if (needed == 0) {
        out_err = GetLastError();
        CloseHandle(hDir);
        return false;
    }

    std::wstring buf(needed, L'\0');
    DWORD written = GetFinalPathNameByHandleW(hDir, buf.data(), needed, FILE_NAME_NORMALIZED);
    CloseHandle(hDir);
    if (written == 0 || written >= needed) {
        out_err = GetLastError();
        return false;
    }
    buf.resize(written);
    out_canonical = TrimTrailingBackslashes(std::move(buf));
    return true;
}

bool IsSubPathOrEqualI(const std::wstring& child_canonical, const std::wstring& root_canonical) {
    const std::wstring child = ToLowerCopy(TrimTrailingBackslashes(child_canonical));
    const std::wstring root  = ToLowerCopy(TrimTrailingBackslashes(root_canonical));
    if (child == root) return true;
    if (child.size() <= root.size()) return false;
    if (child.compare(0, root.size(), root) != 0) return false;
    if (root.back() == L'\\') return true;
    return child[root.size()] == L'\\';
}

bool ExperimentFileBrowser::SetRootDir(const std::wstring& root_path, std::string& err) {
    if (root_path.empty()) {
        err = "实验根目录不能为空";
        return false;
    }

    DWORD attrs = GetFileAttributesW(root_path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        err = "实验根目录不存在，GetLastError=" + std::to_string(GetLastError());
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        err = "实验根路径不是一个目录";
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        err = "首版禁止将目录链接/联接点设为实验根目录";
        return false;
    }

    wchar_t full_buf[MAX_PATH * 4]{};
    DWORD full_len = GetFullPathNameW(root_path.c_str(), static_cast<DWORD>(std::size(full_buf)), full_buf, nullptr);
    if (full_len == 0 || full_len >= std::size(full_buf)) {
        err = "无法规范化实验根目录路径";
        return false;
    }

    std::wstring canonical;
    DWORD canon_err = 0;
    if (!GetCanonicalDirPath(full_buf, canonical, canon_err)) {
        err = "无法解析实验根目录真实路径，GetLastError=" + std::to_string(canon_err);
        return false;
    }

    std::lock_guard<std::mutex> lk(mtx_);
    ++root_version_;
    root_display_   = TrimTrailingBackslashes(full_buf);
    root_canonical_ = std::move(canonical);
    return true;
}

bool ExperimentFileBrowser::HasRoot() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return !root_canonical_.empty();
}

uint64_t ExperimentFileBrowser::GetRootVersion() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return root_version_;
}

std::wstring ExperimentFileBrowser::GetRootDisplayPath() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return root_display_;
}

std::string ExperimentFileBrowser::GetRootDisplayPathUtf8() const {
    return WideToUtf8(GetRootDisplayPath());
}

bool ExperimentFileBrowser::ResolveRelativeDir(const std::string& raw_rel,
                                               std::string& normalized_rel,
                                               std::wstring& full_target_path,
                                               std::string& err,
                                               uint64_t* out_root_version) const {
    std::wstring root_disp;
    std::wstring root_canon;
    uint64_t snap_ver = 0;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        root_disp  = root_display_;
        root_canon = root_canonical_;
        snap_ver   = root_version_;
    }

    if (out_root_version) {
        *out_root_version = snap_ver;
    }

    if (root_canon.empty()) {
        err = "被管理端尚未选定实验根目录";
        return false;
    }

    std::vector<std::string> segments;
    if (!SplitAndValidateRelativeSegments(raw_rel, segments, err)) {
        return false;
    }

    if (segments.empty()) {
        normalized_rel   = ".";
        full_target_path = root_disp;
        return true;
    }

    std::wstring current_path = root_disp;
    std::string  norm_acc;

    for (const auto& seg : segments) {
        const std::wstring wide_seg = Utf8ToWide(seg);
        if (wide_seg.empty()) {
            err = "目录名称包含无效 UTF-8 编码";
            return false;
        }
        if (current_path.back() != L'\\') {
            current_path.push_back(L'\\');
        }
        current_path += wide_seg;

        DWORD attrs = GetFileAttributesW(current_path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            err = "目标目录不存在或不可访问 (" + seg + "), GetLastError=" + std::to_string(e);
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            err = "首版关闭目录符号链接/联接点导航 (" + seg + ")";
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            err = "目标路径不是目录 (" + seg + ")";
            return false;
        }

        if (!norm_acc.empty()) norm_acc.push_back('/');
        norm_acc += seg;
    }

    // 纵深防御：通过内核最终路径核实目标绝对没有逃逸出实验根目录
    std::wstring target_canon;
    DWORD canon_err = 0;
    if (!GetCanonicalDirPath(current_path, target_canon, canon_err)) {
        err = "目标目录不可访问，GetLastError=" + std::to_string(canon_err);
        return false;
    }
    if (!IsSubPathOrEqualI(target_canon, root_canon)) {
        err = "目标路径越界，已阻止访问实验根目录之外的位置";
        return false;
    }

    normalized_rel   = std::move(norm_acc);
    full_target_path = std::move(current_path);
    return true;
}

bool ExperimentFileBrowser::ResolveRelativeFile(const std::string& raw_rel,
                                                std::string& normalized_rel,
                                                std::wstring& full_target_path,
                                                std::string& err,
                                                uint64_t* out_root_version) const {
    std::wstring root_disp;
    std::wstring root_canon;
    uint64_t snap_ver = 0;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        root_disp  = root_display_;
        root_canon = root_canonical_;
        snap_ver   = root_version_;
    }

    if (out_root_version) {
        *out_root_version = snap_ver;
    }

    if (root_canon.empty()) {
        err = "被管理端尚未选定实验根目录";
        return false;
    }

    std::vector<std::string> segments;
    if (!SplitAndValidateRelativeSegments(raw_rel, segments, err)) {
        return false;
    }
    if (segments.empty()) {
        err = "目标文件路径不能指向实验根目录本身";
        return false;
    }

    std::wstring current_path = root_disp;
    std::string  norm_acc;

    for (size_t idx = 0; idx < segments.size(); ++idx) {
        const auto& seg = segments[idx];
        const bool is_last = (idx + 1 == segments.size());
        const std::wstring wide_seg = Utf8ToWide(seg);
        if (wide_seg.empty()) {
            err = "路径包含无效 UTF-8 编码";
            return false;
        }
        if (current_path.back() != L'\\') {
            current_path.push_back(L'\\');
        }
        current_path += wide_seg;

        DWORD attrs = GetFileAttributesW(current_path.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            err = "目标文件或父目录不存在 (" + seg + "), GetLastError=" + std::to_string(e);
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            err = "禁止穿透符号链接或目录联接点 (" + seg + ")";
            return false;
        }
        if (!is_last) {
            if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                err = "中间路径不是目录 (" + seg + ")";
                return false;
            }
        } else {
            if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                err = "目标路径是目录而非普通文件 (" + seg + ")";
                return false;
            }
        }

        if (!norm_acc.empty()) norm_acc.push_back('/');
        norm_acc += seg;
    }

    // 纵深校验：通过文件句柄验证最终内核规范路径位于实验根目录内
    HANDLE hFile = CreateFileW(
        current_path.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        err = "无法打开目标文件属性句柄，GetLastError=" + std::to_string(GetLastError());
        return false;
    }
    DWORD needed = GetFinalPathNameByHandleW(hFile, nullptr, 0, FILE_NAME_NORMALIZED);
    std::wstring target_canon;
    if (needed > 0) {
        target_canon.resize(needed, L'\0');
        DWORD written = GetFinalPathNameByHandleW(hFile, target_canon.data(), needed, FILE_NAME_NORMALIZED);
        if (written > 0 && written < needed) {
            target_canon.resize(written);
        } else {
            target_canon.clear();
        }
    }
    CloseHandle(hFile);

    if (target_canon.empty() || !IsSubPathOrEqualI(target_canon, root_canon)) {
        err = "目标文件越界，已阻止访问实验根目录之外的位置";
        return false;
    }

    normalized_rel   = std::move(norm_acc);
    full_target_path = std::move(current_path);
    return true;
}

bool ExperimentFileBrowser::EnumerateDirEntries(const std::wstring& full_target_path,
                                                std::vector<FileListItem>& out_items,
                                                DWORD& out_win32_err) const {
    out_items.clear();
    out_win32_err = ERROR_SUCCESS;

    EnumHookFn hook_copy;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        hook_copy = enum_hook_;
    }
    if (hook_copy) {
        return hook_copy(full_target_path, out_items, out_win32_err);
    }

    std::wstring pattern = full_target_path;
    if (!pattern.empty() && pattern.back() != L'\\') {
        pattern.push_back(L'\\');
    }
    pattern.push_back(L'*');

    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        out_win32_err = GetLastError();
        return false;
    }

    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        FileListItem item{};
        item.name           = WideToUtf8(fd.cFileName);
        item.mtime_filetime = FileTimeToU64(fd.ftLastWriteTime);

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            item.entry_type = FILE_ENTRY_LINK;
            item.size_bytes = 0;
        } else if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            item.entry_type = FILE_ENTRY_DIR;
            item.size_bytes = 0;
        } else {
            item.entry_type = FILE_ENTRY_FILE;
            item.size_bytes = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) |
                              static_cast<uint64_t>(fd.nFileSizeLow);
        }
        out_items.push_back(std::move(item));
    } while (FindNextFileW(hFind, &fd));

    DWORD last_err = GetLastError();
    FindClose(hFind);

    if (last_err != ERROR_NO_MORE_FILES) {
        out_items.clear();
        out_win32_err = last_err;
        return false;
    }

    // 排序：目录/链接在前，文件在后，同类按名称字典序
    std::sort(out_items.begin(), out_items.end(), [](const FileListItem& a, const FileListItem& b) {
        const bool a_is_file = (a.entry_type == FILE_ENTRY_FILE);
        const bool b_is_file = (b.entry_type == FILE_ENTRY_FILE);
        if (a_is_file != b_is_file) return !a_is_file;
        return a.name < b.name;
    });

    return true;
}

void ExperimentFileBrowser::SetEnumHookForTest(EnumHookFn hook) {
    std::lock_guard<std::mutex> lk(mtx_);
    enum_hook_ = std::move(hook);
}

} // namespace sec
