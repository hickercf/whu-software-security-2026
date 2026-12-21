#include "file_browser.h"
#include <iostream>
int main() {
    sec::ExperimentFileBrowser b;
    std::string error;
    if (!b.SetRootDir(L"../root-A", error)) return 1;
    for (const char* requested : {".", "子目录", "空目录"}) {
        std::wstring full;
        std::string rel;
        std::vector<sec::FileListItem> items;
        DWORD win32 = 0;
        if (!b.ResolveRelativeDir(requested, rel, full, error) ||
            !b.EnumerateDirEntries(full, items, win32)) return 2;
        std::cout << "DIR\t" << rel << "\t" << items.size() << "\n";
        for (const auto& item : items) {
            std::cout << "ITEM\t" << rel << "\t" << item.name << "\t"
                      << sec::EntryTypeToString(item.entry_type) << "\t" << item.size_bytes << "\t"
                      << sec::FormatFileTimeUtc(item.mtime_filetime) << "\n";
        }
    }
    return 0;
}
