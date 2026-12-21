#include "main.cpp"
#include <fstream>
#include <iostream>
#include <iterator>

namespace {
bool CheckFrameLimit() {
    constexpr size_t limit = sec::PROTO_MAX_PAYLOAD;
    sec::FileListData list{};
    list.rel_dir = ".";
    size_t remaining = limit - sizeof(sec::FileListRespHeader) - list.rel_dir.size();
    while (remaining > 60000 + 2 * sizeof(sec::FileListEntryHeader)) {
        list.items.push_back({sec::FILE_ENTRY_FILE, std::string(60000, 'n'), 1, 0});
        remaining -= 60000 + sizeof(sec::FileListEntryHeader);
    }
    if (remaining <= sizeof(sec::FileListEntryHeader)) return false;
    list.items.push_back({sec::FILE_ENTRY_FILE, std::string(remaining - sizeof(sec::FileListEntryHeader), 'z'), 1, 0});
    std::vector<uint8_t> bytes;
    std::string reason;
    sec::FileListData decoded{};
    if (!sec::EncodeFileList(list, bytes, sec::PROTO_MAX_PAYLOAD, &reason) ||
        bytes.size() != limit || !sec::DecodeFileList(bytes, decoded, &reason) ||
        decoded.items.size() != list.items.size()) return false;
    bytes.pop_back();
    if (sec::DecodeFileList(bytes, decoded, &reason) || !decoded.items.empty()) return false;
    list.items.back().name.push_back('x');
    if (sec::EncodeFileList(list, bytes, sec::PROTO_MAX_PAYLOAD, &reason) || !bytes.empty()) return false;
    std::cout << "codec exact_bytes=" << limit << ", plus_one=rejected, truncated=discarded\n";
    return true;
}

bool CheckKnownJunction() {
    sec::ExperimentFileBrowser browser;
    std::string reason, norm;
    std::wstring full;
    std::vector<sec::FileListItem> items;
    DWORD error = 0;
    if (!browser.SetRootDir(L"linkroot", reason) || !browser.ResolveRelativeDir(".", norm, full, reason) ||
        !browser.EnumerateDirEntries(full, items, error) || items.size() != 1 ||
        items[0].entry_type != sec::FILE_ENTRY_LINK || items[0].name != "fixture-link") return false;
    if (browser.ResolveRelativeDir("fixture-link", norm, full, reason)) return false;
    std::cout << "junction created=yes, listed_as_link=yes, navigation=rejected\n";
    return true;
}

bool CheckIncompleteCommit() {
    const std::string target = "short-target.txt";
    const std::wstring temporary = L"short-component.part";
    { std::ofstream f(target, std::ios::binary); f << "ORIGINAL"; }
    UploadSessionState state{};
    state.active = true;
    state.req_id = 21;
    state.temp_path = temporary;
    state.target_path = target;
    state.total_size = 4;
    state.file_handle = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr,
                                    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (state.file_handle == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    if (!WriteFile(state.file_handle, "ab", 2, &written, nullptr) || written != 2) return false;
    state.expected_offset = written;
    sec::FileUploadHeader last{};
    last.total_size = state.total_size;
    last.offset = state.expected_offset;
    last.path_len = static_cast<uint16_t>(target.size());
    last.is_eof = 1;
    std::vector<uint8_t> encoded(sizeof(last) + target.size());
    std::memcpy(encoded.data(), &last, sizeof(last));
    std::memcpy(encoded.data() + sizeof(last), target.data(), target.size());
    sec::PacketHeader header{};
    header.req_id = state.req_id;
    HandleUploadCommand(INVALID_SOCKET, 1, header, encoded, state);
    std::ifstream f(target, std::ios::binary);
    std::string contents{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
    if (contents != "ORIGINAL" || state.active || GetFileAttributesW(temporary.c_str()) != INVALID_FILE_ATTRIBUTES) return false;
    std::cout << "production EOF branch: declared=4, accumulated=2, original=preserved, temp=removed (component only)\n";
    return true;
}
}
int main() { return CheckFrameLimit() && CheckKnownJunction() && CheckIncompleteCommit() ? 0 : 1; }
