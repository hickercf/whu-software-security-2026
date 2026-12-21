#include "main.cpp"
#include <fstream>
#include <iostream>
#include <iterator>

namespace {
std::string ReadFileContents(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string{std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}
bool StagePartial(UploadSessionState& s, const char* target, const wchar_t* temp, uint32_t req) {
    { std::ofstream out(target, std::ios::binary); out << "ORIGINAL"; }
    s.active = true; s.req_id = req; s.total_size = 5; s.target_path = target;
    s.temp_path = temp;
    s.file_handle = CreateFileW(temp, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (s.file_handle == INVALID_HANDLE_VALUE) return false;
    DWORD n = 0;
    if (!WriteFile(s.file_handle, "abc", 3, &n, nullptr) || n != 3) return false;
    s.expected_offset = n;
    return true;
}
}
int main() {
    UploadSessionState interrupted{};
    if (!StagePartial(interrupted,"cleanup-target.txt",L"cleanup-part.tmp",1)) return 1;
    if (ReadFileContents(interrupted.target_path) != "ORIGINAL") return 2;
    interrupted.Reset();
    if (ReadFileContents("cleanup-target.txt") != "ORIGINAL" || GetFileAttributesW(L"cleanup-part.tmp") != INVALID_FILE_ATTRIBUTES) return 3;
    std::cout << "production session cleanup: 3 of 5 bytes staged, original preserved, temporary file removed\n";
    UploadSessionState completed{};
    if (!StagePartial(completed,"commit-target.txt",L"commit-part.tmp",2)) return 4;
    sec::FileUploadHeader finalPart{};
    finalPart.total_size = completed.total_size; finalPart.offset = completed.expected_offset;
    finalPart.path_len = static_cast<uint16_t>(completed.target_path.size());
    finalPart.data_len = 2; finalPart.is_eof = 1;
    std::vector<uint8_t> p(sizeof(finalPart) + finalPart.path_len + finalPart.data_len);
    std::memcpy(p.data(), &finalPart, sizeof(finalPart));
    std::memcpy(p.data()+sizeof(finalPart), completed.target_path.data(), finalPart.path_len);
    std::memcpy(p.data()+sizeof(finalPart)+finalPart.path_len, "de", 2);
    sec::PacketHeader packet{}; packet.req_id = completed.req_id;
    HandleUploadCommand(INVALID_SOCKET, 1, packet, p, completed);
    if (ReadFileContents("commit-target.txt") != "abcde" || GetFileAttributesW(L"commit-part.tmp") != INVALID_FILE_ATTRIBUTES) return 5;
    std::cout << "production EOF commit: target replaced with abcde, temporary file gone (in-process component checks)\n";
    return 0;
}
