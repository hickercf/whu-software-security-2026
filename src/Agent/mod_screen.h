#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace sec {

// GDI BitBlt + GDI+ JPEG（V1）。
bool CaptureDesktopJpegV1(uint32_t quality,
                          std::vector<uint8_t>& jpeg,
                          uint32_t& width,
                          uint32_t& height,
                          std::string& error);

// DXGI Desktop Duplication + GDI+ JPEG（V2）。首次抓到一帧后会缓存最后一帧，
// 桌面静止导致 AcquireNextFrame 超时时仍可返回可用的最近画面。
bool CaptureDesktopJpegV2(uint32_t quality,
                          std::vector<uint8_t>& jpeg,
                          uint32_t& width,
                          uint32_t& height,
                          std::string& error);

bool InjectMouseInput(uint8_t action, uint16_t norm_x, uint16_t norm_y,
                      int16_t wheel_delta, std::string& error);

// 后台按帧率抓屏并通过当前 Agent 会话发送 CMD_SCREEN_FRAME。
// 一次 Start 对应一次逻辑上的“实时屏幕流”授权；Stop 后线程和抓屏资源全部释放。
class ScreenStreamer {
public:
    ScreenStreamer() = default;
    ~ScreenStreamer();
    ScreenStreamer(const ScreenStreamer&) = delete;
    ScreenStreamer& operator=(const ScreenStreamer&) = delete;

    bool Start(SOCKET sock, uint32_t session_id, uint32_t req_id,
               uint8_t fps, uint8_t quality, bool use_dxgi);
    void Stop();
    bool IsRunning() const { return running_.load(); }
    std::string LastError();

private:
    void Run();

    SOCKET sock_ = INVALID_SOCKET;
    uint32_t session_id_ = 0;
    uint32_t req_id_ = 0;
    uint8_t fps_ = 2;
    uint8_t quality_ = 70;
    bool use_dxgi_ = false;
    std::atomic<bool> running_{false};
    std::thread worker_;
    std::mutex error_mtx_;
    std::string last_error_;
};

} // namespace sec
