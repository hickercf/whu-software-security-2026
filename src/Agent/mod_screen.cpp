#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <gdiplus.h>
#include <objidl.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <mutex>
#include <vector>

#include "mod_screen.h"
#include "guard_bridge.h"
#include "net_utils.h"
#include "pipe_protocol.h"
#include "protocol.h"

#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

namespace sec {
namespace {

std::once_flag g_gdiplus_once;
ULONG_PTR g_gdiplus_token = 0;

void EnsureGdiplus() {
    std::call_once(g_gdiplus_once, []() {
        Gdiplus::GdiplusStartupInput input;
        Gdiplus::GdiplusStartup(&g_gdiplus_token, &input, nullptr);
    });
}

bool EncodeBgraJpeg(const uint8_t* pixels, uint32_t width, uint32_t height,
                    uint32_t stride, uint32_t quality,
                    std::vector<uint8_t>& out, std::string& error) {
    // GDI+ 首次编码会加载 WindowsCodecs.dll 等实现库，这是编码器自身 I/O，
    // 不应被误报成管理端的“文件下载/读取”。
    guard_bridge::ScopedBypass encoder_bypass;
    EnsureGdiplus();
    if (!pixels || width == 0 || height == 0) {
        error = "抓屏结果为空";
        return false;
    }
    Gdiplus::Bitmap bitmap(static_cast<INT>(width), static_cast<INT>(height),
                           static_cast<INT>(stride), PixelFormat32bppARGB,
                           const_cast<BYTE*>(pixels));
    if (bitmap.GetLastStatus() != Gdiplus::Ok) {
        error = "GDI+ 创建位图失败";
        return false;
    }

    UINT encoder_count = 0;
    UINT encoder_bytes = 0;
    Gdiplus::GetImageEncodersSize(&encoder_count, &encoder_bytes);
    if (encoder_count == 0 || encoder_bytes == 0) {
        error = "GDI+ 没有可用的图像编码器";
        return false;
    }
    std::vector<uint8_t> encoder_buffer(encoder_bytes);
    auto* encoders = reinterpret_cast<Gdiplus::ImageCodecInfo*>(encoder_buffer.data());
    if (Gdiplus::GetImageEncoders(encoder_count, encoder_bytes, encoders) != Gdiplus::Ok) {
        error = "GDI+ 枚举图像编码器失败";
        return false;
    }
    CLSID jpeg_clsid{};
    bool found = false;
    for (UINT i = 0; i < encoder_count; ++i) {
        if (encoders[i].MimeType &&
            wcscmp(encoders[i].MimeType, L"image/jpeg") == 0) {
            jpeg_clsid = encoders[i].Clsid;
            found = true;
            break;
        }
    }
    if (!found) {
        error = "GDI+ 未找到 JPEG 编码器";
        return false;
    }

    Gdiplus::EncoderParameters params{};
    ULONG encoder_quality = std::clamp<uint32_t>(quality, 10, 95);
    params.Count = 1;
    params.Parameter[0].Guid = Gdiplus::EncoderQuality;
    params.Parameter[0].Type = Gdiplus::EncoderParameterValueTypeLong;
    params.Parameter[0].NumberOfValues = 1;
    params.Parameter[0].Value = &encoder_quality;

    IStream* stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || !stream) {
        error = "CreateStreamOnHGlobal 失败";
        return false;
    }
    const Gdiplus::Status saved = bitmap.Save(stream, &jpeg_clsid, &params);
    if (saved != Gdiplus::Ok) {
        stream->Release();
        error = "GDI+ JPEG 编码失败，status=" + std::to_string(static_cast<int>(saved));
        return false;
    }
    HGLOBAL global = nullptr;
    if (FAILED(GetHGlobalFromStream(stream, &global)) || !global) {
        stream->Release();
        error = "无法读取 JPEG 内存流";
        return false;
    }
    const SIZE_T bytes = GlobalSize(global);
    void* data = GlobalLock(global);
    if (!data || bytes == 0) {
        if (data) GlobalUnlock(global);
        stream->Release();
        error = "JPEG 内存流为空";
        return false;
    }
    const auto* begin = static_cast<const uint8_t*>(data);
    // GlobalSize 可能含分配器取整空间，以流实际位置为准确长度。
    LARGE_INTEGER zero{};
    ULARGE_INTEGER end{};
    stream->Seek(zero, STREAM_SEEK_END, &end);
    const size_t actual = static_cast<size_t>(std::min<ULONGLONG>(end.QuadPart, bytes));
    out.assign(begin, begin + actual);
    GlobalUnlock(global);
    stream->Release();
    return !out.empty();
}

bool CaptureGdi(uint32_t quality, std::vector<uint8_t>& jpeg,
                uint32_t& width, uint32_t& height, std::string& error) {
    const int screen_w = GetSystemMetrics(SM_CXSCREEN);
    const int screen_h = GetSystemMetrics(SM_CYSCREEN);
    if (screen_w <= 0 || screen_h <= 0) {
        error = "无法获取主屏幕尺寸";
        return false;
    }
    HDC screen_dc = GetDC(nullptr);
    if (!screen_dc) {
        error = "GetDC(NULL) 失败";
        return false;
    }
    HDC mem_dc = CreateCompatibleDC(screen_dc);
    HBITMAP bitmap = CreateCompatibleBitmap(screen_dc, screen_w, screen_h);
    HGDIOBJ old = nullptr;
    bool ok = false;
    if (mem_dc && bitmap) {
        old = SelectObject(mem_dc, bitmap);
        if (BitBlt(mem_dc, 0, 0, screen_w, screen_h, screen_dc, 0, 0, SRCCOPY | CAPTUREBLT)) {
            BITMAPINFO bmi{};
            bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi.bmiHeader.biWidth = screen_w;
            bmi.bmiHeader.biHeight = -screen_h; // top-down，便于直接交给 GDI+
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;
            std::vector<uint8_t> pixels(static_cast<size_t>(screen_w) * screen_h * 4);
            if (GetDIBits(mem_dc, bitmap, 0, static_cast<UINT>(screen_h),
                          pixels.data(), &bmi, DIB_RGB_COLORS) &&
                EncodeBgraJpeg(pixels.data(), static_cast<uint32_t>(screen_w),
                               static_cast<uint32_t>(screen_h),
                               static_cast<uint32_t>(screen_w * 4), quality, jpeg, error)) {
                width = static_cast<uint32_t>(screen_w);
                height = static_cast<uint32_t>(screen_h);
                ok = true;
            } else if (error.empty()) {
                error = "GetDIBits 读取屏幕像素失败";
            }
        } else {
            error = "BitBlt 抓屏失败，GetLastError=" + std::to_string(GetLastError());
        }
    } else {
        error = "创建 GDI 抓屏资源失败";
    }
    if (old && mem_dc) SelectObject(mem_dc, old);
    if (bitmap) DeleteObject(bitmap);
    if (mem_dc) DeleteDC(mem_dc);
    ReleaseDC(nullptr, screen_dc);
    return ok;
}

template <typename T>
void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

class DxgiCapture {
public:
    ~DxgiCapture() { ReleaseResources(); }

    bool Capture(uint32_t quality, std::vector<uint8_t>& jpeg,
                 uint32_t& width, uint32_t& height, std::string& error) {
        if (!Ready() && !Initialize(error)) return false;
        for (int attempt = 0; attempt < 16; ++attempt) {
            DXGI_OUTDUPL_FRAME_INFO frame_info{};
            IDXGIResource* desktop_resource = nullptr;
            HRESULT hr = duplication_->AcquireNextFrame(200, &frame_info, &desktop_resource);
            if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
                if (!last_jpeg_.empty()) {
                    jpeg = last_jpeg_;
                    width = width_;
                    height = height_;
                    return true;
                }
                continue;
            }
            if (hr == DXGI_ERROR_ACCESS_LOST) {
                ReleaseResources();
                if (!Initialize(error)) return false;
                continue;
            }
            if (FAILED(hr)) {
                error = "AcquireNextFrame 失败，HRESULT=0x" + Hex32(static_cast<uint32_t>(hr));
                return false;
            }
            // DXGI 首次 AcquireNextFrame 可能仅返回指针/元数据帧（LastPresentTime==0），
            // 此时纹理尚未填充真实桌面像素（全黑），必须释放并等待下一帧实际渲染画面。
            if (frame_info.LastPresentTime.QuadPart == 0 && frame_info.AccumulatedFrames == 0) {
                SafeRelease(desktop_resource);
                duplication_->ReleaseFrame();
                if (attempt >= 8 && !last_jpeg_.empty()) {
                    jpeg = last_jpeg_;
                    width = width_;
                    height = height_;
                    return true;
                }
                continue;
            }
            ID3D11Texture2D* desktop_texture = nullptr;
            hr = desktop_resource->QueryInterface(__uuidof(ID3D11Texture2D),
                                                  reinterpret_cast<void**>(&desktop_texture));
            SafeRelease(desktop_resource);
            if (FAILED(hr) || !desktop_texture) {
                duplication_->ReleaseFrame();
                error = "无法取得桌面纹理";
                return false;
            }
            context_->CopyResource(staging_, desktop_texture);
            SafeRelease(desktop_texture);

            D3D11_MAPPED_SUBRESOURCE mapped{};
            hr = context_->Map(staging_, 0, D3D11_MAP_READ, 0, &mapped);
            if (FAILED(hr)) {
                duplication_->ReleaseFrame();
                error = "映射桌面纹理失败，HRESULT=0x" + Hex32(static_cast<uint32_t>(hr));
                return false;
            }
            const bool encoded = EncodeBgraJpeg(
                static_cast<const uint8_t*>(mapped.pData), width_, height_,
                mapped.RowPitch, quality, jpeg, error);
            context_->Unmap(staging_, 0);
            duplication_->ReleaseFrame();
            if (!encoded) return false;
            last_jpeg_ = jpeg;
            width = width_;
            height = height_;
            return true;
        }
        error = "Desktop Duplication 在等待时间内没有返回已渲染桌面帧";
        return false;
    }

private:
    static std::string Hex32(uint32_t value) {
        char buf[16]{};
        std::snprintf(buf, sizeof(buf), "%08X", value);
        return buf;
    }
    bool Ready() const { return duplication_ && context_ && staging_; }
    void ReleaseResources() {
        SafeRelease(staging_);
        SafeRelease(duplication_);
        SafeRelease(context_);
        SafeRelease(device_);
        last_jpeg_.clear();
    }
    bool Initialize(std::string& error) {
        ReleaseResources();
        D3D_FEATURE_LEVEL feature{};
        IDXGIDevice* dxgi_device = nullptr;
        IDXGIAdapter* adapter = nullptr;
        IDXGIOutput* output = nullptr;
        IDXGIOutput1* output1 = nullptr;
        HRESULT hr = E_FAIL;
        {
            // 创建 D3D 设备时驱动/运行库会读写大量系统 DLL 和 ShaderCache，这不是
            // 管理端的文件管理请求。仅让真正需要裁决的 DuplicateOutput 经过 Guard。
            guard_bridge::ScopedBypass d3d_setup_bypass;
            hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
                                   nullptr, 0, D3D11_SDK_VERSION, &device_, &feature, &context_);
            if (FAILED(hr)) {
                error = "D3D11CreateDevice 失败，HRESULT=0x" + Hex32(static_cast<uint32_t>(hr));
                return false;
            }
            hr = device_->QueryInterface(__uuidof(IDXGIDevice), reinterpret_cast<void**>(&dxgi_device));
            if (SUCCEEDED(hr)) hr = dxgi_device->GetAdapter(&adapter);
            if (SUCCEEDED(hr)) hr = adapter->EnumOutputs(0, &output);
            if (SUCCEEDED(hr)) hr = output->QueryInterface(__uuidof(IDXGIOutput1), reinterpret_cast<void**>(&output1));
        }
        if (SUCCEEDED(hr)) hr = output1->DuplicateOutput(device_, &duplication_);
        if (output1) output1->Release();
        if (output) output->Release();
        if (adapter) adapter->Release();
        if (dxgi_device) dxgi_device->Release();
        if (FAILED(hr) || !duplication_) {
            error = "DXGI Desktop Duplication 初始化失败，HRESULT=0x" + Hex32(static_cast<uint32_t>(hr));
            ReleaseResources();
            return false;
        }
        DXGI_OUTDUPL_DESC desc{};
        duplication_->GetDesc(&desc);
        width_ = desc.ModeDesc.Width;
        height_ = desc.ModeDesc.Height;
        D3D11_TEXTURE2D_DESC staging_desc{};
        staging_desc.Width = width_;
        staging_desc.Height = height_;
        staging_desc.MipLevels = 1;
        staging_desc.ArraySize = 1;
        staging_desc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
        staging_desc.SampleDesc.Count = 1;
        staging_desc.Usage = D3D11_USAGE_STAGING;
        staging_desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        {
            guard_bridge::ScopedBypass staging_bypass;
            hr = device_->CreateTexture2D(&staging_desc, nullptr, &staging_);
        }
        if (FAILED(hr)) {
            error = "创建 DXGI staging 纹理失败";
            ReleaseResources();
            return false;
        }
        return true;
    }

    ID3D11Device* device_ = nullptr;
    ID3D11DeviceContext* context_ = nullptr;
    IDXGIOutputDuplication* duplication_ = nullptr;
    ID3D11Texture2D* staging_ = nullptr;
    uint32_t width_ = 0;
    uint32_t height_ = 0;
    std::vector<uint8_t> last_jpeg_;
};

std::mutex g_dxgi_mtx;
DxgiCapture g_dxgi_capture;

} // namespace

bool CaptureDesktopJpegV1(uint32_t quality, std::vector<uint8_t>& jpeg,
                          uint32_t& width, uint32_t& height, std::string& error) {
    error.clear();
    return CaptureGdi(quality, jpeg, width, height, error);
}

bool CaptureDesktopJpegV2(uint32_t quality, std::vector<uint8_t>& jpeg,
                          uint32_t& width, uint32_t& height, std::string& error) {
    std::lock_guard<std::mutex> lk(g_dxgi_mtx);
    error.clear();
    return g_dxgi_capture.Capture(quality, jpeg, width, height, error);
}

bool InjectMouseInput(uint8_t action, uint16_t norm_x, uint16_t norm_y,
                      int16_t wheel_delta, std::string& error) {
    INPUT input{};
    input.type = INPUT_MOUSE;
    input.mi.dx = norm_x;
    input.mi.dy = norm_y;
    input.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    switch (action) {
        case MOUSE_MOVE:
            input.mi.dwFlags |= MOUSEEVENTF_MOVE;
            break;
        case MOUSE_LEFT_DOWN:
            input.mi.dwFlags |= MOUSEEVENTF_MOVE | MOUSEEVENTF_LEFTDOWN;
            break;
        case MOUSE_LEFT_UP:
            input.mi.dwFlags |= MOUSEEVENTF_MOVE | MOUSEEVENTF_LEFTUP;
            break;
        case MOUSE_RIGHT_DOWN:
            input.mi.dwFlags |= MOUSEEVENTF_MOVE | MOUSEEVENTF_RIGHTDOWN;
            break;
        case MOUSE_RIGHT_UP:
            input.mi.dwFlags |= MOUSEEVENTF_MOVE | MOUSEEVENTF_RIGHTUP;
            break;
        case MOUSE_WHEEL:
            input.mi.dwFlags = MOUSEEVENTF_WHEEL;
            input.mi.mouseData = static_cast<DWORD>(static_cast<int>(wheel_delta) * WHEEL_DELTA);
            break;
        default:
            error = "未知鼠标事件类型";
            return false;
    }
    if (SendInput(1, &input, sizeof(INPUT)) != 1) {
        error = "SendInput 失败，GetLastError=" + std::to_string(GetLastError());
        return false;
    }
    return true;
}

ScreenStreamer::~ScreenStreamer() { Stop(); }

bool ScreenStreamer::Start(SOCKET sock, uint32_t session_id, uint32_t req_id,
                           uint8_t fps, uint8_t quality, bool use_dxgi) {
    if (running_.load()) return false;
    if (worker_.joinable()) worker_.join();
    sock_ = sock;
    session_id_ = session_id;
    req_id_ = req_id;
    fps_ = std::clamp<uint8_t>(fps, 2, 15);
    quality_ = std::clamp<uint8_t>(quality, 10, 95);
    // 单次截屏的 V2 路径已用 DXGI Desktop Duplication 验证；连续流在部分显卡/
    // 桌面切换时 AcquireNextFrame 会返回 ACCESS_LOST 并重建资源，当前版本的
    // 实时流选用稳定的 GDI 抓帧循环。选择仍然受 Guard 的 BitBlt Hook 管辖，
    // V2 单次截屏则绕过 kernel32/gdi32 Hook 并经过 DXGI 的二次拦截。
    (void)use_dxgi;
    use_dxgi_ = false;
    {
        std::lock_guard<std::mutex> lk(error_mtx_);
        last_error_.clear();
    }
    running_.store(true);
    worker_ = std::thread(&ScreenStreamer::Run, this);
    return true;
}

void ScreenStreamer::Stop() {
    running_.store(false);
    if (worker_.joinable()) {
        if (worker_.get_id() != std::this_thread::get_id()) worker_.join();
        else worker_.detach();
    }
}

std::string ScreenStreamer::LastError() {
    std::lock_guard<std::mutex> lk(error_mtx_);
    return last_error_;
}

void ScreenStreamer::Run() {
    // GDI+ 的 JPEG 编码器在工作线程内可能通过 WIC/COM 回调。std::thread 不会
    // 自动初始化 COM；主线程 UI 已由系统/初始化代码初始化过，所以单次截屏
    // 正常，而裸工作线程反复编码会在编码器回调中失败。按 MTA 初始化本线程。
    const HRESULT com_result = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    struct ComCleanup {
        HRESULT result;
        ~ComCleanup() { if (SUCCEEDED(result)) CoUninitialize(); }
    } com_cleanup{com_result};
    sec::guard_bridge::SetContext(session_id_, req_id_, 0);
    struct ClearHookContext {
        ~ClearHookContext() { sec::guard_bridge::ClearContext(); }
    } clear_context;
    const auto frame_period = std::chrono::milliseconds(1000 / std::max<int>(1, fps_));
    while (running_.load()) {
        const auto started = std::chrono::steady_clock::now();
        // 实时流的权限在 CMD_SCREEN_STREAM_CTRL 处以一次逻辑操作询问 Guard；
        // 工作线程逐帧抓取时不再重复触发 BitBlt Hook，否则会把一次屏幕流授权
        // 拆成每帧一次裁决，既破坏“本次会话记住”的语义，也放大管道回调风险。
        guard_bridge::ScopedBypass per_frame_bypass;
        std::vector<uint8_t> jpeg;
        uint32_t width = 0, height = 0;
        std::string error;
        const bool ok = use_dxgi_
            ? CaptureDesktopJpegV2(quality_, jpeg, width, height, error)
            : CaptureDesktopJpegV1(quality_, jpeg, width, height, error);
        if (!running_.load()) break;
        if (!ok) {
            {
                std::lock_guard<std::mutex> lk(error_mtx_);
                last_error_ = error;
            }
            const uint32_t last = guard_bridge::LastDecision();
            const bool blocked = last != 0xFFFFFFFFu && last != GUARD_DECISION_ALLOW;
            SendTextPacket(sock_, CMD_SCREEN_FRAME, req_id_,
                           blocked ? SEC_STATUS_GUARD_BLOCKED : SEC_STATUS_ERROR, error);
            running_.store(false);
            break;
        }
        ScreenFrameHeader fh{};
        fh.width = width;
        fh.height = height;
        fh.jpeg_size = static_cast<uint32_t>(jpeg.size());
        std::vector<uint8_t> payload(sizeof(fh) + jpeg.size());
        std::memcpy(payload.data(), &fh, sizeof(fh));
        if (!jpeg.empty()) std::memcpy(payload.data() + sizeof(fh), jpeg.data(), jpeg.size());
        if (!SendPacket(sock_, CMD_SCREEN_FRAME, req_id_, SEC_STATUS_OK,
                        payload.data(), static_cast<uint32_t>(payload.size()))) {
            running_.store(false);
            break;
        }
        const auto elapsed = std::chrono::steady_clock::now() - started;
        if (elapsed < frame_period) std::this_thread::sleep_for(frame_period - elapsed);
    }
}

} // namespace sec
