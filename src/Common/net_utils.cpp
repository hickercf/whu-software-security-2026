#include "net_utils.h"

#include <cstring>
#include <mutex>

#pragma comment(lib, "ws2_32.lib")

namespace sec {

// 屏幕流帧、键盘日志和普通请求响应可能由不同工作线程发送到同一 TCP 连接。
// Winsock 允许多线程调用 send，但不保证多次调用之间不被穿插；在帧级串行化，
// 确保接收端始终看到完整报文。
namespace {
std::mutex g_packet_send_mutex;
}

WinsockGuard::WinsockGuard() {
    WSADATA wsa{};
    ok_ = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
}

WinsockGuard::~WinsockGuard() {
    if (ok_) {
        WSACleanup();
    }
}

bool SendAll(SOCKET sock, const void* data, size_t len) {
    const char* ptr = static_cast<const char*>(data);
    size_t sent_total = 0;
    while (sent_total < len) {
        int chunk = static_cast<int>((len - sent_total) > 0x40000000 ? 0x40000000 : (len - sent_total));
        int ret = ::send(sock, ptr + sent_total, chunk, 0);
        if (ret <= 0) {
            return false;
        }
        sent_total += static_cast<size_t>(ret);
    }
    return true;
}

bool RecvAll(SOCKET sock, void* buf, size_t len) {
    char* ptr = static_cast<char*>(buf);
    size_t recv_total = 0;
    while (recv_total < len) {
        int chunk = static_cast<int>((len - recv_total) > 0x40000000 ? 0x40000000 : (len - recv_total));
        int ret = ::recv(sock, ptr + recv_total, chunk, 0);
        if (ret <= 0) {
            // ret == 0 表示对端优雅关闭连接，ret < 0 表示网络错误
            return false;
        }
        recv_total += static_cast<size_t>(ret);
    }
    return true;
}

bool SendPacket(SOCKET sock,
                uint16_t cmd,
                uint32_t req_id,
                uint32_t status,
                const void* payload,
                uint32_t payload_len) {
    if (sock == INVALID_SOCKET) return false;
    if (payload_len > PROTO_MAX_PAYLOAD) return false;
    if (payload_len > 0 && payload == nullptr) return false;

    std::lock_guard<std::mutex> send_lock(g_packet_send_mutex);

    PacketHeader hdr{};
    hdr.magic       = PROTO_MAGIC;
    hdr.version     = PROTO_VERSION;
    hdr.cmd         = cmd;
    hdr.req_id      = req_id;
    hdr.status      = status;
    hdr.payload_len = payload_len;

    // 对小包合并发送，避免 Nagle 算法带来的额外延迟
    if (payload_len <= 65536) {
        std::vector<uint8_t> frame(sizeof(PacketHeader) + payload_len);
        std::memcpy(frame.data(), &hdr, sizeof(PacketHeader));
        if (payload_len > 0) {
            std::memcpy(frame.data() + sizeof(PacketHeader), payload, payload_len);
        }
        return SendAll(sock, frame.data(), frame.size());
    }

    if (!SendAll(sock, &hdr, sizeof(PacketHeader))) {
        return false;
    }
    return SendAll(sock, payload, payload_len);
}

bool SendTextPacket(SOCKET sock,
                    uint16_t cmd,
                    uint32_t req_id,
                    uint32_t status,
                    const std::string& text) {
    return SendPacket(sock, cmd, req_id, status, text.data(), static_cast<uint32_t>(text.size()));
}

bool RecvPacket(SOCKET sock, PacketHeader& hdr, std::vector<uint8_t>& payload) {
    payload.clear();
    if (sock == INVALID_SOCKET) return false;

    // 第一步：精确读取 20 字节固定包头
    if (!RecvAll(sock, &hdr, sizeof(PacketHeader))) {
        return false;
    }

    // 第二步：严格校验魔数、版本号和载荷上限，防止畸形包导致 OOM
    if (hdr.magic != PROTO_MAGIC || hdr.version != PROTO_VERSION) {
        return false;
    }
    if (hdr.payload_len > PROTO_MAX_PAYLOAD) {
        return false;
    }

    // 第三步：根据包头声明的长度精确读取变长载荷
    if (hdr.payload_len > 0) {
        payload.resize(hdr.payload_len);
        if (!RecvAll(sock, payload.data(), hdr.payload_len)) {
            payload.clear();
            return false;
        }
    }
    return true;
}

SOCKET CreateListenSocket(uint16_t port, const std::string& bind_ip) {
    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }

    // 允许端口快速重用，避免程序重启时进入 TIME_WAIT 绑定失败
    BOOL reuse = TRUE;
    ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = ::htons(port);

    // 默认隔离绑定 127.0.0.1；跨虚拟机实验时可显式传入实验网卡 IPv4 或 "0.0.0.0"
    const std::string target_ip = bind_ip.empty() ? "127.0.0.1" : bind_ip;
    if (::inet_pton(AF_INET, target_ip.c_str(), &addr.sin_addr) != 1) {
        ::closesocket(sock);
        return INVALID_SOCKET;
    }

    if (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        ::closesocket(sock);
        return INVALID_SOCKET;
    }

    if (::listen(sock, SOMAXCONN) == SOCKET_ERROR) {
        ::closesocket(sock);
        return INVALID_SOCKET;
    }
    return sock;
}

SOCKET ConnectToHost(const std::string& ip, uint16_t port) {
    SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) {
        return INVALID_SOCKET;
    }

    // 禁用 Nagle 算法，提升鼠标控制与屏幕流实时响应速度
    BOOL nodelay = TRUE;
    ::setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = ::htons(port);
    if (::inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1) {
        ::closesocket(sock);
        return INVALID_SOCKET;
    }

    if (::connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        ::closesocket(sock);
        return INVALID_SOCKET;
    }
    return sock;
}

void SafeCloseSocket(SOCKET& sock) {
    if (sock != INVALID_SOCKET) {
        ::shutdown(sock, SD_BOTH);
        ::closesocket(sock);
        sock = INVALID_SOCKET;
    }
}

static bool ExtractEndpoint(const sockaddr_in& addr, std::string& ip, uint16_t& port) {
    char ip_buf[INET_ADDRSTRLEN]{};
    if (!::inet_ntop(AF_INET, &addr.sin_addr, ip_buf, sizeof(ip_buf))) {
        return false;
    }
    ip   = ip_buf;
    port = ::ntohs(addr.sin_port);
    return true;
}

bool GetPeerEndpoint(SOCKET sock, std::string& ip, uint16_t& port) {
    sockaddr_in addr{};
    int len = sizeof(addr);
    if (::getpeername(sock, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        return false;
    }
    return ExtractEndpoint(addr, ip, port);
}

bool GetLocalEndpoint(SOCKET sock, std::string& ip, uint16_t& port) {
    sockaddr_in addr{};
    int len = sizeof(addr);
    if (::getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        return false;
    }
    return ExtractEndpoint(addr, ip, port);
}

} // namespace sec
