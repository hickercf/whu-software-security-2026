#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <cstdint>
#include <string>
#include <vector>

#include "protocol.h"

namespace sec {

// Winsock2 生命周期 RAII 守护类：构造时 WSAStartup，析构时 WSACleanup
class WinsockGuard {
public:
    WinsockGuard();
    ~WinsockGuard();

    WinsockGuard(const WinsockGuard&) = delete;
    WinsockGuard& operator=(const WinsockGuard&) = delete;

    bool IsOk() const { return ok_; }

private:
    bool ok_ = false;
};

// 底层字节流可靠收发（解决 TCP 粘包 / 拆包问题）
bool SendAll(SOCKET sock, const void* data, size_t len);
bool RecvAll(SOCKET sock, void* buf, size_t len);

// 协议帧发送与接收（自动封装/校验 20 字节 PacketHeader）
bool SendPacket(SOCKET sock,
                uint16_t cmd,
                uint32_t req_id,
                uint32_t status,
                const void* payload = nullptr,
                uint32_t payload_len = 0);

bool SendTextPacket(SOCKET sock,
                    uint16_t cmd,
                    uint32_t req_id,
                    uint32_t status,
                    const std::string& text);

bool RecvPacket(SOCKET sock, PacketHeader& hdr, std::vector<uint8_t>& payload);

// 正向连接辅助函数（默认绑定 127.0.0.1 隔离回环，跨虚拟机时显式传入实验网卡 IPv4）
SOCKET CreateListenSocket(uint16_t port, const std::string& bind_ip = "127.0.0.1");
SOCKET ConnectToHost(const std::string& ip, uint16_t port);
void   SafeCloseSocket(SOCKET& sock);

// 获取已连接 Socket 的对端 / 本地 IP 与端口（用于被管理端“正被管理”状态展示）
bool GetPeerEndpoint(SOCKET sock, std::string& ip, uint16_t& port);
bool GetLocalEndpoint(SOCKET sock, std::string& ip, uint16_t& port);

} // namespace sec
