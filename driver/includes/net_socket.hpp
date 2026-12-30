#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#if defined(ESP_PLATFORM) || defined(ERIM_RTOS)  // erim:allow-check
#    include "net_socket.rtos.hpp"
#elif defined(_WIN32)  // erim:allow-check
#    include "net_socket.win.hpp"
#else
#    include "net_socket.unix.hpp"
#endif

namespace erim::net
{
    class NetGuard final {
       public:
        NetGuard();
        ~NetGuard();
        NetGuard(const NetGuard&)            = delete;
        NetGuard& operator=(const NetGuard&) = delete;
    };

    SocketHandle create_listen_socket(
        std::string_view bind_host, uint16_t port, int backlog = 64
    );

    SocketHandle accept_with_timeout(
        SocketHandle listen_fd, int timeout_ms, std::string* peer_ip = nullptr
    );

    SocketHandle
    connect_tcp(std::string_view host, uint16_t port, int timeout_ms = 5000);

    bool set_socket_timeout(SocketHandle fd, int timeout_ms);
    bool send_all(SocketHandle fd, const void* data, size_t len);
    int64_t recv_some(SocketHandle fd, void* buf, size_t len);
    bool recv_exact(SocketHandle fd, void* buf, size_t len);
    void close_socket(SocketHandle fd);
    uint16_t get_socket_port(SocketHandle fd);
    std::string get_socket_local_ip(SocketHandle fd);
    std::string get_local_lan_ip();
}
