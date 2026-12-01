#include "net_socket.hpp"

#include <csignal>
#include <cstring>
#include <sys/select.h>
#include <sys/time.h>

namespace erim::net
{
    NetGuard::NetGuard() {
        std::signal(SIGPIPE, SIG_IGN);
    }

    NetGuard::~NetGuard() = default;

    SocketHandle create_listen_socket(
        std::string_view bind_host,
        uint16_t port,
        int backlog
    ) {
        SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd == kInvalidSocket) return kInvalidSocket;

        int opt = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        if (bind_host.empty() || bind_host == "0.0.0.0") {
            addr.sin_addr.s_addr = INADDR_ANY;
        }
        else {
            std::string host_str(bind_host);
            if (::inet_pton(AF_INET, host_str.c_str(), &addr.sin_addr) != 1) {
                close_socket(fd);
                return kInvalidSocket;
            }
        }

        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            close_socket(fd);
            return kInvalidSocket;
        }

        if (::listen(fd, backlog) < 0) {
            close_socket(fd);
            return kInvalidSocket;
        }
        return fd;
    }

    SocketHandle accept_with_timeout(
        SocketHandle listen_fd,
        int timeout_ms,
        std::string* peer_ip
    ) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);

        timeval tv{};
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        int ready = ::select(listen_fd + 1, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) return kInvalidSocket;

        sockaddr_in client_addr{};
        socklen_t client_len = sizeof(client_addr);
        SocketHandle cfd = ::accept(
            listen_fd, reinterpret_cast<sockaddr*>(&client_addr), &client_len
        );
        if (cfd == kInvalidSocket) return kInvalidSocket;

        if (peer_ip) {
            char ip_buf[INET_ADDRSTRLEN]{};
            ::inet_ntop(AF_INET, &client_addr.sin_addr, ip_buf, sizeof(ip_buf));
            *peer_ip = ip_buf;
        }
        return cfd;
    }

    SocketHandle connect_tcp(
        std::string_view host,
        uint16_t port,
        int timeout_ms
    ) {
        SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd == kInvalidSocket) return kInvalidSocket;

        set_socket_timeout(fd, timeout_ms);

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(port);
        std::string host_str(host);
        if (::inet_pton(AF_INET, host_str.c_str(), &addr.sin_addr) != 1) {
            close_socket(fd);
            return kInvalidSocket;
        }

        if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            close_socket(fd);
            return kInvalidSocket;
        }
        return fd;
    }

    bool set_socket_timeout(SocketHandle fd, int timeout_ms) {
        timeval tv{};
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        int r1     = ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        int r2     = ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        return (r1 == 0 && r2 == 0);
    }

    bool send_all(SocketHandle fd, const void* data, size_t len) {
        const auto* ptr = static_cast<const char*>(data);
        size_t sent     = 0;
        while (sent < len) {
            ssize_t n = ::send(fd, ptr + sent, len - sent, 0);
            if (n <= 0) return false;
            sent += static_cast<size_t>(n);
        }
        return true;
    }

    int64_t recv_some(SocketHandle fd, void* buf, size_t len) {
        ssize_t n = ::recv(fd, buf, len, 0);
        return static_cast<int64_t>(n);
    }

    bool recv_exact(SocketHandle fd, void* buf, size_t len) {
        auto* ptr    = static_cast<uint8_t*>(buf);
        size_t total = 0;
        while (total < len) {
            int64_t n = recv_some(fd, ptr + total, len - total);
            if (n <= 0) return false;
            total += static_cast<size_t>(n);
        }
        return true;
    }

    void close_socket(SocketHandle fd) {
        if (fd != kInvalidSocket) {
            ::close(fd);
        }
    }

    uint16_t get_socket_port(SocketHandle fd) {
        sockaddr_in addr{};
        socklen_t len = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
            return ntohs(addr.sin_port);
        }
        return 0;
    }

    std::string get_socket_local_ip(SocketHandle fd) {
        sockaddr_in addr{};
        socklen_t len = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &addr.sin_addr, buf, sizeof(buf))) {
                return buf;
            }
        }
        return "127.0.0.1";
    }

    std::string get_local_lan_ip() {
        SocketHandle s = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (s == kInvalidSocket) return "127.0.0.1";

        sockaddr_in remote{};
        remote.sin_family = AF_INET;
        remote.sin_port   = htons(80);
        ::inet_pton(AF_INET, "8.8.8.8", &remote.sin_addr);

        std::string ip = "127.0.0.1";
        if (::connect(s, reinterpret_cast<sockaddr*>(&remote), sizeof(remote)) == 0) {
            ip = get_socket_local_ip(s);
        }
        close_socket(s);
        return ip;
    }
}
