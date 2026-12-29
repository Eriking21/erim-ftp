#include "net_socket.hpp"

#include <cstring>
#include <stdexcept>

namespace erim::net
{
    NetGuard::NetGuard() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            throw std::runtime_error("WSAStartup failed");
        }
    }

    NetGuard::~NetGuard() { WSACleanup(); }

    SocketHandle create_listen_socket(
        std::string_view bind_host, uint16_t port, int backlog
    ) {
        SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd == kInvalidSocket) return kInvalidSocket;

        BOOL opt = TRUE;
        ::setsockopt(
            fd, SOL_SOCKET, SO_REUSEADDR, (const char*)(&opt), sizeof(opt)
        );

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

        if (::bind(fd, (sockaddr*)(&addr), sizeof(addr)) == SOCKET_ERROR) {
            close_socket(fd);
            return kInvalidSocket;
        }

        if (::listen(fd, backlog) == SOCKET_ERROR) {
            close_socket(fd);
            return kInvalidSocket;
        }

        // Non-blocking listen socket ensures ::accept() never hangs if a peer
        // resets between ::select() readiness and ::accept().
        u_long nb = 1u;
        if (::ioctlsocket(fd, FIONBIO, &nb) != 0) {
            close_socket(fd);
            return kInvalidSocket;
        }

        return fd;
    }

    SocketHandle accept_with_timeout(
        SocketHandle listen_fd, int timeout_ms, std::string* peer_ip
    ) {
        if (listen_fd == kInvalidSocket) return kInvalidSocket;
        if (timeout_ms < 0) timeout_ms = 0;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_fd, &rfds);

        timeval tv{};
        tv.tv_sec  = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;

        // Note: Winsock WSARecv (IoTask::IoPoll) fails with WSAENOTCONN on
        // listening sockets and IoTask::IoAccept is async without timeout.
        int ready = ::select(0, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) return kInvalidSocket;

        sockaddr_in client_addr{};
        int client_len = sizeof(client_addr);
        SocketHandle cfd =
            ::accept(listen_fd, (sockaddr*)(&client_addr), &client_len);
        if (cfd == kInvalidSocket) return kInvalidSocket;

        // Winsock inherits FIONBIO from listen_fd; restore blocking mode on cfd.
        u_long blocking = 0u;
        if (::ioctlsocket(cfd, FIONBIO, &blocking) != 0) {
            close_socket(cfd);
            return kInvalidSocket;
        }

        if (peer_ip) {
            char ip_buf[INET_ADDRSTRLEN]{};
            ::inet_ntop(AF_INET, &client_addr.sin_addr, ip_buf, sizeof(ip_buf));
            *peer_ip = ip_buf;
        }
        return cfd;
    }

    SocketHandle
    connect_tcp(std::string_view host, uint16_t port, int timeout_ms) {
        SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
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

        if (::connect(fd, (sockaddr*)(&addr), sizeof(addr)) == SOCKET_ERROR) {
            close_socket(fd);
            return kInvalidSocket;
        }
        return fd;
    }

    bool set_socket_timeout(SocketHandle fd, int timeout_ms) {
        DWORD tv = (DWORD)(timeout_ms);
        int r1   = ::setsockopt(
            fd, SOL_SOCKET, SO_RCVTIMEO, (const char*)(&tv), sizeof(tv)
        );
        int r2 = ::setsockopt(
            fd, SOL_SOCKET, SO_SNDTIMEO, (const char*)(&tv), sizeof(tv)
        );
        return (r1 == 0 && r2 == 0);
    }

    bool send_all(SocketHandle fd, const void* data, size_t len) {
        const auto* ptr = (const char*)(data);
        size_t sent     = 0;
        while (sent < len) {
            int chunk = (int)((len - sent > 65536u) ? 65536u : (len - sent));
            int n     = ::send(fd, ptr + sent, chunk, 0);
            if (n <= 0) return false;
            sent += (size_t)(n);
        }
        return true;
    }

    int64_t recv_some(SocketHandle fd, void* buf, size_t len) {
        int chunk = (int)((len > 65536u) ? 65536u : len);
        int n     = ::recv(fd, (char*)(buf), chunk, 0);
        if (n < 0) return -1;
        return (int64_t)(n);
    }

    bool recv_exact(SocketHandle fd, void* buf, size_t len) {
        auto* ptr    = (uint8_t*)(buf);
        size_t total = 0;
        while (total < len) {
            int64_t n = recv_some(fd, ptr + total, len - total);
            if (n <= 0) return false;
            total += (size_t)(n);
        }
        return true;
    }

    void close_socket(SocketHandle fd) {
        if (fd != kInvalidSocket) {
            ::closesocket(fd);
        }
    }

    uint16_t get_socket_port(SocketHandle fd) {
        sockaddr_in addr{};
        int len = sizeof(addr);
        if (::getsockname(fd, (sockaddr*)(&addr), &len) == 0) {
            return ntohs(addr.sin_port);
        }
        return 0;
    }

    std::string get_socket_local_ip(SocketHandle fd) {
        sockaddr_in addr{};
        int len = sizeof(addr);
        if (::getsockname(fd, (sockaddr*)(&addr), &len) == 0) {
            char buf[INET_ADDRSTRLEN]{};
            if (::inet_ntop(AF_INET, &addr.sin_addr, buf, sizeof(buf))) {
                return buf;
            }
        }
        return "127.0.0.1";
    }

    std::string get_local_lan_ip() {
        SocketHandle s = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == kInvalidSocket) return "127.0.0.1";

        sockaddr_in remote{};
        remote.sin_family = AF_INET;
        remote.sin_port   = htons(80);
        ::inet_pton(AF_INET, "8.8.8.8", &remote.sin_addr);

        std::string ip = "127.0.0.1";
        if (::connect(s, (sockaddr*)(&remote), sizeof(remote)) == 0) {
            ip = get_socket_local_ip(s);
        }
        close_socket(s);
        return ip;
    }
}
