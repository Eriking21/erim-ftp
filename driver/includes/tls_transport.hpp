#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "net_socket.hpp"

#if defined(_WIN32)
#    include "tls_transport.win.hpp"
#else
#    include "tls_transport.unix.hpp"
#endif

namespace erim::tls
{
    class TlsServerContext final {
       public:
        TlsServerContext();
        ~TlsServerContext();

        TlsServerContext(const TlsServerContext&)            = delete;
        TlsServerContext& operator=(const TlsServerContext&) = delete;

        bool initialize(std::string& error_out);
        [[nodiscard]] bool is_ready() const noexcept;

        [[nodiscard]] TlsNativeContext* native_handle() noexcept;

       private:
        std::unique_ptr<TlsNativeContext> m_ctx;
    };

    class TlsConnection final {
       public:
        TlsConnection(TlsServerContext& ctx, erim::net::SocketHandle sock);
        ~TlsConnection();

        TlsConnection(const TlsConnection&)            = delete;
        TlsConnection& operator=(const TlsConnection&) = delete;

        bool handshake(std::string& error_out);
        bool send_all(const void* data, size_t len);
        int64_t recv_some(void* buf, size_t len);
        void shutdown();

       private:
        std::unique_ptr<TlsNativeConn> m_conn;
    };
}
