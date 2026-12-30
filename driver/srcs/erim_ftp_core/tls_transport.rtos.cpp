#include "tls_transport.hpp"

// Fail-closed RTOS stub: use erim-tls (ftp_tls_bridge.hpp / TlsEngine) for FTPS.
namespace erim::tls
{
    struct TlsNativeContext {
        int unused{0};
    };

    struct TlsNativeConn {
        erim::net::SocketHandle sock{erim::net::kInvalidSocket};
    };

    TlsServerContext::TlsServerContext()
        : m_ctx(std::make_unique<TlsNativeContext>()) {}

    TlsServerContext::~TlsServerContext() = default;

    bool TlsServerContext::initialize(std::string& error_out) {
        error_out = "Legacy FTPS backend disabled on RTOS; use erim-tls";
        return false;
    }

    bool TlsServerContext::is_ready() const noexcept { return false; }

    TlsNativeContext* TlsServerContext::native_handle() noexcept {
        return m_ctx.get();
    }

    TlsConnection::TlsConnection(TlsServerContext&, erim::net::SocketHandle sock)
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->sock = sock;
    }

    TlsConnection::~TlsConnection() = default;

    bool TlsConnection::handshake(std::string& error_out) {
        error_out = "Legacy FTPS backend disabled on RTOS; use erim-tls";
        return false;
    }

    bool TlsConnection::send_all(const void*, size_t) { return false; }

    int64_t TlsConnection::recv_some(void*, size_t) { return -1; }

    void TlsConnection::shutdown() {}
}  // namespace erim::tls
