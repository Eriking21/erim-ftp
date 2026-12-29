#include "tls_transport.hpp"

#if defined(ERIM_HAS_OPENSSL)
#    include <openssl/ssl.h>
#    include <openssl/err.h>
#    include <openssl/evp.h>
#    include <openssl/x509.h>
#endif

#include <cstring>

namespace erim::tls
{
    struct TlsNativeContext {
#if defined(ERIM_HAS_OPENSSL)
        SSL_CTX* ssl_ctx{nullptr};
#else
        int unused{0};
#endif
    };

    struct TlsNativeConn {
#if defined(ERIM_HAS_OPENSSL)
        SSL* ssl{nullptr};
#endif
        erim::net::SocketHandle sock{erim::net::kInvalidSocket};
    };

    TlsServerContext::TlsServerContext()
        : m_ctx(std::make_unique<TlsNativeContext>()) {}

    TlsServerContext::~TlsServerContext() {
#if defined(ERIM_HAS_OPENSSL)
        if (m_ctx->ssl_ctx) {
            SSL_CTX_free(m_ctx->ssl_ctx);
            m_ctx->ssl_ctx = nullptr;
        }
#endif
    }

    bool TlsServerContext::initialize(std::string& error_out) {
#if defined(ERIM_HAS_OPENSSL)
        if (m_ctx->ssl_ctx) return true;
        m_ctx->ssl_ctx = SSL_CTX_new(TLS_server_method());
        if (!m_ctx->ssl_ctx) {
            error_out = "SSL_CTX_new failed";
            return false;
        }

        EVP_PKEY* pkey = EVP_RSA_gen(2048);
        if (!pkey) {
            error_out = "EVP_RSA_gen failed";
            return false;
        }

        X509* x509 = X509_new();
        ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
        X509_gmtime_adj(X509_get_notBefore(x509), 0);
        X509_gmtime_adj(X509_get_notAfter(x509), 315360000L);
        X509_set_pubkey(x509, pkey);
        X509_NAME* name = X509_get_subject_name(x509);
        X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, (const unsigned char*)("erim-ftp"), -1,
            -1, 0
        );
        X509_set_issuer_name(x509, name);
        X509_sign(x509, pkey, EVP_sha256());

        int r1 = SSL_CTX_use_certificate(m_ctx->ssl_ctx, x509);
        int r2 = SSL_CTX_use_PrivateKey(m_ctx->ssl_ctx, pkey);
        X509_free(x509);
        EVP_PKEY_free(pkey);

        if (r1 != 1 || r2 != 1) {
            error_out = "Failed to bind self-signed cert/key to SSL_CTX";
            return false;
        }
        return true;
#else
        error_out = "FTPS on Unix requires OpenSSL (libssl-dev) at build time";
        return false;
#endif
    }

    bool TlsServerContext::is_ready() const noexcept {
#if defined(ERIM_HAS_OPENSSL)
        return m_ctx->ssl_ctx != nullptr;
#else
        return false;
#endif
    }

    TlsNativeContext* TlsServerContext::native_handle() noexcept {
        return m_ctx.get();
    }

    TlsConnection::TlsConnection(
        TlsServerContext& ctx, erim::net::SocketHandle sock
    )
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->sock = sock;
#if defined(ERIM_HAS_OPENSSL)
        if (ctx.native_handle()->ssl_ctx) {
            m_conn->ssl = SSL_new(ctx.native_handle()->ssl_ctx);
            SSL_set_fd(m_conn->ssl, sock);
        }
#else
        (void)ctx;
#endif
    }

    TlsConnection::~TlsConnection() {
#if defined(ERIM_HAS_OPENSSL)
        if (m_conn->ssl) {
            SSL_free(m_conn->ssl);
            m_conn->ssl = nullptr;
        }
#endif
    }

    bool TlsConnection::handshake(std::string& error_out) {
#if defined(ERIM_HAS_OPENSSL)
        if (!m_conn->ssl) {
            error_out = "SSL object not initialized";
            return false;
        }
        if (SSL_accept(m_conn->ssl) <= 0) {
            error_out = "SSL_accept handshake failed";
            return false;
        }
        return true;
#else
        error_out = "OpenSSL not available";
        return false;
#endif
    }

    bool TlsConnection::send_all(const void* data, size_t len) {
#if defined(ERIM_HAS_OPENSSL)
        const auto* ptr = (const uint8_t*)(data);
        size_t off      = 0;
        while (off < len) {
            int n = SSL_write(m_conn->ssl, ptr + off, (int)(len - off));
            if (n <= 0) return false;
            off += (size_t)(n);
        }
        return true;
#else
        (void)data;
        (void)len;
        return false;
#endif
    }

    int64_t TlsConnection::recv_some(void* buf, size_t len) {
#if defined(ERIM_HAS_OPENSSL)
        int n = SSL_read(m_conn->ssl, buf, (int)(len));
        return (int64_t)(n);
#else
        (void)buf;
        (void)len;
        return -1;
#endif
    }

    void TlsConnection::shutdown() {
#if defined(ERIM_HAS_OPENSSL)
        if (m_conn->ssl) {
            SSL_shutdown(m_conn->ssl);
        }
#endif
    }
}
