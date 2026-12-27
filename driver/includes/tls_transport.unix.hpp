#pragma once

#if defined(ERIM_HAS_OPENSSL)
#    include <openssl/ssl.h>
#    include <openssl/err.h>
#    include <openssl/evp.h>
#    include <openssl/x509.h>
#endif

namespace erim::tls
{
    struct TlsNativeContext {
#if defined(ERIM_HAS_OPENSSL)
        SSL_CTX* ssl_ctx{nullptr};
#else
        int unused{0};
#endif
    };

    struct TlsNativeConn;
}
