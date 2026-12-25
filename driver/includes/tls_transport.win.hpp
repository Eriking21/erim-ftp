#pragma once

#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <security.h>
#include <schannel.h>

namespace erim::tls
{
    struct TlsNativeContext {
        NCRYPT_PROV_HANDLE h_prov{0};
        NCRYPT_KEY_HANDLE  h_key{0};
        PCCERT_CONTEXT     cert{nullptr};
        CredHandle         cred{};
        bool               cred_valid{false};
    };

    struct TlsNativeConn;
}
