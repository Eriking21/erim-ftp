#include "tls_transport.hpp"

#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <security.h>
#include <schannel.h>

#include <algorithm>
#include <cstring>
#include <sstream>
#include <vector>

namespace erim::tls
{
    struct TlsNativeContext {
        NCRYPT_PROV_HANDLE h_prov{0};
        NCRYPT_KEY_HANDLE h_key{0};
        PCCERT_CONTEXT cert{nullptr};
        CredHandle cred{};
        bool cred_valid{false};
    };

    struct TlsNativeConn {
        TlsNativeContext* ctx{nullptr};
        erim::net::SocketHandle sock{erim::net::kInvalidSocket};
        CtxtHandle h_ctxt{};
        bool ctxt_valid{false};
        SecPkgContext_StreamSizes sizes{};
        std::vector<uint8_t> enc_buf;
        std::vector<uint8_t> dec_buf;
    };

    namespace
    {
        std::string hex_status(SECURITY_STATUS st) {
            std::ostringstream oss;
            oss << "0x" << std::hex << (unsigned long)(st);
            return oss.str();
        }
    }  // namespace

    TlsServerContext::TlsServerContext()
        : m_ctx(std::make_unique<TlsNativeContext>()) {}

    TlsServerContext::~TlsServerContext() {
        if (m_ctx->cred_valid) {
            FreeCredentialsHandle(&m_ctx->cred);
            m_ctx->cred_valid = false;
        }
        if (m_ctx->cert) {
            CertFreeCertificateContext(m_ctx->cert);
            m_ctx->cert = nullptr;
        }
        if (m_ctx->h_key) {
            NCryptFreeObject(m_ctx->h_key);
            m_ctx->h_key = 0;
        }
        if (m_ctx->h_prov) {
            NCryptFreeObject(m_ctx->h_prov);
            m_ctx->h_prov = 0;
        }
    }

    bool TlsServerContext::initialize(std::string& error_out) {
        if (m_ctx->cred_valid) return true;

        SECURITY_STATUS st = NCryptOpenStorageProvider(
            &m_ctx->h_prov, MS_KEY_STORAGE_PROVIDER, 0
        );
        if (st != ERROR_SUCCESS) {
            error_out = "NCryptOpenStorageProvider failed: " + hex_status(st);
            return false;
        }

        const wchar_t* kKeyName = L"erim_ftp_tls_rsa2048";
        st = NCryptOpenKey(m_ctx->h_prov, &m_ctx->h_key, kKeyName, 0, 0);
        if (st != ERROR_SUCCESS) {
            st = NCryptCreatePersistedKey(
                m_ctx->h_prov,
                &m_ctx->h_key,
                BCRYPT_RSA_ALGORITHM,
                kKeyName,
                0,
                NCRYPT_OVERWRITE_KEY_FLAG
            );
            if (st != ERROR_SUCCESS) {
                error_out =
                    "NCryptCreatePersistedKey failed: " + hex_status(st);
                return false;
            }

            DWORD key_bits = 2048;
            st             = NCryptSetProperty(
                m_ctx->h_key,
                NCRYPT_LENGTH_PROPERTY,
                (PBYTE)(&key_bits),
                sizeof(key_bits),
                0
            );
            if (st != ERROR_SUCCESS) {
                error_out =
                    "NCryptSetProperty(LENGTH) failed: " + hex_status(st);
                return false;
            }

            DWORD usage = NCRYPT_ALLOW_ALL_USAGES;
            NCryptSetProperty(
                m_ctx->h_key,
                NCRYPT_KEY_USAGE_PROPERTY,
                (PBYTE)(&usage),
                sizeof(usage),
                0
            );

            st = NCryptFinalizeKey(m_ctx->h_key, 0);
            if (st != ERROR_SUCCESS) {
                error_out = "NCryptFinalizeKey failed: " + hex_status(st);
                return false;
            }
        }

        // Encode subject DN "CN=erim-ftp"
        DWORD subj_size = 0;
        if (!CertStrToNameW(
                X509_ASN_ENCODING,
                L"CN=erim-ftp",
                CERT_X500_NAME_STR,
                nullptr,
                nullptr,
                &subj_size,
                nullptr
            )) {
            error_out = "CertStrToNameW sizing failed";
            return false;
        }

        std::vector<BYTE> subj_bytes(subj_size);
        if (!CertStrToNameW(
                X509_ASN_ENCODING,
                L"CN=erim-ftp",
                CERT_X500_NAME_STR,
                nullptr,
                subj_bytes.data(),
                &subj_size,
                nullptr
            )) {
            error_out = "CertStrToNameW encoding failed";
            return false;
        }

        CERT_NAME_BLOB subject_blob{};
        subject_blob.cbData = subj_size;
        subject_blob.pbData = subj_bytes.data();

        CRYPT_KEY_PROV_INFO kpi{};
        kpi.pwszContainerName = (LPWSTR)(kKeyName);
        kpi.pwszProvName      = (LPWSTR)(MS_KEY_STORAGE_PROVIDER);
        kpi.dwProvType        = 0;
        kpi.dwFlags           = 0;
        kpi.dwKeySpec         = 0;

        CRYPT_ALGORITHM_IDENTIFIER sig_alg{};
        sig_alg.pszObjId = (LPSTR)(szOID_RSA_SHA256RSA);

        SYSTEMTIME start_time{};
        GetSystemTime(&start_time);
        SYSTEMTIME end_time = start_time;
        end_time.wYear      = (WORD)(end_time.wYear + 10);

        m_ctx->cert = CertCreateSelfSignCertificate(
            (HCRYPTPROV_OR_NCRYPT_KEY_HANDLE)(m_ctx->h_key),
            &subject_blob,
            0,
            &kpi,
            &sig_alg,
            &start_time,
            &end_time,
            nullptr
        );
        if (!m_ctx->cert) {
            error_out = "CertCreateSelfSignCertificate failed: "
                        + std::to_string(GetLastError());
            return false;
        }

        SCHANNEL_CRED sc{};
        sc.dwVersion = SCHANNEL_CRED_VERSION;
        sc.cCreds    = 1;
        sc.paCred    = &m_ctx->cert;
        sc.dwFlags   = SCH_CRED_NO_DEFAULT_CREDS | SCH_USE_STRONG_CRYPTO;

        TimeStamp expiry{};
        st = AcquireCredentialsHandleW(
            nullptr,
            (LPWSTR)(UNISP_NAME_W),
            SECPKG_CRED_INBOUND,
            nullptr,
            &sc,
            nullptr,
            nullptr,
            &m_ctx->cred,
            &expiry
        );
        if (st != SEC_E_OK) {
            error_out = "AcquireCredentialsHandleW failed: " + hex_status(st);
            return false;
        }

        m_ctx->cred_valid = true;
        return true;
    }

    bool TlsServerContext::is_ready() const noexcept {
        return m_ctx->cred_valid;
    }

    TlsNativeContext* TlsServerContext::native_handle() noexcept {
        return m_ctx.get();
    }

    TlsConnection::TlsConnection(
        TlsServerContext& ctx, erim::net::SocketHandle sock
    )
        : m_conn(std::make_unique<TlsNativeConn>()) {
        m_conn->ctx  = ctx.native_handle();
        m_conn->sock = sock;
    }

    TlsConnection::~TlsConnection() {
        if (m_conn->ctxt_valid) {
            DeleteSecurityContext(&m_conn->h_ctxt);
            m_conn->ctxt_valid = false;
        }
    }

    bool TlsConnection::handshake(std::string& error_out) {
        if (!m_conn->ctx->cred_valid) {
            error_out = "TLS server context not initialized";
            return false;
        }

        DWORD req_flags = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT
                          | ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR
                          | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;

        bool first = true;
        while (true) {
            if (m_conn->enc_buf.empty()) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) {
                    error_out = "Connection closed during TLS handshake";
                    return false;
                }
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
            }

            SecBuffer in_bufs[2]{};
            in_bufs[0].BufferType = SECBUFFER_TOKEN;
            in_bufs[0].pvBuffer   = m_conn->enc_buf.data();
            in_bufs[0].cbBuffer   = (unsigned long)(m_conn->enc_buf.size());
            in_bufs[1].BufferType = SECBUFFER_EMPTY;

            SecBufferDesc in_desc{};
            in_desc.ulVersion = SECBUFFER_VERSION;
            in_desc.cBuffers  = 2;
            in_desc.pBuffers  = in_bufs;

            SecBuffer out_bufs[1]{};
            out_bufs[0].BufferType = SECBUFFER_TOKEN;
            out_bufs[0].pvBuffer   = nullptr;
            out_bufs[0].cbBuffer   = 0;

            SecBufferDesc out_desc{};
            out_desc.ulVersion = SECBUFFER_VERSION;
            out_desc.cBuffers  = 1;
            out_desc.pBuffers  = out_bufs;

            DWORD out_flags = 0;
            TimeStamp expiry{};

            SECURITY_STATUS st = AcceptSecurityContext(
                &m_conn->ctx->cred,
                first ? nullptr : &m_conn->h_ctxt,
                &in_desc,
                req_flags,
                0,
                &m_conn->h_ctxt,
                &out_desc,
                &out_flags,
                &expiry
            );

            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) {
                    error_out =
                        "Connection closed while reading incomplete TLS record";
                    return false;
                }
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
                continue;
            }

            if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) {
                first              = false;
                m_conn->ctxt_valid = true;

                if (out_bufs[0].cbBuffer > 0
                    && out_bufs[0].pvBuffer != nullptr) {
                    bool ok = erim::net::send_all(
                        m_conn->sock, out_bufs[0].pvBuffer, out_bufs[0].cbBuffer
                    );
                    FreeContextBuffer(out_bufs[0].pvBuffer);
                    if (!ok) {
                        error_out = "Failed to send TLS handshake response";
                        return false;
                    }
                }

                if (in_bufs[1].BufferType == SECBUFFER_EXTRA
                    && in_bufs[1].cbBuffer > 0) {
                    size_t extra = in_bufs[1].cbBuffer;
                    std::memmove(
                        m_conn->enc_buf.data(),
                        m_conn->enc_buf.data()
                            + (m_conn->enc_buf.size() - extra),
                        extra
                    );
                    m_conn->enc_buf.resize(extra);
                }
                else {
                    m_conn->enc_buf.clear();
                }

                if (st == SEC_E_OK) {
                    SECURITY_STATUS qs = QueryContextAttributesW(
                        &m_conn->h_ctxt, SECPKG_ATTR_STREAM_SIZES,
                        &m_conn->sizes
                    );
                    if (qs != SEC_E_OK) {
                        error_out =
                            "QueryContextAttributes(STREAM_SIZES) failed: "
                            + hex_status(qs);
                        return false;
                    }
                    return true;
                }
                continue;
            }

            if (out_bufs[0].pvBuffer != nullptr) {
                FreeContextBuffer(out_bufs[0].pvBuffer);
            }
            error_out = "AcceptSecurityContext failed: " + hex_status(st);
            return false;
        }
    }

    bool TlsConnection::send_all(const void* data, size_t len) {
        if (!m_conn->ctxt_valid) return false;
        const auto* ptr = (const uint8_t*)(data);
        size_t off      = 0;

        const size_t max_msg = m_conn->sizes.cbMaximumMessage;
        std::vector<uint8_t> frame(
            m_conn->sizes.cbHeader + max_msg + m_conn->sizes.cbTrailer
        );

        while (off < len) {
            size_t chunk = std::min(max_msg, len - off);
            std::memcpy(
                frame.data() + m_conn->sizes.cbHeader, ptr + off, chunk
            );

            SecBuffer bufs[4]{};
            bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
            bufs[0].pvBuffer   = frame.data();
            bufs[0].cbBuffer   = m_conn->sizes.cbHeader;

            bufs[1].BufferType = SECBUFFER_DATA;
            bufs[1].pvBuffer   = frame.data() + m_conn->sizes.cbHeader;
            bufs[1].cbBuffer   = (unsigned long)(chunk);

            bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
            bufs[2].pvBuffer   = frame.data() + m_conn->sizes.cbHeader + chunk;
            bufs[2].cbBuffer   = m_conn->sizes.cbTrailer;

            bufs[3].BufferType = SECBUFFER_EMPTY;

            SecBufferDesc desc{};
            desc.ulVersion = SECBUFFER_VERSION;
            desc.cBuffers  = 4;
            desc.pBuffers  = bufs;

            SECURITY_STATUS st = EncryptMessage(&m_conn->h_ctxt, 0, &desc, 0);
            if (st != SEC_E_OK) return false;

            size_t total_out =
                bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
            if (!erim::net::send_all(m_conn->sock, frame.data(), total_out)) {
                return false;
            }
            off += chunk;
        }
        return true;
    }

    int64_t TlsConnection::recv_some(void* buf, size_t len) {
        if (!m_conn->ctxt_valid) return -1;

        while (m_conn->dec_buf.empty()) {
            if (m_conn->enc_buf.empty()) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) return n;
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
            }

            SecBuffer bufs[4]{};
            bufs[0].BufferType = SECBUFFER_DATA;
            bufs[0].pvBuffer   = m_conn->enc_buf.data();
            bufs[0].cbBuffer   = (unsigned long)(m_conn->enc_buf.size());
            bufs[1].BufferType = SECBUFFER_EMPTY;
            bufs[2].BufferType = SECBUFFER_EMPTY;
            bufs[3].BufferType = SECBUFFER_EMPTY;

            SecBufferDesc desc{};
            desc.ulVersion = SECBUFFER_VERSION;
            desc.cBuffers  = 4;
            desc.pBuffers  = bufs;

            SECURITY_STATUS st =
                DecryptMessage(&m_conn->h_ctxt, &desc, 0, nullptr);
            if (st == SEC_E_INCOMPLETE_MESSAGE) {
                uint8_t tmp[16384];
                int64_t n =
                    erim::net::recv_some(m_conn->sock, tmp, sizeof(tmp));
                if (n <= 0) return n;
                m_conn->enc_buf.insert(m_conn->enc_buf.end(), tmp, tmp + n);
                continue;
            }

            if (st == SEC_I_CONTEXT_EXPIRED) {
                m_conn->enc_buf.clear();
                return 0;
            }

            if (st != SEC_E_OK && st != SEC_I_RENEGOTIATE) {
                return -1;
            }

            const uint8_t* extra_ptr = nullptr;
            size_t extra_len         = 0;

            for (int i = 0; i < 4; ++i) {
                if (bufs[i].BufferType == SECBUFFER_DATA
                    && bufs[i].cbBuffer > 0) {
                    const auto* p = (const uint8_t*)(bufs[i].pvBuffer);
                    m_conn->dec_buf.insert(
                        m_conn->dec_buf.end(), p, p + bufs[i].cbBuffer
                    );
                }
                else if (bufs[i].BufferType == SECBUFFER_EXTRA
                         && bufs[i].cbBuffer > 0) {
                    extra_ptr = (const uint8_t*)(bufs[i].pvBuffer);
                    extra_len = bufs[i].cbBuffer;
                }
            }

            if (extra_ptr && extra_len > 0) {
                std::memmove(m_conn->enc_buf.data(), extra_ptr, extra_len);
                m_conn->enc_buf.resize(extra_len);
            }
            else {
                m_conn->enc_buf.clear();
            }

            if (st == SEC_I_RENEGOTIATE) {
                std::string ignore_err;
                if (!handshake(ignore_err)) return -1;
            }
        }

        size_t take = std::min(len, m_conn->dec_buf.size());
        std::memcpy(buf, m_conn->dec_buf.data(), take);
        m_conn->dec_buf.erase(
            m_conn->dec_buf.begin(), m_conn->dec_buf.begin() + (ptrdiff_t)(take)
        );
        return (int64_t)(take);
    }

    void TlsConnection::shutdown() {
        if (!m_conn->ctxt_valid) return;
        DWORD shutdown_val = SCHANNEL_SHUTDOWN;
        SecBuffer tok{};
        tok.BufferType = SECBUFFER_TOKEN;
        tok.pvBuffer   = &shutdown_val;
        tok.cbBuffer   = sizeof(shutdown_val);
        SecBufferDesc desc{};
        desc.ulVersion = SECBUFFER_VERSION;
        desc.cBuffers  = 1;
        desc.pBuffers  = &tok;

        if (ApplyControlToken(&m_conn->h_ctxt, &desc) == SEC_E_OK) {
            SecBuffer out_buf{};
            out_buf.BufferType = SECBUFFER_TOKEN;
            SecBufferDesc out_desc{};
            out_desc.ulVersion = SECBUFFER_VERSION;
            out_desc.cBuffers  = 1;
            out_desc.pBuffers  = &out_buf;

            DWORD req_flags = ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM;
            DWORD out_flags = 0;
            TimeStamp expiry{};
            SECURITY_STATUS st = AcceptSecurityContext(
                &m_conn->ctx->cred,
                &m_conn->h_ctxt,
                nullptr,
                req_flags,
                0,
                &m_conn->h_ctxt,
                &out_desc,
                &out_flags,
                &expiry
            );
            if ((st == SEC_E_OK || st == SEC_I_CONTEXT_EXPIRED)
                && out_buf.cbBuffer > 0 && out_buf.pvBuffer != nullptr) {
                erim::net::send_all(
                    m_conn->sock, out_buf.pvBuffer, out_buf.cbBuffer
                );
                FreeContextBuffer(out_buf.pvBuffer);
            }
        }
    }
}
