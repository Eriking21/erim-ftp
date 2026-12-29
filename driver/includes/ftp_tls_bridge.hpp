#pragma once

// Optional header-only erim-tls bridge for FTPS AUTH TLS via HostResolver.
// Zero DLL->DLL link dependency on tls.dll.
//
// CRITICAL: tls.dll's TlsLib::upgrade(IoHandle) calls IoRegister
// unconditionally and takes ownership of the socket handle. Plain pre-TLS
// AUTH TLS / 234 negotiation MUST complete on the unregistered non-blocking
// socket BEFORE calling ftp_tls_driver_upgrade(...).
//
// Strict peer verification is the default (flags = kTlsFlagNone). Callers
// must fail closed if explicit TLS is required and tls.dll is unavailable or
// the upgrade fails — never silently downgrade to plaintext.

#include <atomic>
#include <cstdint>

#include "unified.hxx"

#if defined(ERIM_FTP_HAS_TLS_DRIVER)
#    include "tls_driver.hpp"
#endif

namespace erim::ftp_tls
{
    inline constexpr const char* kFtpTlsDeviceUrl  = "tls://erim-ftp";
    inline constexpr uint32_t kDefaultTlsTimeoutMs = 5000u;

    struct FtpTlsBindings {
        std::atomic<uint8_t> cb_upgrade{0u};
        std::atomic<uint8_t> cb_send{0u};
        std::atomic<uint8_t> cb_recv{0u};
        std::atomic<uint8_t> cb_close{0u};
        std::atomic<uint8_t> cb_status{0u};
    };

    namespace internal
    {
        inline FtpTlsBindings& bindings() noexcept {
            static FtpTlsBindings g_b{};
            return g_b;
        }

        enum class FtpTlsSessTag : uint8_t { Tls = 0u };
    }  // namespace internal

    inline void set_ftp_tls_bindings(
        uint8_t cb_upgrade,
        uint8_t cb_send,
        uint8_t cb_recv,
        uint8_t cb_close,
        uint8_t cb_status
    ) noexcept {
        auto& b = internal::bindings();
        b.cb_upgrade.store(cb_upgrade, std::memory_order_release);
        b.cb_send.store(cb_send, std::memory_order_release);
        b.cb_recv.store(cb_recv, std::memory_order_release);
        b.cb_close.store(cb_close, std::memory_order_release);
        b.cb_status.store(cb_status, std::memory_order_release);
    }

    [[nodiscard]] inline bool ftp_tls_driver_available() noexcept {
#if defined(ERIM_FTP_HAS_TLS_DRIVER)
        const auto& b = internal::bindings();
        return b.cb_upgrade.load(std::memory_order_acquire) != 0u
               && b.cb_send.load(std::memory_order_acquire) != 0u
               && b.cb_recv.load(std::memory_order_acquire) != 0u
               && b.cb_close.load(std::memory_order_acquire) != 0u;
#else
        return false;
#endif
    }

    [[nodiscard]] inline bool ftp_tls_driver_status_available() noexcept {
#if defined(ERIM_FTP_HAS_TLS_DRIVER)
        return internal::bindings().cb_status.load(std::memory_order_acquire)
               != 0u;
#else
        return false;
#endif
    }

#if defined(ERIM_FTP_HAS_TLS_DRIVER)
    // Upgrades an unregistered non-blocking socket after plain pre-TLS
    // AUTH TLS / 234 negotiation completes.
    // On true return, tls.dll owns io_handle and will close it on error/close.
    // On false return, caller still owns io_handle and must fail closed when
    // explicit TLS is required (never downgrade to plaintext).
    [[nodiscard]] inline bool ftp_tls_driver_upgrade(
        erim::unified::IoHandle io_handle,
        const char* sni,
        erim::tls::TlsSessionResult* out_res,
        std::atomic<uint32_t>* out_done,
        uint32_t flags             = erim::tls::kTlsFlagNone,
        uint32_t timeout_ms        = kDefaultTlsTimeoutMs,
        const char* alpn           = nullptr,
        const uint8_t* preread_buf = nullptr,
        uint32_t preread_len       = 0u,
        const uint8_t* pin_sha256  = nullptr,
        const char* device_url     = kFtpTlsDeviceUrl
    ) noexcept {
        if (io_handle == erim::unified::kInvalidIoHandle || !out_res
            || !out_done) {
            if (out_res) out_res->status = 400u;
            return false;
        }
        const uint8_t cb_up =
            internal::bindings().cb_upgrade.load(std::memory_order_acquire);
        if (cb_up == 0u || !ftp_tls_driver_available()) {
            out_res->status = 503u;
            return false;
        }

        const char* url =
            (device_url && device_url[0] != '\0') ? device_url
                                                  : kFtpTlsDeviceUrl;

        erim::tls::TlsLib tls_lib{};
        tls_lib.upgrade.idx = cb_up;

        *out_res = erim::tls::TlsSessionResult{};
        out_done->store(0u, std::memory_order_release);

        erim::tls::TlsUpgradeReq ureq{};
        ureq.io_handle   = io_handle;
        ureq.sni         = sni;
        ureq.alpn        = alpn;
        ureq.preread_buf = preread_buf;
        ureq.preread_len = preread_len;
        ureq.pin_sha256  = pin_sha256;
        ureq.timeout_ms  = (timeout_ms != 0u) ? timeout_ms
                                              : kDefaultTlsTimeoutMs;
        ureq.flags       = flags;
        ureq.out_res     = out_res;
        ureq.out_done    = out_done;

        const bool ok =
            erim::Routine<erim::unified::ROUTINE_POOL>()
                .template connect<internal::FtpTlsSessTag::Tls>(url, 2u)
                .template call<internal::FtpTlsSessTag::Tls>(
                    tls_lib.upgrade, ureq
                )
                .deliver();
        if (!ok) out_res->status = 500u;
        return ok;
    }

    [[nodiscard]] inline bool ftp_tls_driver_send(
        uint32_t session_id,
        const uint8_t* data,
        uint32_t len,
        erim::tls::TlsIoResult* out_res,
        std::atomic<uint32_t>* out_done,
        uint32_t flags         = erim::tls::kTlsSendNone,
        uint32_t timeout_ms    = kDefaultTlsTimeoutMs,
        const char* device_url = kFtpTlsDeviceUrl
    ) noexcept {
        if (session_id == erim::tls::kInvalidSess || !data || len == 0u
            || !out_res || !out_done) {
            if (out_res) out_res->status = 400u;
            return false;
        }
        const uint8_t cb_send =
            internal::bindings().cb_send.load(std::memory_order_acquire);
        if (cb_send == 0u) {
            out_res->status = 503u;
            return false;
        }
        const char* url =
            (device_url && device_url[0] != '\0') ? device_url
                                                  : kFtpTlsDeviceUrl;

        erim::tls::TlsLib tls_lib{};
        tls_lib.send.idx = cb_send;

        *out_res = erim::tls::TlsIoResult{};
        out_done->store(0u, std::memory_order_release);

        erim::tls::TlsSendReq sreq{};
        sreq.data       = data;
        sreq.out_res    = out_res;
        sreq.out_done   = out_done;
        sreq.session_id = session_id;
        sreq.len        = len;
        sreq.flags      = flags;
        sreq.timeout_ms = (timeout_ms != 0u) ? timeout_ms
                                             : kDefaultTlsTimeoutMs;

        const bool ok =
            erim::Routine<erim::unified::ROUTINE_POOL>()
                .template connect<internal::FtpTlsSessTag::Tls>(url, 2u)
                .template call<internal::FtpTlsSessTag::Tls>(tls_lib.send, sreq)
                .deliver();
        if (!ok) out_res->status = 500u;
        return ok;
    }

    [[nodiscard]] inline bool ftp_tls_driver_recv(
        uint32_t session_id,
        uint8_t* buf,
        uint32_t cap,
        erim::tls::TlsIoResult* out_res,
        std::atomic<uint32_t>* out_done,
        uint32_t timeout_ms    = kDefaultTlsTimeoutMs,
        const char* device_url = kFtpTlsDeviceUrl
    ) noexcept {
        if (session_id == erim::tls::kInvalidSess || !buf || cap == 0u
            || !out_res || !out_done) {
            if (out_res) out_res->status = 400u;
            return false;
        }
        const uint8_t cb_recv =
            internal::bindings().cb_recv.load(std::memory_order_acquire);
        if (cb_recv == 0u) {
            out_res->status = 503u;
            return false;
        }
        const char* url =
            (device_url && device_url[0] != '\0') ? device_url
                                                  : kFtpTlsDeviceUrl;

        erim::tls::TlsLib tls_lib{};
        tls_lib.recv.idx = cb_recv;

        *out_res = erim::tls::TlsIoResult{};
        out_done->store(0u, std::memory_order_release);

        erim::tls::TlsRecvReq rreq{};
        rreq.buf        = buf;
        rreq.out_res    = out_res;
        rreq.out_done   = out_done;
        rreq.session_id = session_id;
        rreq.cap        = cap;
        rreq.timeout_ms = (timeout_ms != 0u) ? timeout_ms
                                             : kDefaultTlsTimeoutMs;

        const bool ok =
            erim::Routine<erim::unified::ROUTINE_POOL>()
                .template connect<internal::FtpTlsSessTag::Tls>(url, 2u)
                .template call<internal::FtpTlsSessTag::Tls>(tls_lib.recv, rreq)
                .deliver();
        if (!ok) out_res->status = 500u;
        return ok;
    }

    [[nodiscard]] inline bool ftp_tls_driver_close(
        uint32_t session_id,
        uint32_t* out_status,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kFtpTlsDeviceUrl
    ) noexcept {
        if (session_id == erim::tls::kInvalidSess) {
            if (out_status) *out_status = 400u;
            return false;
        }
        const uint8_t cb_close =
            internal::bindings().cb_close.load(std::memory_order_acquire);
        if (cb_close == 0u) {
            if (out_status) *out_status = 503u;
            return false;
        }
        const char* url =
            (device_url && device_url[0] != '\0') ? device_url
                                                  : kFtpTlsDeviceUrl;

        erim::tls::TlsLib tls_lib{};
        tls_lib.close.idx = cb_close;

        if (out_status) *out_status = 0u;
        if (out_done) out_done->store(0u, std::memory_order_release);

        erim::tls::TlsCloseReq creq{};
        creq.out_status = out_status;
        creq.out_done   = out_done;
        creq.session_id = session_id;

        const bool ok =
            erim::Routine<erim::unified::ROUTINE_POOL>()
                .template connect<internal::FtpTlsSessTag::Tls>(url, 2u)
                .template call<internal::FtpTlsSessTag::Tls>(
                    tls_lib.close, creq
                )
                .deliver();
        if (!ok && out_status) *out_status = 500u;
        return ok;
    }

    [[nodiscard]] inline bool ftp_tls_driver_status(
        erim::tls::TlsStats* out,
        std::atomic<uint32_t>* out_done,
        const char* device_url = kFtpTlsDeviceUrl
    ) noexcept {
        if (!out || !out_done) return false;
        const uint8_t cb_status =
            internal::bindings().cb_status.load(std::memory_order_acquire);
        if (cb_status == 0u) return false;
        const char* url =
            (device_url && device_url[0] != '\0') ? device_url
                                                  : kFtpTlsDeviceUrl;

        erim::tls::TlsLib tls_lib{};
        tls_lib.status.idx = cb_status;

        *out = erim::tls::TlsStats{};
        out_done->store(0u, std::memory_order_release);

        erim::tls::TlsStatsReq sreq{};
        sreq.out      = out;
        sreq.out_done = out_done;

        return erim::Routine<erim::unified::ROUTINE_POOL>()
            .template connect<internal::FtpTlsSessTag::Tls>(url, 2u)
            .template call<internal::FtpTlsSessTag::Tls>(tls_lib.status, sreq)
            .deliver();
    }
#else
    [[nodiscard]] inline bool ftp_tls_driver_upgrade(
        erim::unified::IoHandle,
        const char*,
        void*,
        std::atomic<uint32_t>*,
        uint32_t       = 0u,
        uint32_t       = kDefaultTlsTimeoutMs,
        const char*    = nullptr,
        const uint8_t* = nullptr,
        uint32_t       = 0u,
        const uint8_t* = nullptr,
        const char*    = kFtpTlsDeviceUrl
    ) noexcept {
        return false;
    }
#endif
}  // namespace erim::ftp_tls
