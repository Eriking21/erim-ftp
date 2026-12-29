#pragma once

#include <atomic>
#include <cstdint>

#include "primitives.hxx"

namespace erim::ftp
{
    inline constexpr erim::unified::SnapDesc kFtpDeviceSnaps[] = {
        {"dev", erim::unified::TypeCode::VAR_U64()},
        {"connected", erim::unified::TypeCode::VAR_BOOL()},
        {"status", erim::unified::TypeCode::VAR_U32()},
        {"pending", erim::unified::TypeCode::VAR_U32()},
        {"err_code", erim::unified::TypeCode::VAR_U32()},
        {"active_clients", erim::unified::TypeCode::VAR_U32()},
        {"bytes_done", erim::unified::TypeCode::VAR_U64()},
        {"total_bytes", erim::unified::TypeCode::VAR_U64()},
        {"cwd", erim::unified::TypeCode::VEC_UTF8()},
        {"last_file", erim::unified::TypeCode::VEC_UTF8()},
        {"server", erim::unified::TypeCode::VAR_U64()},
    };

    struct FtpSnaps {
        erim::unified::Snap* const dev;
        erim::unified::Snap* const connected;
        erim::unified::Snap* const status;
        erim::unified::Snap* const pending;
        erim::unified::Snap* const err_code;
        erim::unified::Snap* const active_clients;
        erim::unified::Snap* const bytes_done;
        erim::unified::Snap* const total_bytes;
        erim::unified::Snap* const cwd;
        erim::unified::Snap* const last_file;
        erim::unified::Snap* const server;
    };

    struct FtpStatusReq {
        uint8_t* out_state{
            nullptr
        };  // 0=Stopped, 1=Starting, 2=Listening, 3=Error
        std::atomic<uint32_t>* out_done{nullptr};
    };

    struct FtpLib {
        static constexpr erim::FixedString kDriver{"ftp"};

        erim::LibSlot<"start", void, FtpSnaps> start{};
        erim::LibSlot<"stop", void, FtpSnaps> stop{};
        erim::LibSlot<"status", FtpStatusReq, FtpSnaps> status{};
        erim::LibSlot<"run_server", void, FtpSnaps> run_server{};
    };
}  // namespace erim::ftp
