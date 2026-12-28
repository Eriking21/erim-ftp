#pragma once

#include <atomic>
#include <cstdint>

#include "primitives.hxx"

namespace erim::ftp
{
    inline constexpr erim::snapshot::SnapDesc kFtpDeviceSnaps[] = {
        {"dev", erim::snapshot::TypeCode::VAR_U64()},
        {"connected", erim::snapshot::TypeCode::VAR_BOOL()},
        {"status", erim::snapshot::TypeCode::VAR_U32()},
        {"pending", erim::snapshot::TypeCode::VAR_U32()},
        {"err_code", erim::snapshot::TypeCode::VAR_U32()},
        {"active_clients", erim::snapshot::TypeCode::VAR_U32()},
        {"bytes_done", erim::snapshot::TypeCode::VAR_U64()},
        {"total_bytes", erim::snapshot::TypeCode::VAR_U64()},
        {"cwd", erim::snapshot::TypeCode::VEC_UTF8()},
        {"last_file", erim::snapshot::TypeCode::VEC_UTF8()},
        {"server", erim::snapshot::TypeCode::VAR_U64()},
    };

    struct FtpSnaps {
        erim::snapshot::Snap* const dev;
        erim::snapshot::Snap* const connected;
        erim::snapshot::Snap* const status;
        erim::snapshot::Snap* const pending;
        erim::snapshot::Snap* const err_code;
        erim::snapshot::Snap* const active_clients;
        erim::snapshot::Snap* const bytes_done;
        erim::snapshot::Snap* const total_bytes;
        erim::snapshot::Snap* const cwd;
        erim::snapshot::Snap* const last_file;
        erim::snapshot::Snap* const server;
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
