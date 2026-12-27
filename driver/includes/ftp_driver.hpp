#pragma once

#include <atomic>
#include <cstdint>

#include "primitives.hxx"

namespace erim::ftp
{
    struct FtpStatusReq {
        uint8_t* out_state{
            nullptr
        };  // 0=Stopped, 1=Starting, 2=Listening, 3=Error
        std::atomic<uint32_t>* out_done{nullptr};
    };

    struct FtpLib {
        static constexpr erim::FixedString kDriver{"ftp"};

        erim::LibSlot<"start", void> start{};
        erim::LibSlot<"stop", void> stop{};
        erim::LibSlot<"status", FtpStatusReq> status{};
        erim::LibSlot<"run_server", void> run_server{};
    };
}  // namespace erim::ftp
