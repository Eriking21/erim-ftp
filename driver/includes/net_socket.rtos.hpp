#pragma once

#include <lwip/inet.h>
#include <lwip/sockets.h>

namespace erim::net
{
    using SocketHandle                           = int;
    inline constexpr SocketHandle kInvalidSocket = -1;
}  // namespace erim::net
