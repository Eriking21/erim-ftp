#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>

namespace erim::net
{
    using SocketHandle                           = SOCKET;
    inline constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
}
