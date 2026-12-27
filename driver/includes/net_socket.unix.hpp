#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace erim::net
{
    using SocketHandle                           = int;
    inline constexpr SocketHandle kInvalidSocket = -1;
}
