#pragma once

#include <cstddef>
#include <cstdint>

#if defined(_WIN32)
#    include "csprng.win.hpp"
#else
#    include "csprng.unix.hpp"
#endif
