#pragma once

#include <iostream>
#include <string_view>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace erim::ui
{
    inline constexpr std::string_view NC     = "\033[0m";
    inline constexpr std::string_view BOLD   = "\033[1m";
    inline constexpr std::string_view RED    = "\033[31m";
    inline constexpr std::string_view GREEN  = "\033[32m";
    inline constexpr std::string_view YELLOW = "\033[33m";
    inline constexpr std::string_view CYAN   = "\033[36m";
    inline constexpr std::string_view GRAY   = "\033[90m";

    inline void enable_ansi() noexcept {
#if defined(_WIN32)
        HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
        if (h_out != INVALID_HANDLE_VALUE) {
            DWORD mode = 0;
            if (GetConsoleMode(h_out, &mode)) {
                SetConsoleMode(h_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
        SetConsoleOutputCP(CP_UTF8);
#endif
    }

    inline void banner(std::string_view text) {
        std::cout << BOLD << CYAN << "\n=== " << text << " ===" << NC << "\n";
    }

    inline void step(std::string_view text) {
        std::cout << CYAN << "-> " << NC << text << "\n";
    }

    inline void ok(std::string_view text) {
        std::cout << GREEN << "[OK] " << NC << text << "\n";
    }

    inline void warn(std::string_view text) {
        std::cout << YELLOW << "[WARN] " << NC << text << "\n";
    }

    inline void error(std::string_view text) {
        std::cerr << RED << "[ERR] " << NC << text << "\n";
    }
}
