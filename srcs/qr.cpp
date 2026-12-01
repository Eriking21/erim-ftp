#include "erim_qr/qr.hpp"

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <vector>

namespace erim::qr
{
    namespace
    {
        struct VersionSpec {
            int version;
            int total_codewords;
            int data_codewords;
            int ec_codewords_per_block;
            int num_blocks;
            int align_center; // 0 for v1, single alignment coordinate for v2..v6
        };

        // ISO/IEC 18004 Table 9 — ECC Level M, Versions 1..6 (byte mode max: 14..106 bytes)
        constexpr VersionSpec kVersions[] = {
            {1,  26,  16, 10, 1,  0},
            {2,  44,  28, 16, 1, 18},
            {3,  70,  44, 26, 1, 22},
            {4, 100,  64, 18, 2, 26},
            {5, 134,  86, 24, 2, 30},
            {6, 172, 108, 16, 4, 34}
        };

        uint8_t gf_mul(uint8_t a, uint8_t b) noexcept {
            uint8_t res = 0;
            for (int i = 0; i < 8; ++i) {
                if (b & 1u) res ^= a;
                bool hi = (a & 0x80u) != 0;
                a       = static_cast<uint8_t>(a << 1);
                if (hi) a ^= 0x1du; // x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
                b >>= 1;
            }
            return res;
        }

        std::vector<uint8_t> rs_generator(int degree) {
            std::vector<uint8_t> poly = {1};
            uint8_t              root = 1;
            for (int i = 0; i < degree; ++i) {
                std::vector<uint8_t> next(poly.size() + 1, 0);
                for (size_t j = 0; j < poly.size(); ++j) {
                    next[j]     ^= poly[j];
                    next[j + 1] ^= gf_mul(poly[j], root);
                }
                poly = std::move(next);
                root = gf_mul(root, 2);
            }
            return poly;
        }

        std::vector<uint8_t> rs_remainder(
            const std::vector<uint8_t>& data,
            const std::vector<uint8_t>& gen
        ) {
            size_t               ec_len = gen.size() - 1;
            std::vector<uint8_t> rem(ec_len, 0);
            for (uint8_t b : data) {
                uint8_t factor = static_cast<uint8_t>(b ^ rem[0]);
                for (size_t i = 0; i + 1 < ec_len; ++i) {
                    rem[i] = rem[i + 1];
                }
                rem[ec_len - 1] = 0;
                for (size_t i = 0; i < ec_len; ++i) {
                    rem[i] ^= gf_mul(gen[i + 1], factor);
                }
            }
            return rem;
        }

        uint32_t format_bits_level_m(int mask) noexcept {
            // ECC level M = 00 (2 bits), mask = 3 bits
            uint32_t data = static_cast<uint32_t>((0u << 3) | (static_cast<uint32_t>(mask) & 7u));
            uint32_t rem  = data;
            for (int i = 0; i < 10; ++i) {
                rem = (rem << 1) ^ ((rem >> 9) * 0x537u);
            }
            return ((data << 10) | rem) ^ 0x5412u;
        }

        bool apply_mask_cond(int mask, int x, int y) noexcept {
            switch (mask) {
                case 0: return ((x + y) % 2) == 0;
                case 1: return (y % 2) == 0;
                case 2: return (x % 3) == 0;
                case 3: return ((x + y) % 3) == 0;
                case 4: return (((y / 2) + (x / 3)) % 2) == 0;
                case 5: return (((x * y) % 2) + ((x * y) % 3)) == 0;
                case 6: return ((((x * y) % 2) + ((x * y) % 3)) % 2) == 0;
                case 7: return ((((x + y) % 2) + ((x * y) % 3)) % 2) == 0;
                default: return false;
            }
        }

        int compute_penalty(const std::vector<uint8_t>& m, int sz) noexcept {
            int score = 0;
            // Rule 1: adjacent same-color runs
            for (int y = 0; y < sz; ++y) {
                int run = 1;
                for (int x = 1; x < sz; ++x) {
                    if (m[static_cast<size_t>(y * sz + x)] == m[static_cast<size_t>(y * sz + x - 1)]) {
                        ++run;
                    }
                    else {
                        if (run >= 5) score += 3 + (run - 5);
                        run = 1;
                    }
                }
                if (run >= 5) score += 3 + (run - 5);
            }
            for (int x = 0; x < sz; ++x) {
                int run = 1;
                for (int y = 1; y < sz; ++y) {
                    if (m[static_cast<size_t>(y * sz + x)] == m[static_cast<size_t>((y - 1) * sz + x)]) {
                        ++run;
                    }
                    else {
                        if (run >= 5) score += 3 + (run - 5);
                        run = 1;
                    }
                }
                if (run >= 5) score += 3 + (run - 5);
            }
            // Rule 2: 2x2 same-color blocks
            for (int y = 0; y + 1 < sz; ++y) {
                for (int x = 0; x + 1 < sz; ++x) {
                    uint8_t c = m[static_cast<size_t>(y * sz + x)];
                    if (c == m[static_cast<size_t>(y * sz + x + 1)]
                        && c == m[static_cast<size_t>((y + 1) * sz + x)]
                        && c == m[static_cast<size_t>((y + 1) * sz + x + 1)]) {
                        score += 3;
                    }
                }
            }
            return score;
        }
    } // namespace

    QrCode encode_text(std::string_view text) {
        // Choose smallest version v1..v6 that fits byte-mode payload (4+8 bits header + 4 bits term)
        const VersionSpec* spec = nullptr;
        for (const auto& vs : kVersions) {
            size_t max_bytes = static_cast<size_t>(vs.data_codewords) - 2u;
            if (text.size() <= max_bytes) {
                spec = &vs;
                break;
            }
        }
        if (!spec) {
            // Truncate gracefully if > 106 bytes
            spec = &kVersions[5];
            text = text.substr(0, static_cast<size_t>(spec->data_codewords) - 2u);
        }

        // Build bit stream: Mode 0100 (byte), 8-bit length, payload bytes, terminator, pad bytes
        std::vector<uint8_t> bits;
        auto push_bits = [&](uint32_t val, int count) {
            for (int i = count - 1; i >= 0; --i) {
                bits.push_back(static_cast<uint8_t>((val >> i) & 1u));
            }
        };

        push_bits(0b0100u, 4);
        push_bits(static_cast<uint32_t>(text.size()), 8);
        for (char c : text) {
            push_bits(static_cast<uint8_t>(c), 8);
        }

        const size_t data_bit_cap = static_cast<size_t>(spec->data_codewords) * 8u;
        size_t       term_bits    = std::min<size_t>(4u, data_bit_cap - bits.size());
        push_bits(0u, static_cast<int>(term_bits));
        while (bits.size() % 8u != 0u) bits.push_back(0u);

        std::vector<uint8_t> data_cw;
        data_cw.reserve(static_cast<size_t>(spec->data_codewords));
        for (size_t i = 0; i < bits.size(); i += 8) {
            uint8_t b = 0;
            for (int j = 0; j < 8; ++j) {
                b = static_cast<uint8_t>((b << 1) | bits[i + static_cast<size_t>(j)]);
            }
            data_cw.push_back(b);
        }
        const uint8_t pad_bytes[2] = {0xECu, 0x11u};
        size_t        pad_idx      = 0;
        while (data_cw.size() < static_cast<size_t>(spec->data_codewords)) {
            data_cw.push_back(pad_bytes[pad_idx++ & 1u]);
        }

        // Split into RS blocks and interleave (all blocks equal size for v1..v6 Level M)
        const int    nb     = spec->num_blocks;
        const size_t blk_sz = static_cast<size_t>(spec->data_codewords / nb);
        const auto   gen    = rs_generator(spec->ec_codewords_per_block);

        std::vector<std::vector<uint8_t>> data_blocks(static_cast<size_t>(nb));
        std::vector<std::vector<uint8_t>> ec_blocks(static_cast<size_t>(nb));
        for (int b = 0; b < nb; ++b) {
            auto beg = data_cw.begin() + static_cast<ptrdiff_t>(static_cast<size_t>(b) * blk_sz);
            data_blocks[static_cast<size_t>(b)].assign(beg, beg + static_cast<ptrdiff_t>(blk_sz));
            ec_blocks[static_cast<size_t>(b)] = rs_remainder(data_blocks[static_cast<size_t>(b)], gen);
        }

        std::vector<uint8_t> final_cw;
        final_cw.reserve(static_cast<size_t>(spec->total_codewords));
        for (size_t i = 0; i < blk_sz; ++i) {
            for (int b = 0; b < nb; ++b) {
                final_cw.push_back(data_blocks[static_cast<size_t>(b)][i]);
            }
        }
        for (int i = 0; i < spec->ec_codewords_per_block; ++i) {
            for (int b = 0; b < nb; ++b) {
                final_cw.push_back(ec_blocks[static_cast<size_t>(b)][static_cast<size_t>(i)]);
            }
        }

        // Build base matrix with function patterns
        const int            sz = spec->version * 4 + 17;
        std::vector<uint8_t> base(static_cast<size_t>(sz * sz), 0);
        std::vector<uint8_t> is_func(static_cast<size_t>(sz * sz), 0);

        auto set_func = [&](int x, int y, bool dark) {
            if (x < 0 || y < 0 || x >= sz || y >= sz) return;
            base[static_cast<size_t>(y * sz + x)]    = dark ? 1u : 0u;
            is_func[static_cast<size_t>(y * sz + x)] = 1u;
        };

        auto draw_finder = [&](int cx, int cy) {
            for (int dy = -4; dy <= 4; ++dy) {
                for (int dx = -4; dx <= 4; ++dx) {
                    int dist = std::max(std::abs(dx), std::abs(dy));
                    set_func(cx + dx, cy + dy, dist != 2 && dist != 4);
                }
            }
        };

        // Timing patterns
        for (int i = 0; i < sz; ++i) {
            set_func(6, i, (i % 2) == 0);
            set_func(i, 6, (i % 2) == 0);
        }

        // Finder patterns + separators
        draw_finder(3, 3);
        draw_finder(sz - 4, 3);
        draw_finder(3, sz - 4);

        // Alignment pattern (v2..v6 have 1 center at (align_center, align_center))
        if (spec->align_center > 0) {
            int ac = spec->align_center;
            for (int dy = -2; dy <= 2; ++dy) {
                for (int dx = -2; dx <= 2; ++dx) {
                    int dist = std::max(std::abs(dx), std::abs(dy));
                    set_func(ac + dx, ac + dy, dist != 1);
                }
            }
        }

        // Reserve format info strips + dark module
        for (int i = 0; i <= 8; ++i) {
            if (i != 6) {
                set_func(8, i, false);
                set_func(i, 8, false);
            }
        }
        for (int i = 0; i < 8; ++i) {
            set_func(sz - 1 - i, 8, false);
        }
        for (int i = 0; i < 7; ++i) {
            set_func(8, sz - 1 - i, false);
        }
        set_func(8, sz - 8, true); // always dark module

        // Place data bits in zigzag columns
        size_t bit_idx = 0;
        size_t total_bits = final_cw.size() * 8u;
        for (int right = sz - 1; right >= 1; right -= 2) {
            if (right == 6) right = 5;
            for (int vert = 0; vert < sz; ++vert) {
                for (int j = 0; j < 2; ++j) {
                    int  x      = right - j;
                    bool upward = (((right + 1) & 2) == 0);
                    int  y      = upward ? (sz - 1 - vert) : vert;
                    if (!is_func[static_cast<size_t>(y * sz + x)]) {
                        bool dark = false;
                        if (bit_idx < total_bits) {
                            uint8_t byte = final_cw[bit_idx >> 3];
                            dark         = ((byte >> (7 - (bit_idx & 7))) & 1u) != 0;
                            ++bit_idx;
                        }
                        base[static_cast<size_t>(y * sz + x)] = dark ? 1u : 0u;
                    }
                }
            }
        }

        // Evaluate all 8 masks and pick lowest penalty
        int                  best_score = INT_MAX;
        std::vector<uint8_t> best_grid;

        for (int mask = 0; mask < 8; ++mask) {
            std::vector<uint8_t> cand = base;
            for (int y = 0; y < sz; ++y) {
                for (int x = 0; x < sz; ++x) {
                    size_t idx = static_cast<size_t>(y * sz + x);
                    if (!is_func[idx] && apply_mask_cond(mask, x, y)) {
                        cand[idx] ^= 1u;
                    }
                }
            }

            uint32_t fmt = format_bits_level_m(mask);
            auto     fbit = [&](int i) -> uint8_t {
                return static_cast<uint8_t>((fmt >> i) & 1u);
            };
            // Top-left format strip
            for (int i = 0; i <= 5; ++i) cand[static_cast<size_t>(i * sz + 8)] = fbit(i);
            cand[static_cast<size_t>(7 * sz + 8)] = fbit(6);
            cand[static_cast<size_t>(8 * sz + 8)] = fbit(7);
            cand[static_cast<size_t>(8 * sz + 7)] = fbit(8);
            for (int i = 9; i < 15; ++i) {
                cand[static_cast<size_t>(8 * sz + (14 - i))] = fbit(i);
            }
            // Bottom-left & top-right format strips
            for (int i = 0; i < 8; ++i) {
                cand[static_cast<size_t>(8 * sz + (sz - 1 - i))] = fbit(i);
            }
            for (int i = 8; i < 15; ++i) {
                cand[static_cast<size_t>((sz - 15 + i) * sz + 8)] = fbit(i);
            }

            int sc = compute_penalty(cand, sz);
            if (sc < best_score) {
                best_score = sc;
                best_grid  = std::move(cand);
            }
        }

        return QrCode{sz, std::move(best_grid)};
    }
}
