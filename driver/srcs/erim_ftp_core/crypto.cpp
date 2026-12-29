#include "erim_crypto/crypto.hpp"

#include <algorithm>
#include <cstring>
#include <vector>

namespace erim::crypto
{
    namespace
    {
        inline uint32_t rotr32(uint32_t x, unsigned n) noexcept {
            return (x >> n) | (x << (32u - n));
        }

        inline uint64_t rotr64(uint64_t x, unsigned n) noexcept {
            return (x >> n) | (x << (64u - n));
        }

        inline uint32_t load_be32(const uint8_t* p) noexcept {
            return ((uint32_t)(p[0]) << 24) | ((uint32_t)(p[1]) << 16)
                   | ((uint32_t)(p[2]) << 8) | (uint32_t)(p[3]);
        }

        inline void store_be32(uint8_t* p, uint32_t v) noexcept {
            p[0] = (uint8_t)((v >> 24) & 0xFFu);
            p[1] = (uint8_t)((v >> 16) & 0xFFu);
            p[2] = (uint8_t)((v >> 8) & 0xFFu);
            p[3] = (uint8_t)(v & 0xFFu);
        }

        inline uint64_t load_be64(const uint8_t* p) noexcept {
            return ((uint64_t)(p[0]) << 56) | ((uint64_t)(p[1]) << 48)
                   | ((uint64_t)(p[2]) << 40) | ((uint64_t)(p[3]) << 32)
                   | ((uint64_t)(p[4]) << 24) | ((uint64_t)(p[5]) << 16)
                   | ((uint64_t)(p[6]) << 8) | (uint64_t)(p[7]);
        }

        inline void store_be64(uint8_t* p, uint64_t v) noexcept {
            p[0] = (uint8_t)((v >> 56) & 0xFFu);
            p[1] = (uint8_t)((v >> 48) & 0xFFu);
            p[2] = (uint8_t)((v >> 40) & 0xFFu);
            p[3] = (uint8_t)((v >> 32) & 0xFFu);
            p[4] = (uint8_t)((v >> 24) & 0xFFu);
            p[5] = (uint8_t)((v >> 16) & 0xFFu);
            p[6] = (uint8_t)((v >> 8) & 0xFFu);
            p[7] = (uint8_t)(v & 0xFFu);
        }

        // =====================================================================
        // SHA-256 (FIPS 180-4)
        // =====================================================================
        constexpr uint32_t kSha256K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu,
            0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u,
            0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u,
            0xc19bf174u, 0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
            0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau, 0x983e5152u,
            0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
            0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu,
            0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u,
            0xd6990624u, 0xf40e3585u, 0x106aa070u, 0x19a4c116u, 0x1e376c08u,
            0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu,
            0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        void
        sha256_transform(uint32_t state[8], const uint8_t block[64]) noexcept {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i) {
                w[i] = load_be32(block + i * 4);
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18)
                              ^ (w[i - 15] >> 3);
                uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19)
                              ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
            uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

            for (int i = 0; i < 64; ++i) {
                uint32_t s1    = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
                uint32_t ch    = (e & f) ^ ((~e) & g);
                uint32_t temp1 = h + s1 + ch + kSha256K[i] + w[i];
                uint32_t s0    = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
                uint32_t maj   = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = s0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
            state[4] += e;
            state[5] += f;
            state[6] += g;
            state[7] += h;
        }

        // =====================================================================
        // SHA-512 (FIPS 180-4)
        // =====================================================================
        constexpr uint64_t kSha512K[80] = {
            0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL,
            0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL,
            0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL,
            0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
            0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
            0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL,
            0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL, 0x2de92c6f592b0275ULL,
            0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
            0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL,
            0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
            0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL,
            0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
            0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL,
            0x92722c851482353bULL, 0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL,
            0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
            0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
            0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL,
            0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL,
            0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL,
            0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
            0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL,
            0xc67178f2e372532bULL, 0xca273eceea26619cULL, 0xd186b8c721c0c207ULL,
            0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL,
            0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
            0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
            0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL,
            0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
        };

        void
        sha512_transform(uint64_t state[8], const uint8_t block[128]) noexcept {
            uint64_t w[80];
            for (int i = 0; i < 16; ++i) {
                w[i] = load_be64(block + i * 8);
            }
            for (int i = 16; i < 80; ++i) {
                uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8)
                              ^ (w[i - 15] >> 7);
                uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61)
                              ^ (w[i - 2] >> 6);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
            uint64_t e = state[4], f = state[5], g = state[6], h = state[7];

            for (int i = 0; i < 80; ++i) {
                uint64_t s1    = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
                uint64_t ch    = (e & f) ^ ((~e) & g);
                uint64_t temp1 = h + s1 + ch + kSha512K[i] + w[i];
                uint64_t s0    = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
                uint64_t maj   = (a & b) ^ (a & c) ^ (b & c);
                uint64_t temp2 = s0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
            state[4] += e;
            state[5] += f;
            state[6] += g;
            state[7] += h;
        }

        // =====================================================================
        // AES-256 (FIPS 197)
        // =====================================================================
        constexpr uint8_t kAesSbox[256] = {
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67,
            0x2b, 0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59,
            0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7,
            0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1,
            0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05,
            0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83,
            0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29,
            0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
            0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa,
            0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c,
            0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc,
            0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
            0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19,
            0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee,
            0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
            0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4,
            0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6,
            0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70,
            0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9,
            0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e,
            0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1,
            0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0,
            0x54, 0xbb, 0x16
        };

        constexpr uint8_t kAesRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                          0x20, 0x40, 0x80, 0x1b, 0x36};

        inline uint8_t gf_mul2(uint8_t x) noexcept {
            return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1bu : 0x00u));
        }

        inline uint32_t sub_word(uint32_t w) noexcept {
            return ((uint32_t)(kAesSbox[(w >> 24) & 0xFFu]) << 24)
                   | ((uint32_t)(kAesSbox[(w >> 16) & 0xFFu]) << 16)
                   | ((uint32_t)(kAesSbox[(w >> 8) & 0xFFu]) << 8)
                   | (uint32_t)(kAesSbox[w & 0xFFu]);
        }

        // =====================================================================
        // Curve25519 / X25519 / Ed25519 (TweetNaCl 16-limb GF(2^255 - 19))
        // =====================================================================
        using gf = int64_t[16];

        constexpr gf kGf0    = {0};
        constexpr gf kGf1    = {1};
        constexpr gf k121665 = {0xDB41, 1};
        constexpr gf kD      = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141,
                                0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7,
                                0xfe73, 0x2b6f, 0x6cee, 0x5203};
        constexpr gf kD2     = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283,
                                0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e,
                                0xfce7, 0x56df, 0xd9dc, 0x2406};
        constexpr gf kI      = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f,
                                0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d,
                                0xdf0b, 0x4fc1, 0x2480, 0x2b83};
        constexpr gf kX      = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525,
                                0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4,
                                0x53fe, 0xcd6e, 0x36d3, 0x2169};
        constexpr gf kY      = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                                0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                                0x6666, 0x6666, 0x6666, 0x6666};

        void set25519(gf r, const gf a) noexcept {
            for (int i = 0; i < 16; ++i) r[i] = a[i];
        }

        void car25519(gf o) noexcept {
            for (int i = 0; i < 16; ++i) {
                o[i] += (1LL << 16);
                int64_t c = o[i] >> 16;
                o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
                o[i] -= c << 16;
            }
        }

        void sel25519(gf p, gf q, int b) noexcept {
            int64_t c = ~((int64_t)(b)-1);
            for (int i = 0; i < 16; ++i) {
                int64_t t = c & (p[i] ^ q[i]);
                p[i] ^= t;
                q[i] ^= t;
            }
        }

        void pack25519(uint8_t* o, const gf n) noexcept {
            gf m{}, t{};
            for (int i = 0; i < 16; ++i) t[i] = n[i];
            car25519(t);
            car25519(t);
            car25519(t);
            for (int j = 0; j < 2; ++j) {
                m[0] = t[0] - 0xffed;
                for (int i = 1; i < 15; ++i) {
                    m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                    m[i - 1] &= 0xffff;
                }
                m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
                int b = (int)((m[15] >> 16) & 1);
                m[14] &= 0xffff;
                sel25519(t, m, 1 - b);
            }
            for (int i = 0; i < 16; ++i) {
                o[2 * i]     = (uint8_t)(t[i] & 0xff);
                o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
            }
        }

        void unpack25519(gf o, const uint8_t* n) noexcept {
            for (int i = 0; i < 16; ++i) {
                o[i] = (int64_t)(n[2 * i]) + ((int64_t)(n[2 * i + 1]) << 8);
            }
            o[15] &= 0x7fff;
        }

        void gf_add(gf o, const gf a, const gf b) noexcept {
            for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
        }

        void gf_sub(gf o, const gf a, const gf b) noexcept {
            for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
        }

        void gf_mul(gf o, const gf a, const gf b) noexcept {
            int64_t t[31]{};
            for (int i = 0; i < 16; ++i) {
                for (int j = 0; j < 16; ++j) {
                    t[i + j] += a[i] * b[j];
                }
            }
            for (int i = 0; i < 15; ++i) {
                t[i] += 38 * t[i + 16];
            }
            for (int i = 0; i < 16; ++i) o[i] = t[i];
            car25519(o);
            car25519(o);
        }

        void gf_sqr(gf o, const gf a) noexcept { gf_mul(o, a, a); }

        void inv25519(gf o, const gf i) noexcept {
            gf c{};
            set25519(c, i);
            for (int a = 253; a >= 0; --a) {
                gf_sqr(c, c);
                if (a != 2 && a != 4) {
                    gf_mul(c, c, i);
                }
            }
            set25519(o, c);
        }

        uint8_t par25519(const gf a) noexcept {
            uint8_t d[32];
            pack25519(d, a);
            return (uint8_t)(d[0] & 1u);
        }

        void ed_add(gf p[4], gf q[4]) noexcept {
            gf a{}, b{}, c{}, d{}, t{}, e{}, f{}, g{}, h{};
            gf_sub(a, p[1], p[0]);
            gf_sub(t, q[1], q[0]);
            gf_mul(a, a, t);
            gf_add(b, p[0], p[1]);
            gf_add(t, q[0], q[1]);
            gf_mul(b, b, t);
            gf_mul(c, p[3], q[3]);
            gf_mul(c, c, kD2);
            gf_mul(d, p[2], q[2]);
            gf_add(d, d, d);
            gf_sub(e, b, a);
            gf_sub(f, d, c);
            gf_add(g, d, c);
            gf_add(h, b, a);

            gf_mul(p[0], e, f);
            gf_mul(p[1], h, g);
            gf_mul(p[2], g, f);
            gf_mul(p[3], e, h);
        }

        void ed_cswap(gf p[4], gf q[4], uint8_t b) noexcept {
            for (int i = 0; i < 4; ++i) {
                sel25519(p[i], q[i], (int)(b));
            }
        }

        void ed_pack(uint8_t* r, gf p[4]) noexcept {
            gf tx{}, ty{}, zi{};
            inv25519(zi, p[2]);
            gf_mul(tx, p[0], zi);
            gf_mul(ty, p[1], zi);
            pack25519(r, ty);
            r[31] ^= (uint8_t)(par25519(tx) << 7);
        }

        void ed_scalarmult(gf p[4], gf q[4], const uint8_t* s) noexcept {
            set25519(p[0], kGf0);
            set25519(p[1], kGf1);
            set25519(p[2], kGf1);
            set25519(p[3], kGf0);
            for (int i = 255; i >= 0; --i) {
                uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1u);
                ed_cswap(p, q, b);
                ed_add(q, p);
                ed_add(p, p);
                ed_cswap(p, q, b);
            }
        }

        void ed_scalarbase(gf p[4], const uint8_t* s) noexcept {
            gf q[4]{};
            set25519(q[0], kX);
            set25519(q[1], kY);
            set25519(q[2], kGf1);
            gf_mul(q[3], kX, kY);
            ed_scalarmult(p, q, s);
        }

        constexpr uint64_t kEdL[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12,
                                       0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
                                       0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                       0x00, 0x00, 0x00, 0x10};

        void modL(uint8_t* r, int64_t x[64]) noexcept {
            for (int i = 63; i >= 32; --i) {
                int64_t carry = 0;
                int j         = i - 32;
                for (; j < i - 12; ++j) {
                    x[j] += carry - 16 * x[i] * (int64_t)(kEdL[j - (i - 32)]);
                    carry = (x[j] + 128) >> 8;
                    x[j] -= carry << 8;
                }
                x[j] += carry;
                x[i] = 0;
            }
            int64_t carry = 0;
            for (int j = 0; j < 32; ++j) {
                x[j] += carry - (x[31] >> 4) * (int64_t)(kEdL[j]);
                carry = x[j] >> 8;
                x[j] &= 255;
            }
            for (int j = 0; j < 32; ++j) {
                x[j] -= carry * (int64_t)(kEdL[j]);
            }
            for (int i = 0; i < 32; ++i) {
                x[i + 1] += x[i] >> 8;
                r[i] = (uint8_t)(x[i] & 255);
            }
        }

        void reduce64(uint8_t r[64]) noexcept {
            int64_t x[64];
            for (int i = 0; i < 64; ++i) x[i] = (int64_t)(r[i]);
            for (int i = 0; i < 64; ++i) r[i] = 0;
            modL(r, x);
        }

        int neq25519(const gf a, const gf b) noexcept {
            uint8_t c[32], d[32];
            pack25519(c, a);
            pack25519(d, b);
            uint8_t diff = 0;
            for (int i = 0; i < 32; ++i) diff |= (uint8_t)(c[i] ^ d[i]);
            return diff != 0 ? 1 : 0;
        }

        void pow2523(gf o, const gf i) noexcept {
            gf c{};
            set25519(c, i);
            for (int a = 250; a >= 0; --a) {
                gf_sqr(c, c);
                if (a != 1) gf_mul(c, c, i);
            }
            set25519(o, c);
        }

        bool ed_unpackneg(gf r[4], const uint8_t p[32]) noexcept {
            gf t{}, chk{}, num{}, den{}, den2{}, den4{}, den6{};
            set25519(r[2], kGf1);
            unpack25519(r[1], p);
            gf_sqr(num, r[1]);
            gf_mul(den, num, kD);
            gf_sub(num, num, r[2]);
            gf_add(den, r[2], den);

            gf_sqr(den2, den);
            gf_sqr(den4, den2);
            gf_mul(den6, den4, den2);
            gf_mul(t, den6, num);
            gf_mul(t, t, den);

            pow2523(t, t);
            gf_mul(t, t, num);
            gf_mul(t, t, den);
            gf_mul(t, t, den);
            gf_mul(r[0], t, den);

            gf_sqr(chk, r[0]);
            gf_mul(chk, chk, den);
            if (neq25519(chk, num)) {
                gf_mul(r[0], r[0], kI);
            }

            gf_sqr(chk, r[0]);
            gf_mul(chk, chk, den);
            if (neq25519(chk, num)) return false;

            if (par25519(r[0]) == ((p[31] >> 7) & 1u)) {
                gf_sub(r[0], kGf0, r[0]);
            }
            gf_mul(r[3], r[0], r[1]);
            return true;
        }
    }  // namespace

    Hash256 sha256(std::span<const uint8_t> data) noexcept {
        uint32_t state[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u,
                             0xa54ff53au, 0x510e527fu, 0x9b05688cu,
                             0x1f83d9abu, 0x5be0cd19u};

        size_t offset = 0;
        while (offset + 64 <= data.size()) {
            sha256_transform(state, data.data() + offset);
            offset += 64;
        }

        uint8_t tail[128]{};
        size_t rem = data.size() - offset;
        if (rem > 0) {
            std::memcpy(tail, data.data() + offset, rem);
        }
        tail[rem]        = 0x80u;
        size_t total_len = (rem < 56) ? 64 : 128;
        uint64_t bit_len = (uint64_t)(data.size()) * 8ULL;
        store_be64(tail + total_len - 8, bit_len);

        sha256_transform(state, tail);
        if (total_len == 128) {
            sha256_transform(state, tail + 64);
        }

        Hash256 out{};
        for (int i = 0; i < 8; ++i) {
            store_be32(out.data() + i * 4, state[i]);
        }
        return out;
    }

    Hash512 sha512(std::span<const uint8_t> data) noexcept {
        uint64_t state[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
                             0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                             0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                             0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

        size_t offset = 0;
        while (offset + 128 <= data.size()) {
            sha512_transform(state, data.data() + offset);
            offset += 128;
        }

        uint8_t tail[256]{};
        size_t rem = data.size() - offset;
        if (rem > 0) {
            std::memcpy(tail, data.data() + offset, rem);
        }
        tail[rem]           = 0x80u;
        size_t total_len    = (rem < 112) ? 128 : 256;
        uint64_t bit_len_lo = (uint64_t)(data.size()) * 8ULL;
        uint64_t bit_len_hi = (uint64_t)(data.size()) >> 61;
        store_be64(tail + total_len - 16, bit_len_hi);
        store_be64(tail + total_len - 8, bit_len_lo);

        sha512_transform(state, tail);
        if (total_len == 256) {
            sha512_transform(state, tail + 128);
        }

        Hash512 out{};
        for (int i = 0; i < 8; ++i) {
            store_be64(out.data() + i * 8, state[i]);
        }
        return out;
    }

    Hash256 hmac_sha256(
        std::span<const uint8_t> key, std::span<const uint8_t> data
    ) noexcept {
        uint8_t k_block[64]{};
        if (key.size() > 64) {
            Hash256 kh = sha256(key);
            std::memcpy(k_block, kh.data(), 32);
        }
        else if (!key.empty()) {
            std::memcpy(k_block, key.data(), key.size());
        }

        std::vector<uint8_t> inner(64 + data.size());
        for (int i = 0; i < 64; ++i) {
            inner[(size_t)(i)] = (uint8_t)(k_block[i] ^ 0x36u);
        }
        if (!data.empty()) {
            std::memcpy(inner.data() + 64, data.data(), data.size());
        }
        Hash256 inner_hash = sha256(inner);

        uint8_t outer[64 + 32];
        for (int i = 0; i < 64; ++i) {
            outer[i] = (uint8_t)(k_block[i] ^ 0x5cu);
        }
        std::memcpy(outer + 64, inner_hash.data(), 32);
        return sha256(outer);
    }

    Hash256 pbkdf2_hmac_sha256(
        std::string_view password,
        std::span<const uint8_t> salt,
        uint32_t iterations
    ) noexcept {
        std::span<const uint8_t> key(
            (const uint8_t*)(password.data()), password.size()
        );

        std::vector<uint8_t> salt_block(salt.size() + 4);
        std::copy(salt.begin(), salt.end(), salt_block.begin());
        // Block index = 1 (big-endian) for 32-byte derived key
        salt_block[salt.size() + 0] = 0;
        salt_block[salt.size() + 1] = 0;
        salt_block[salt.size() + 2] = 0;
        salt_block[salt.size() + 3] = 1;

        Hash256 u = hmac_sha256(key, salt_block);
        Hash256 t = u;
        for (uint32_t i = 1; i < iterations; ++i) {
            u = hmac_sha256(key, u);
            for (size_t b = 0; b < 32; ++b) {
                t[b] ^= u[b];
            }
        }
        secure_wipe(u.data(), u.size());
        secure_wipe(salt_block.data(), salt_block.size());
        return t;
    }

    void secure_wipe(void* ptr, size_t len) noexcept {
        volatile uint8_t* p = (volatile uint8_t*)(ptr);
        for (size_t i = 0; i < len; ++i) {
            p[i] = 0;
        }
    }

    void secure_wipe(std::string& s) noexcept {
        if (!s.empty()) {
            secure_wipe(s.data(), s.size());
            s.clear();
        }
    }

    std::string to_hex(std::span<const uint8_t> bytes) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (uint8_t b : bytes) {
            out.push_back(kHex[(b >> 4) & 0x0Fu]);
            out.push_back(kHex[b & 0x0Fu]);
        }
        return out;
    }

    bool from_hex(std::string_view hex, uint8_t* out, size_t out_len) noexcept {
        if (hex.size() != out_len * 2) return false;
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < out_len; ++i) {
            int hi = nibble(hex[2 * i]);
            int lo = nibble(hex[2 * i + 1]);
            if (hi < 0 || lo < 0) return false;
            out[i] = (uint8_t)((hi << 4) | lo);
        }
        return true;
    }

    bool constant_time_eq(
        std::span<const uint8_t> a, std::span<const uint8_t> b
    ) noexcept {
        if (a.size() != b.size()) return false;
        uint8_t diff = 0;
        for (size_t i = 0; i < a.size(); ++i) {
            diff |= (uint8_t)(a[i] ^ b[i]);
        }
        return diff == 0;
    }

    bool constant_time_eq(std::string_view a, std::string_view b) noexcept {
        return constant_time_eq(
            std::span<const uint8_t>((const uint8_t*)(a.data()), a.size()),
            std::span<const uint8_t>((const uint8_t*)(b.data()), b.size())
        );
    }

    void Aes256Ctr::init(const Key32& key, const Iv16& iv) noexcept {
        for (int i = 0; i < 8; ++i) {
            m_rk[i] = load_be32(key.data() + i * 4);
        }
        for (int i = 8; i < 60; ++i) {
            uint32_t temp = m_rk[i - 1];
            if (i % 8 == 0) {
                temp = sub_word((temp << 8) | (temp >> 24))
                       ^ ((uint32_t)(kAesRcon[i / 8 - 1]) << 24);
            }
            else if (i % 8 == 4) {
                temp = sub_word(temp);
            }
            m_rk[i] = m_rk[i - 8] ^ temp;
        }
        std::memcpy(m_counter, iv.data(), 16);
        m_ks_offset = 16;
    }

    void Aes256Ctr::wipe() noexcept {
        secure_wipe(m_rk, sizeof(m_rk));
        secure_wipe(m_counter, sizeof(m_counter));
        secure_wipe(m_keystream, sizeof(m_keystream));
        m_ks_offset = 16;
    }

    void Aes256Ctr::increment_counter() noexcept {
        for (int i = 15; i >= 0; --i) {
            m_counter[i] = (uint8_t)(m_counter[i] + 1u);
            if (m_counter[i] != 0) break;
        }
    }

    void Aes256Ctr::encrypt_block(
        const uint8_t in[16], uint8_t out[16]
    ) const noexcept {
        uint8_t s[16];
        std::memcpy(s, in, 16);

        auto add_round_key = [&](int round) {
            for (int c = 0; c < 4; ++c) {
                uint32_t w = m_rk[round * 4 + c];
                s[c * 4 + 0] ^= (uint8_t)((w >> 24) & 0xFFu);
                s[c * 4 + 1] ^= (uint8_t)((w >> 16) & 0xFFu);
                s[c * 4 + 2] ^= (uint8_t)((w >> 8) & 0xFFu);
                s[c * 4 + 3] ^= (uint8_t)(w & 0xFFu);
            }
        };

        add_round_key(0);
        for (int r = 1; r <= 14; ++r) {
            for (int i = 0; i < 16; ++i) s[i] = kAesSbox[s[i]];

            // ShiftRows
            uint8_t t;
            t     = s[1];
            s[1]  = s[5];
            s[5]  = s[9];
            s[9]  = s[13];
            s[13] = t;
            t     = s[2];
            s[2]  = s[10];
            s[10] = t;
            t     = s[6];
            s[6]  = s[14];
            s[14] = t;
            t     = s[15];
            s[15] = s[11];
            s[11] = s[7];
            s[7]  = s[3];
            s[3]  = t;

            if (r < 14) {
                for (int c = 0; c < 4; ++c) {
                    uint8_t a0 = s[c * 4 + 0];
                    uint8_t a1 = s[c * 4 + 1];
                    uint8_t a2 = s[c * 4 + 2];
                    uint8_t a3 = s[c * 4 + 3];
                    uint8_t xr = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
                    s[c * 4 + 0] ^= (uint8_t)(xr ^ gf_mul2((uint8_t)(a0 ^ a1)));
                    s[c * 4 + 1] ^= (uint8_t)(xr ^ gf_mul2((uint8_t)(a1 ^ a2)));
                    s[c * 4 + 2] ^= (uint8_t)(xr ^ gf_mul2((uint8_t)(a2 ^ a3)));
                    s[c * 4 + 3] ^= (uint8_t)(xr ^ gf_mul2((uint8_t)(a3 ^ a0)));
                }
            }
            add_round_key(r);
        }
        std::memcpy(out, s, 16);
    }

    void Aes256Ctr::process(uint8_t* data, size_t len) noexcept {
        for (size_t i = 0; i < len; ++i) {
            if (m_ks_offset == 16) {
                encrypt_block(m_counter, m_keystream);
                increment_counter();
                m_ks_offset = 0;
            }
            data[i] ^= m_keystream[m_ks_offset++];
        }
    }

    Key32
    x25519_scalarmult(const Key32& scalar, const Key32& u_coord) noexcept {
        uint8_t z[32];
        std::memcpy(z, scalar.data(), 32);
        z[31] = (uint8_t)((z[31] & 127u) | 64u);
        z[0] &= 248u;

        gf x{}, a{}, b{}, c{}, d{}, e{}, f{};
        unpack25519(x, u_coord.data());
        for (int i = 0; i < 16; ++i) {
            b[i] = x[i];
            d[i] = a[i] = c[i] = 0;
        }
        a[0] = d[0] = 1;

        for (int i = 254; i >= 0; --i) {
            int r = (int)((z[i >> 3] >> (i & 7)) & 1u);
            sel25519(a, b, r);
            sel25519(c, d, r);
            gf_add(e, a, c);
            gf_sub(a, a, c);
            gf_add(c, b, d);
            gf_sub(b, b, d);
            gf_sqr(d, e);
            gf_sqr(f, a);
            gf_mul(a, c, a);
            gf_mul(c, b, e);
            gf_add(e, a, c);
            gf_sub(a, a, c);
            gf_sqr(b, a);
            gf_sub(c, d, f);
            gf_mul(a, c, k121665);
            gf_add(a, a, d);
            gf_mul(c, c, a);
            gf_mul(a, d, f);
            gf_mul(d, b, x);
            gf_sqr(b, e);
            sel25519(a, b, r);
            sel25519(c, d, r);
        }

        gf_mul(a, a, (inv25519(c, c), c));
        Key32 out{};
        pack25519(out.data(), a);
        return out;
    }

    Key32 x25519_public_key(const Key32& secret_scalar) noexcept {
        Key32 base{};
        base[0] = 9;
        return x25519_scalarmult(secret_scalar, base);
    }

    Key32 ed25519_public_key(const Key32& seed) noexcept {
        Hash512 d = sha512(seed);
        d[0] &= 248u;
        d[31] &= 63u;
        d[31] |= 64u;
        gf p[4]{};
        ed_scalarbase(p, d.data());
        Key32 pub{};
        ed_pack(pub.data(), p);
        return pub;
    }

    Sig64 ed25519_sign(
        const Key32& seed, const Key32& pub, std::span<const uint8_t> msg
    ) noexcept {
        Hash512 d = sha512(seed);
        d[0] &= 248u;
        d[31] &= 63u;
        d[31] |= 64u;

        // r = SHA512(d[32..63] || msg) mod L
        std::vector<uint8_t> buf1(32 + msg.size());
        std::memcpy(buf1.data(), d.data() + 32, 32);
        if (!msg.empty()) {
            std::memcpy(buf1.data() + 32, msg.data(), msg.size());
        }
        Hash512 r_hash = sha512(buf1);
        reduce64(r_hash.data());

        gf p[4]{};
        ed_scalarbase(p, r_hash.data());
        uint8_t R[32]{};
        ed_pack(R, p);

        // k = SHA512(R || pub || msg) mod L
        std::vector<uint8_t> buf2(64 + msg.size());
        std::memcpy(buf2.data(), R, 32);
        std::memcpy(buf2.data() + 32, pub.data(), 32);
        if (!msg.empty()) {
            std::memcpy(buf2.data() + 64, msg.data(), msg.size());
        }
        Hash512 hram = sha512(buf2);
        reduce64(hram.data());

        int64_t x[64]{};
        for (int i = 0; i < 32; ++i) {
            x[i] = (int64_t)(r_hash[(size_t)(i)]);
        }
        for (int i = 0; i < 32; ++i) {
            for (int j = 0; j < 32; ++j) {
                x[i + j] +=
                    (int64_t)(hram[(size_t)(i)]) * (int64_t)(d[(size_t)(j)]);
            }
        }

        Sig64 sig{};
        std::memcpy(sig.data(), R, 32);
        modL(sig.data() + 32, x);
        return sig;
    }

    bool ed25519_verify(
        const Key32& pub, std::span<const uint8_t> msg, const Sig64& sig
    ) noexcept {
        gf p[4]{}, q[4]{};
        if (!ed_unpackneg(q, pub.data())) return false;

        std::vector<uint8_t> buf(64 + msg.size());
        std::memcpy(buf.data(), sig.data(), 32);
        std::memcpy(buf.data() + 32, pub.data(), 32);
        if (!msg.empty()) {
            std::memcpy(buf.data() + 64, msg.data(), msg.size());
        }
        Hash512 h = sha512(buf);
        reduce64(h.data());

        ed_scalarmult(p, q, h.data());
        ed_scalarbase(q, sig.data() + 32);
        ed_add(p, q);

        uint8_t r_check[32]{};
        ed_pack(r_check, p);
        return constant_time_eq(
            std::span<const uint8_t>(r_check, 32),
            std::span<const uint8_t>(sig.data(), 32)
        );
    }

    bool self_test() noexcept {
        // 1. SHA-256("abc")
        const uint8_t abc[3]        = {'a', 'b', 'c'};
        const Hash256 h256          = sha256(abc);
        const Hash256 expected_h256 = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf,
                                       0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                                       0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96,
                                       0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                                       0xf2, 0x00, 0x15, 0xad};
        if (h256 != expected_h256) return false;

        // 2. RFC 7748 X25519 Test Vector
        const Key32 alice_sk = {0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
                                0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
                                0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
                                0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a};
        const Key32 expected_alice_pk = {
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
            0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
            0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
        };
        if (x25519_public_key(alice_sk) != expected_alice_pk) return false;

        // 3. RFC 8032 Ed25519 Test Vector 1 (empty message)
        const Key32 ed_seed = {0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
                               0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
                               0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
                               0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
        const Key32 expected_ed_pub = {0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a,
                                       0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64,
                                       0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda,
                                       0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68,
                                       0xf7, 0x07, 0x51, 0x1a};
        const Key32 ed_pub          = ed25519_public_key(ed_seed);
        if (ed_pub != expected_ed_pub) return false;

        const Sig64 ed_sig          = ed25519_sign(ed_seed, ed_pub, {});
        const Sig64 expected_ed_sig = {
            0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2,
            0xcc, 0x80, 0x6e, 0x82, 0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5,
            0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55, 0x5f,
            0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70,
            0x1c, 0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe,
            0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
        };
        if (ed_sig != expected_ed_sig) return false;
        if (!ed25519_verify(ed_pub, {}, ed_sig)) return false;

        Sig64 bad_sig = ed_sig;
        bad_sig[0] ^= 0x01u;
        if (ed25519_verify(ed_pub, {}, bad_sig)) return false;

        // 4. PBKDF2-HMAC-SHA256 RFC test vector ("password", "salt", c=1)
        const uint8_t pbk_salt[4] = {'s', 'a', 'l', 't'};
        const Hash256 pbk_out     = pbkdf2_hmac_sha256("password", pbk_salt, 1);
        const Hash256 pbk_exp     = {0x12, 0x0f, 0xb6, 0xcf, 0xfc, 0xf8, 0xb3,
                                     0x2c, 0x43, 0xe7, 0x22, 0x52, 0x56, 0xc4,
                                     0xf8, 0x37, 0xa8, 0x65, 0x48, 0xc9, 0x2c,
                                     0xcc, 0x35, 0x48, 0x08, 0x05, 0x98, 0x7c,
                                     0xb7, 0x0b, 0xe1, 0x7b};
        if (pbk_out != pbk_exp) return false;

        return true;
    }
}
