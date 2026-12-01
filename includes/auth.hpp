#pragma once

#include "erim_crypto/crypto.hpp"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace erim::auth
{
    inline constexpr uint32_t kPasswordIterations = 10000;

    struct UserRule {
        std::string           username;          // "" or "*" for wildcard/anonymous
        bool                  has_password{false};
        erim::crypto::Key32   salt{};            // fresh 32-byte CSPRNG salt per user per launch
        erim::crypto::Hash256 pass_hash{};       // PBKDF2-HMAC-SHA256(password, salt, 10000)
        bool                  allow_write{false}; // default :r (false), :rw -> true

        void set_password(std::string_view plaintext);
        [[nodiscard]] bool verify_password(std::string_view candidate) const noexcept;

        [[nodiscard]] bool is_anonymous() const noexcept {
            return (username.empty() || username == "*") && !has_password;
        }
        [[nodiscard]] bool is_wildcard_pass() const noexcept {
            return username == "*" && has_password;
        }
        [[nodiscard]] bool is_exact_user() const noexcept {
            return !username.empty() && username != "*";
        }

        static UserRule make_anonymous(bool allow_write = false) noexcept {
            UserRule r;
            r.allow_write = allow_write;
            return r;
        }
    };

    struct AuthResult {
        bool        authenticated{false};
        bool        allow_write{false};
        std::string matched_label;
    };

    // Parses comma-separated ACLs and hashes each password immediately with a fresh
    // 32-byte CSPRNG salt (plaintext passwords are never stored in UserRule).
    // Empty spec defaults to "::r" (anonymous read-only).
    bool parse_user_rules(
        std::string_view spec,
        std::vector<UserRule>& out,
        std::string& error_out
    );

    // Serializes rules strictly with salt + PBKDF2 hash (zero plaintext over IPC)
    std::string serialize_rules_json(const std::vector<UserRule>& rules);

    // Deserializes pre-hashed rules {u, w, hp, s, h} or legacy plaintext {u, p, w}
    // (immediately converting any plaintext into fresh salt + PBKDF2 hash and wiping it).
    bool deserialize_rules_json(std::string_view json_str, std::vector<UserRule>& out);

    // Safe summary without passwords/hashes: e.g. "erim:***:rw, ::r, gustavo(r), *:***:r"
    std::string format_rules_summary(const std::vector<UserRule>& rules);

    AuthResult authenticate_none(
        const std::vector<UserRule>& rules,
        std::string_view username
    );

    AuthResult authenticate_password(
        const std::vector<UserRule>& rules,
        std::string_view username,
        std::string_view password
    );
}
