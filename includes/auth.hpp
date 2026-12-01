#pragma once

#include <string>
#include <string_view>
#include <vector>

namespace erim::auth
{
    struct UserRule {
        std::string username;          // "" or "*" for wildcard/anonymous
        std::string password;          // "" for passwordless/anonymous
        bool        allow_write{false}; // default :r (false), :rw -> true

        [[nodiscard]] bool is_anonymous() const noexcept {
            return (username.empty() || username == "*") && password.empty();
        }
        [[nodiscard]] bool is_wildcard_pass() const noexcept {
            return username == "*" && !password.empty();
        }
        [[nodiscard]] bool is_exact_user() const noexcept {
            return !username.empty() && username != "*";
        }
    };

    struct AuthResult {
        bool        authenticated{false};
        bool        allow_write{false};
        std::string matched_label;
    };

    // Parses comma-separated ACLs:
    //   erim:password:rw,::r,gustavo,jose:pass,*:magic_code:r
    // Empty spec defaults to "::r" (anonymous read-only).
    bool parse_user_rules(
        std::string_view spec,
        std::vector<UserRule>& out,
        std::string& error_out
    );

    std::string serialize_rules_json(const std::vector<UserRule>& rules);
    bool deserialize_rules_json(std::string_view json_str, std::vector<UserRule>& out);

    // Safe summary without passwords: e.g. "erim(rw), ::r, gustavo(r), *(r)"
    std::string format_rules_summary(const std::vector<UserRule>& rules);

    // Checks if a username can authenticate immediately without any password
    // (used for SSH/SFTP method "none" and passwordless FTP USER).
    AuthResult authenticate_none(
        const std::vector<UserRule>& rules,
        std::string_view username
    );

    // Authenticates with username + password using strict priority:
    //   1. Exact username match (if any exact rule exists for username, only those apply)
    //   2. Wildcard-password rule (*:password[:perm])
    //   3. Anonymous rule (::r / ::rw / *)
    AuthResult authenticate_password(
        const std::vector<UserRule>& rules,
        std::string_view username,
        std::string_view password
    );
}
