#include "auth.hpp"

#include <algorithm>
#include <cctype>
#include <nlohmann/json.hpp>

namespace erim::auth
{
    namespace
    {
        using json = nlohmann::json;

        std::string to_lower(std::string_view s) {
            std::string out(s);
            std::transform(
                out.begin(), out.end(), out.begin(), [](unsigned char c) {
                    return (char)(std::tolower(c));
                }
            );
            return out;
        }

        std::string_view trim_sv(std::string_view s) {
            while (!s.empty() && std::isspace((unsigned char)(s.front()))) {
                s.remove_prefix(1);
            }
            while (!s.empty() && std::isspace((unsigned char)(s.back()))) {
                s.remove_suffix(1);
            }
            return s;
        }

        bool parse_perm(
            std::string_view p, bool& allow_write_out, std::string& err
        ) {
            std::string lo = to_lower(p);
            if (lo.empty() || lo == "r" || lo == "ro") {
                allow_write_out = false;
                return true;
            }
            if (lo == "rw") {
                allow_write_out = true;
                return true;
            }
            err =
                "Permissao invalida '" + std::string(p) + "'. Use 'r' ou 'rw'.";
            return false;
        }

        bool has_exact_user(
            const std::vector<UserRule>& rules, std::string_view username
        ) {
            for (const auto& r : rules) {
                if (r.is_exact_user()
                    && erim::crypto::constant_time_eq(r.username, username)) {
                    return true;
                }
            }
            return false;
        }
    }  // namespace

    void UserRule::set_password(std::string_view plaintext) {
        if (plaintext.empty()) {
            has_password = false;
            erim::crypto::secure_wipe(salt.data(), salt.size());
            erim::crypto::secure_wipe(pass_hash.data(), pass_hash.size());
            return;
        }
        erim::crypto::random_bytes(salt.data(), salt.size());
        pass_hash = erim::crypto::pbkdf2_hmac_sha256(
            plaintext, salt, kPasswordIterations
        );
        has_password = true;
    }

    bool UserRule::verify_password(std::string_view candidate) const noexcept {
        if (!has_password) return true;
        auto h = erim::crypto::pbkdf2_hmac_sha256(
            candidate, salt, kPasswordIterations
        );
        bool m = erim::crypto::constant_time_eq(h, pass_hash);
        erim::crypto::secure_wipe(h.data(), h.size());
        return m;
    }

    bool parse_user_rules(
        std::string_view spec,
        std::vector<UserRule>& out,
        std::string& error_out
    ) {
        out.clear();
        spec = trim_sv(spec);
        if (spec.empty()) {
            out.push_back(UserRule::make_anonymous(false));  // default ::r
            return true;
        }

        size_t start = 0;
        while (start <= spec.size()) {
            size_t comma           = spec.find(',', start);
            std::string_view token = (comma == std::string_view::npos)
                                         ? spec.substr(start)
                                         : spec.substr(start, comma - start);
            token                  = trim_sv(token);
            if (token.empty()) {
                error_out =
                    "Entrada de usuario vazia na lista (verifique virgulas "
                    "extras).";
                return false;
            }

            std::vector<std::string_view> parts;
            size_t p0 = 0;
            while (true) {
                size_t c = token.find(':', p0);
                if (c == std::string_view::npos) {
                    parts.push_back(token.substr(p0));
                    break;
                }
                parts.push_back(token.substr(p0, c - p0));
                p0 = c + 1;
            }

            if (parts.size() > 3) {
                error_out = "Formato invalido em '" + std::string(token)
                            + "'. Use <user>[:<password>][:<r|rw>].";
                return false;
            }

            UserRule rule;
            std::string_view raw_pass;
            rule.username = std::string(parts[0]);
            if (parts.size() >= 2) {
                raw_pass = parts[1];
            }
            if (parts.size() == 3) {
                if (!parse_perm(parts[2], rule.allow_write, error_out)) {
                    return false;
                }
            }

            // Password without username is invalid (must use *:password[:perm])
            if (rule.username.empty() && !raw_pass.empty()) {
                error_out = "Senha sem usuario nao e permitida em '"
                            + std::string(token) + "'. Use '*:<senha>"
                            + (rule.allow_write ? ":rw" : ":r")
                            + "' para qualquer usuario.";
                return false;
            }

            if (!raw_pass.empty()) {
                rule.set_password(raw_pass);
            }

            // Normalize "*" without password to anonymous ""
            if (rule.username == "*" && !rule.has_password) {
                rule.username.clear();
            }

            out.push_back(std::move(rule));

            if (comma == std::string_view::npos) break;
            start = comma + 1;
        }

        if (out.empty()) {
            out.push_back(UserRule::make_anonymous(false));
        }
        return true;
    }

    std::string serialize_rules_json(const std::vector<UserRule>& rules) {
        json arr = json::array();
        for (const auto& r : rules) {
            json obj = {
                {"u", r.username}, {"w", r.allow_write}, {"hp", r.has_password}
            };
            if (r.has_password) {
                obj["s"] = erim::crypto::to_hex(r.salt);
                obj["h"] = erim::crypto::to_hex(r.pass_hash);
            }
            arr.push_back(std::move(obj));
        }
        return arr.dump();
    }

    bool deserialize_rules_json(
        std::string_view json_str, std::vector<UserRule>& out
    ) {
        out.clear();
        try {
            auto j = json::parse(json_str);
            if (!j.is_array()) return false;
            for (const auto& item : j) {
                if (!item.is_object()) continue;
                UserRule r;
                r.username    = item.value("u", std::string{});
                r.allow_write = item.value("w", false);

                if (item.value("hp", false) && item.contains("s")
                    && item.contains("h")) {
                    std::string s_hex = item.value("s", std::string{});
                    std::string h_hex = item.value("h", std::string{});
                    if (!erim::crypto::from_hex(
                            s_hex, r.salt.data(), r.salt.size()
                        )
                        || !erim::crypto::from_hex(
                            h_hex, r.pass_hash.data(), r.pass_hash.size()
                        )) {
                        return false;
                    }
                    r.has_password = true;
                }
                else if (item.contains("p") && item["p"].is_string()) {
                    std::string plain = item["p"].get<std::string>();
                    if (!plain.empty()) {
                        r.set_password(plain);
                        erim::crypto::secure_wipe(plain);
                    }
                }
                out.push_back(std::move(r));
            }
            return !out.empty();
        } catch (...) {
            return false;
        }
    }

    std::string format_rules_summary(const std::vector<UserRule>& rules) {
        std::string out;
        for (size_t i = 0; i < rules.size(); ++i) {
            if (i > 0) out += ", ";
            const auto& r    = rules[i];
            const char* perm = r.allow_write ? "rw" : "r";
            if (r.is_anonymous()) {
                out += std::string("::") + perm;
            }
            else if (r.is_wildcard_pass()) {
                out += std::string("*:***:").append(perm);
            }
            else if (!r.has_password) {
                out += r.username + "(" + perm + ")";
            }
            else {
                out += r.username + ":***:" + perm;
            }
        }
        return out.empty() ? "::r" : out;
    }

    AuthResult authenticate_none(
        const std::vector<UserRule>& rules, std::string_view username
    ) {
        // 1. Exact user match takes strict priority
        if (has_exact_user(rules, username)) {
            for (const auto& r : rules) {
                if (r.is_exact_user()
                    && erim::crypto::constant_time_eq(r.username, username)
                    && !r.has_password) {
                    return {true, r.allow_write, r.username};
                }
            }
            return {false, false, {}};
        }

        // 2. Anonymous rule (::r / ::rw)
        for (const auto& r : rules) {
            if (r.is_anonymous()) {
                return {true, r.allow_write, "anonymous"};
            }
        }
        return {false, false, {}};
    }

    AuthResult authenticate_password(
        const std::vector<UserRule>& rules,
        std::string_view username,
        std::string_view password
    ) {
        // 1. Exact username rules take strict priority
        if (has_exact_user(rules, username)) {
            for (const auto& r : rules) {
                if (r.is_exact_user()
                    && erim::crypto::constant_time_eq(r.username, username)) {
                    if (r.verify_password(password)) {
                        return {true, r.allow_write, r.username};
                    }
                }
            }
            return {false, false, {}};
        }

        // 2. Wildcard user with password (*:magic_code[:perm])
        for (const auto& r : rules) {
            if (r.is_wildcard_pass() && r.verify_password(password)) {
                return {true, r.allow_write, "*"};
            }
        }

        // 3. Anonymous rule (::r / ::rw) accepts any username/password
        for (const auto& r : rules) {
            if (r.is_anonymous()) {
                return {true, r.allow_write, "anonymous"};
            }
        }

        return {false, false, {}};
    }
}
