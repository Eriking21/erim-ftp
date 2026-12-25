#include "activity_log.hpp"
#include "auth.hpp"
#include "cli.hpp"
#include "colors.hpp"
#include "ftp_server.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"
#include "server_launcher.hpp"
#include "sftp_server.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string>

namespace
{
    std::filesystem::path utf8_to_path(std::string_view s) {
        std::u8string u8(
            reinterpret_cast<const char8_t*>(s.data()),
            reinterpret_cast<const char8_t*>(s.data() + s.size())
        );
        return std::filesystem::path(u8);
    }

    int run_daemon_worker() {
        erim::proc::init_stop_signal();

        // Consumes config JSON from ephemeral stdin pipe and destroys kernel buffer
        std::string raw_json = erim::proc::read_all_stdin_and_close();
        if (raw_json.empty()) {
            erim::proc::write_ready_stdout_and_close("ERR:Config JSON vazio no stdin");
            return 1;
        }

        erim::server::ServerConfig cfg;
        std::string                mode_str = "ftp";

        try {
            auto j = nlohmann::json::parse(raw_json);
            if (!j.is_object()) {
                erim::proc::write_ready_stdout_and_close("ERR:Config JSON deve ser um objeto");
                return 1;
            }

            mode_str = j.value("mode", std::string{"ftp"});
            std::transform(mode_str.begin(), mode_str.end(), mode_str.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            if (mode_str != "ftp" && mode_str != "ftps" && mode_str != "sftp") {
                erim::proc::write_ready_stdout_and_close(
                    "ERR:Modo invalido no JSON ('" + mode_str + "'). Use ftp, ftps ou sftp."
                );
                return 1;
            }

            int default_port = (mode_str == "sftp") ? 2222 : 2121;
            int port_val     = j.value("port", default_port);
            if (port_val < 1 || port_val > 65535) {
                erim::proc::write_ready_stdout_and_close("ERR:Porta invalida no JSON (1..65535)");
                return 1;
            }

            std::string dir_str = j.value("dir", std::string{"."});
            cfg.bind_host       = "0.0.0.0";
            cfg.port            = static_cast<uint16_t>(port_val);
            cfg.root_dir        = utf8_to_path(dir_str);
            cfg.use_ftps        = (mode_str == "ftps");

            if (j.contains("range") && j["range"].is_string()) {
                std::string rspec = j["range"].get<std::string>();
                std::string rerr;
                if (!erim::cli::parse_port_range(rspec, cfg.pasv_port_min, cfg.pasv_port_max, rerr)) {
                    erim::proc::write_ready_stdout_and_close("ERR:" + rerr);
                    return 1;
                }
            }
            else if (j.contains("pasv_min") || j.contains("pasv_max")) {
                int pmin = j.value("pasv_min", 0);
                int pmax = j.value("pasv_max", 0);
                if (pmin < 1 || pmin > 65535 || pmax < 1 || pmax > 65535 || pmin > pmax) {
                    erim::proc::write_ready_stdout_and_close(
                        "ERR:Faixa passiva invalida no JSON (pasv_min..pasv_max em 1..65535)"
                    );
                    return 1;
                }
                cfg.pasv_port_min = static_cast<uint16_t>(pmin);
                cfg.pasv_port_max = static_cast<uint16_t>(pmax);
            }
            if (cfg.pasv_port_min == cfg.port && cfg.pasv_port_max == cfg.port) {
                erim::proc::write_ready_stdout_and_close(
                    "ERR:A faixa passiva nao pode conter apenas a porta de controle"
                );
                return 1;
            }

            std::error_code ec;
            if (!std::filesystem::exists(cfg.root_dir, ec)
                || !std::filesystem::is_directory(cfg.root_dir, ec)) {
                erim::proc::write_ready_stdout_and_close("ERR:Pasta invalida: " + dir_str);
                return 1;
            }

            if (j.contains("users")) {
                if (j["users"].is_array()) {
                    if (!erim::auth::deserialize_rules_json(j["users"].dump(), cfg.users)) {
                        erim::proc::write_ready_stdout_and_close("ERR:Lista de usuarios invalida no JSON");
                        return 1;
                    }
                }
                else if (j["users"].is_string()) {
                    std::string uspec = j["users"].get<std::string>();
                    std::string uerr;
                    bool        ok = erim::auth::parse_user_rules(uspec, cfg.users, uerr);
                    erim::crypto::secure_wipe(uspec);
                    if (!ok) {
                        erim::proc::write_ready_stdout_and_close("ERR:" + uerr);
                        return 1;
                    }
                }
            }
            if (cfg.users.empty()) {
                cfg.users.push_back(erim::auth::UserRule::make_anonymous(false)); // default ::r
            }
        }
        catch (const std::exception& e) {
            erim::crypto::secure_wipe(raw_json);
            erim::proc::write_ready_stdout_and_close(std::string("ERR:JSON invalido: ") + e.what());
            return 1;
        }

        // Securely wipe raw JSON buffer from heap memory before entering accept loop
        erim::crypto::secure_wipe(raw_json);

        std::string abs_dir_utf8;
        {
            std::error_code ec;
            auto            canon = std::filesystem::weakly_canonical(cfg.root_dir, ec);
            auto            u8    = (ec ? cfg.root_dir : canon).u8string();
            abs_dir_utf8.assign(reinterpret_cast<const char*>(u8.data()), u8.size());
        }

        auto on_ready = [&](bool ok, const std::string& err) {
            if (ok) {
                // Self-register so even manually piped `--mode=daemon` instances
                // appear in `erim-ftp-cli -l` and `erim-ftp-gui`.
                erim::reg::ServerRecord rec;
                rec.pid           = erim::proc::get_current_pid();
                rec.port          = cfg.port;
                rec.pasv_port_min = cfg.pasv_port_min;
                rec.pasv_port_max = cfg.pasv_port_max;
                rec.mode          = mode_str;
                rec.users_summary = erim::auth::format_rules_summary(cfg.users);
                rec.dir           = abs_dir_utf8;
                rec.started_at    = erim::reg::current_timestamp_utc();
                erim::reg::register_server(rec);
            }
            erim::proc::write_ready_stdout_and_close(ok ? "OK" : ("ERR:" + err));
        };

        int rc = (mode_str == "sftp")
                   ? erim::server::run_sftp_server(cfg, on_ready)
                   : erim::server::run_ftp_server(cfg, on_ready);

        erim::reg::unregister_pid(erim::proc::get_current_pid());
        return rc;
    }

    int cmd_list() {
        using namespace erim::ui;
        auto records = erim::reg::load_active_records();
        banner("Servidores erim-ftp ativos");
        if (records.empty()) {
            std::cout << GRAY << "  Nenhum servidor erim-ftp rodando no momento." << NC << "\n\n";
            return 0;
        }

        std::cout << BOLD
                  << "  " << std::left
                  << std::setw(8)  << "PORTA"
                  << std::setw(8)  << "MODO"
                  << std::setw(10) << "PID"
                  << std::setw(15) << "RANGE"
                  << std::setw(28) << "CONTAS"
                  << std::setw(22) << "INICIADO EM"
                  << "PASTA"
                  << NC << "\n";
        std::cout << GRAY << "  " << std::string(119, '-') << NC << "\n";

        for (const auto& r : records) {
            std::string range_str = (r.pasv_port_min != 0 && r.pasv_port_max >= r.pasv_port_min)
                                      ? (std::to_string(r.pasv_port_min) + ":"
                                         + std::to_string(r.pasv_port_max))
                                      : "-";
            std::cout << "  " << std::left
                      << CYAN << std::setw(8) << r.port << NC
                      << std::setw(8)  << r.mode
                      << std::setw(10) << r.pid
                      << std::setw(15) << range_str
                      << std::setw(28) << r.users_summary
                      << std::setw(22) << r.started_at
                      << r.dir << "\n";
        }
        std::cout << "\n";
        return 0;
    }

    int cmd_stop(const std::string& target) {
        using namespace erim::ui;
        std::string msg;
        if (target == "all") {
            int n = erim::launcher::stop_all_servers(msg);
            if (n > 0) {
                ok(msg);
                return 0;
            }
            warn(msg);
            return 0;
        }

        uint16_t port = static_cast<uint16_t>(std::stoul(target));
        if (erim::launcher::stop_server_by_port(port, msg)) {
            ok(msg);
            return 0;
        }
        error(msg);
        return 1;
    }

    int cmd_logs() {
        using namespace erim::ui;
        banner("Logs recentes de atividade (erim-ftp)");
        auto lines = erim::logs::read_recent_lines(60);
        if (lines.empty()) {
            std::cout << GRAY << "  Nenhum evento registrado ainda." << NC << "\n\n";
            return 0;
        }
        for (const auto& l : lines) {
            std::cout << "  " << l << "\n";
        }
        std::cout << "\n";
        return 0;
    }

    int cmd_start(const erim::cli::CliOptions& opts) {
        using namespace erim::ui;

        erim::launcher::StartRequest req;
        req.mode          = opts.mode;
        req.port          = opts.port;
        req.pasv_port_min = opts.pasv_port_min;
        req.pasv_port_max = opts.pasv_port_max;
        req.users         = opts.users;
        req.dir           = opts.dir;

        auto res = erim::launcher::start_server_daemon(req);
        if (!res.ok) {
            error("Erro ao iniciar servidor: " + res.error);
            return 1;
        }

        std::string scheme = res.record.mode;
        ok("Servidor erim-ftp-cli iniciado em segundo plano!");
        std::cout << "  " << CYAN << "Modo:        " << NC << res.record.mode << "\n"
                  << "  " << CYAN << "PID:         " << NC << res.record.pid << "\n"
                  << "  " << CYAN << "Pasta:       " << NC << res.record.dir << "\n"
                  << "  " << CYAN << "Local:       " << NC << scheme << "://127.0.0.1:" << res.record.port << "\n"
                  << "  " << CYAN << "Rede local:  " << NC << scheme << "://" << res.lan_ip << ":" << res.record.port << "\n";
        if (res.record.pasv_port_min != 0 && res.record.pasv_port_max >= res.record.pasv_port_min) {
            std::cout << "  " << CYAN << "Range PASV:  " << NC
                      << res.record.pasv_port_min << ":" << res.record.pasv_port_max << "\n";
        }
        std::cout << "  " << CYAN << "Contas:      " << NC << res.record.users_summary << "\n"
                  << "  " << GRAY << "Parar com:   erim-ftp-cli -s " << res.record.port << NC << "\n";
        return 0;
    }
} // namespace

int main(int argc, char* argv[]) {
    erim::ui::enable_ansi();

    erim::cli::CliOptions opts;
    std::string           parse_err;
    if (!erim::cli::parse_args(argc, argv, opts, parse_err)) {
        erim::ui::error(parse_err);
        return 1;
    }

    switch (opts.action) {
        case erim::cli::Action::Help:
            erim::cli::print_help();
            return 0;
        case erim::cli::Action::ListServers:
            return cmd_list();
        case erim::cli::Action::StopServer:
            return cmd_stop(opts.stop_target);
        case erim::cli::Action::ShowLogs:
            return cmd_logs();
        case erim::cli::Action::DaemonWorker:
            return run_daemon_worker();
        case erim::cli::Action::StartServer:
            return cmd_start(opts);
    }
    return 0;
}
