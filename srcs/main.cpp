#include "activity_log.hpp"
#include "auth.hpp"
#include "cli.hpp"
#include "colors.hpp"
#include "ftp_server.hpp"
#include "process_mgr.hpp"
#include "registry.hpp"
#include "server_launcher.hpp"
#include "sftp_server.hpp"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

namespace
{
    void write_ready_status(const std::string& path, const std::string& status) {
        if (path.empty()) return;
        std::ofstream fout(path, std::ios::out | std::ios::trunc);
        if (fout) {
            fout << status;
            fout.flush();
        }
    }

    int run_internal_worker(const erim::cli::CliOptions& opts) {
        erim::proc::init_stop_signal();

        erim::server::ServerConfig cfg;
        cfg.bind_host = "0.0.0.0";
        cfg.port      = opts.port;
        cfg.root_dir  = opts.dir;
        cfg.use_ftps  = (opts.mode == erim::cli::Mode::Ftps);

        std::string users_json = erim::proc::get_env_var("ERIM_FTP_USERS_JSON");
        if (!erim::auth::deserialize_rules_json(users_json, cfg.users)) {
            write_ready_status(opts.ready_file, "ERR:Missing or invalid user ACL in worker env");
            return 1;
        }

        auto on_ready = [&](bool ok, const std::string& err) {
            write_ready_status(opts.ready_file, ok ? "OK" : ("ERR:" + err));
        };

        int rc = (opts.mode == erim::cli::Mode::Sftp)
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
                  << std::setw(28) << "CONTAS"
                  << std::setw(22) << "INICIADO EM"
                  << "PASTA"
                  << NC << "\n";
        std::cout << GRAY << "  " << std::string(104, '-') << NC << "\n";

        for (const auto& r : records) {
            std::cout << "  " << std::left
                      << CYAN << std::setw(8) << r.port << NC
                      << std::setw(8)  << r.mode
                      << std::setw(10) << r.pid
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
        req.mode  = opts.mode;
        req.port  = opts.port;
        req.users = opts.users;
        req.dir   = opts.dir;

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
                  << "  " << CYAN << "Rede local:  " << NC << scheme << "://" << res.lan_ip << ":" << res.record.port << "\n"
                  << "  " << CYAN << "Contas:      " << NC << res.record.users_summary << "\n"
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
        case erim::cli::Action::InternalWorker:
            return run_internal_worker(opts);
        case erim::cli::Action::StartServer:
            return cmd_start(opts);
    }
    return 0;
}
