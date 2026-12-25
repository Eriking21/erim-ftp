#include "cli.hpp"

#include "colors.hpp"

#include <algorithm>
#include <cctype>
#include <iostream>
#include <string_view>

namespace erim::cli
{
    namespace
    {
        std::string to_lower(std::string_view s) {
            std::string out(s);
            std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
                return static_cast<char>(std::tolower(c));
            });
            return out;
        }

        bool parse_port(std::string_view val, uint16_t& port_out) {
            if (val.empty()) return false;
            for (char c : val) {
                if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            }
            try {
                unsigned long p = std::stoul(std::string(val));
                if (p < 1 || p > 65535) return false;
                port_out = static_cast<uint16_t>(p);
                return true;
            }
            catch (...) {
                return false;
            }
        }

        bool parse_mode(std::string_view val, Mode& out, std::string& err) {
            std::string lo = to_lower(val);
            if (lo == "ftp") {
                out = Mode::Ftp;
                return true;
            }
            if (lo == "ftps") {
                out = Mode::Ftps;
                return true;
            }
            if (lo == "sftp") {
                out = Mode::Sftp;
                return true;
            }
            if (lo == "daemon") {
                out = Mode::Daemon;
                return true;
            }
            err = "Invalid mode '" + std::string(val)
                + "'. Allowed values: ftp, ftps, sftp, daemon (default: ftp).";
            return false;
        }
    } // namespace

    std::string mode_to_string(Mode m) {
        switch (m) {
            case Mode::Ftp:    return "ftp";
            case Mode::Ftps:   return "ftps";
            case Mode::Sftp:   return "sftp";
            case Mode::Daemon: return "daemon";
        }
        return "ftp";
    }

    bool parse_port_range(
        std::string_view val,
        uint16_t& min_out,
        uint16_t& max_out,
        std::string& error_out
    ) {
        size_t sep = val.find(':');
        if (sep == std::string_view::npos || val.find(':', sep + 1) != std::string_view::npos) {
            error_out = "Invalid port range '" + std::string(val)
                      + "'. Expected <first:last> (e.g., 50000:50100).";
            return false;
        }
        std::string_view first_sv = val.substr(0, sep);
        std::string_view last_sv  = val.substr(sep + 1);
        uint16_t         p_min    = 0;
        uint16_t         p_max    = 0;
        if (!parse_port(first_sv, p_min) || !parse_port(last_sv, p_max)) {
            error_out = "Invalid port range '" + std::string(val)
                      + "' (ports must be 1..65535).";
            return false;
        }
        if (p_min > p_max) {
            error_out = "Invalid port range '" + std::string(val)
                      + "' (first port must be <= last port).";
            return false;
        }
        min_out = p_min;
        max_out = p_max;
        return true;
    }

    bool parse_args(int argc, char* argv[], CliOptions& out, std::string& error_out) {
        if (argc <= 1) {
            out.action = Action::Help;
            return true;
        }

        bool        is_list  = false;
        bool        is_stop  = false;
        bool        has_user = false;
        std::string user_spec;

        for (int i = 1; i < argc; ++i) {
            std::string_view arg(argv[i]);

            auto require_next = [&](std::string_view flag, std::string_view& val) -> bool {
                if (i + 1 >= argc) {
                    error_out = "Missing value after flag '" + std::string(flag) + "'.";
                    return false;
                }
                val = argv[++i];
                return true;
            };

            if (arg == "-h" || arg == "--help") {
                out.action = Action::Help;
                return true;
            }
            if (arg == "-l" || arg == "--list") {
                is_list = true;
                continue;
            }
            if (arg == "--logs") {
                out.action = Action::ShowLogs;
                return true;
            }

            // Short flags: -f <value>
            if (arg == "-u") {
                std::string_view val;
                if (!require_next(arg, val)) return false;
                if (!user_spec.empty()) user_spec.push_back(',');
                user_spec += std::string(val);
                has_user = true;
            }
            else if (arg == "-p") {
                std::string_view val;
                if (!require_next(arg, val)) return false;
                if (!parse_port(val, out.port)) {
                    error_out = "Invalid port '" + std::string(val) + "' (must be 1..65535).";
                    return false;
                }
                out.has_port = true;
            }
            else if (arg == "-r") {
                std::string_view val;
                if (!require_next(arg, val)) return false;
                if (!parse_port_range(val, out.pasv_port_min, out.pasv_port_max, error_out)) {
                    return false;
                }
            }
            else if (arg == "-d") {
                std::string_view val;
                if (!require_next(arg, val)) return false;
                out.dir = std::filesystem::path(val);
            }
            else if (arg == "-m") {
                std::string_view val;
                if (!require_next(arg, val)) return false;
                if (!parse_mode(val, out.mode, error_out)) return false;
            }
            else if (arg == "-s") {
                std::string_view val;
                if (!require_next(arg, val)) return false;
                is_stop         = true;
                out.stop_target = to_lower(val);
            }
            // Long flags: --flag=<value>
            else if (arg.starts_with("--user=")) {
                if (!user_spec.empty()) user_spec.push_back(',');
                user_spec += std::string(arg.substr(7));
                has_user = true;
            }
            else if (arg.starts_with("--port=")) {
                std::string_view val = arg.substr(7);
                if (!parse_port(val, out.port)) {
                    error_out = "Invalid port '" + std::string(val) + "' (must be 1..65535).";
                    return false;
                }
                out.has_port = true;
            }
            else if (arg.starts_with("--range=")) {
                std::string_view val = arg.substr(8);
                if (!parse_port_range(val, out.pasv_port_min, out.pasv_port_max, error_out)) {
                    return false;
                }
            }
            else if (arg.starts_with("--dir=")) {
                out.dir = std::filesystem::path(arg.substr(6));
            }
            else if (arg.starts_with("--mode=")) {
                if (!parse_mode(arg.substr(7), out.mode, error_out)) return false;
            }
            else if (arg.starts_with("--stop=")) {
                is_stop         = true;
                out.stop_target = to_lower(arg.substr(7));
            }
            else if (arg == "--user" || arg == "--port" || arg == "--range" || arg == "--dir"
                     || arg == "--mode" || arg == "--stop") {
                error_out = "Long flag '" + std::string(arg)
                          + "' requires '=' syntax: " + std::string(arg) + "=<value>.";
                return false;
            }
            else {
                error_out = "Unknown parameter: '" + std::string(arg)
                          + "'. Use --help for usage.";
                return false;
            }
        }

        if (out.mode == Mode::Daemon) {
            out.action = Action::DaemonWorker;
            return true;
        }

        if (is_list) {
            out.action = Action::ListServers;
            return true;
        }

        if (is_stop) {
            if (out.stop_target != "all") {
                uint16_t dummy = 0;
                if (!parse_port(out.stop_target, dummy)) {
                    error_out = "Invalid stop target '" + out.stop_target
                              + "'. Expected a port number (1..65535) or 'all'.";
                    return false;
                }
            }
            out.action = Action::StopServer;
            return true;
        }

        // Default user spec is "::r" (anonymous read-only)
        std::string_view final_spec = has_user ? std::string_view(user_spec) : std::string_view("::r");
        if (!erim::auth::parse_user_rules(final_spec, out.users, error_out)) {
            return false;
        }

        if (!out.has_port) {
            out.port = (out.mode == Mode::Sftp) ? 2222 : 2121;
        }

        out.action = Action::StartServer;
        return true;
    }

    void print_help() {
        using namespace erim::ui;
        banner("erim-ftp-cli (C++23 Native FTP / FTPS / SFTP Server)");
        std::cout
            << "\n" << BOLD << "Uso:" << NC << "\n"
            << "  erim-ftp-cli [opcoes]\n"
            << "  erim-ftp-cli --mode=daemon          (le config JSON via pipe stdin)\n"
            << "  erim-ftp-cli -l | --list\n"
            << "  erim-ftp-cli -s <port|all> | --stop=<port|all>\n"
            << "  erim-ftp-gui                        (abre a interface grafica)\n\n"
            << BOLD << "Parametros:" << NC << "\n"
            << "  " << CYAN << "-u <regras>      --user=<regras>" << NC
            << "      Contas separadas por ',' (padrao: ::r)\n"
            << "  " << CYAN << "-p <port>        --port=<port>" << NC
            << "        Porta TCP (padrao: 2121 FTP/FTPS, 2222 SFTP)\n"
            << "  " << CYAN << "-r <first:last>  --range=<first:last>" << NC
            << " Faixa de portas passivas FTP/FTPS (padrao: aleatoria)\n"
            << "  " << CYAN << "-d <caminho>     --dir=<caminho>" << NC
            << "      Pasta compartilhada / chroot (padrao: .)\n"
            << "  " << CYAN << "-m <modo>        --mode=<modo>" << NC
            << "        Modo: ftp | ftps | sftp | daemon (padrao: ftp)\n"
            << "  " << CYAN << "-s <port|all>    --stop=<port|all>" << NC
            << "    Encerra servidor na porta informada (ou todos)\n"
            << "  " << CYAN << "-l               --list" << NC
            << "               Lista servidores erim-ftp ativos\n"
            << "  " << CYAN << "                 --logs" << NC
            << "               Exibe logs recentes de conexoes/transferencias\n"
            << "  " << CYAN << "-h               --help" << NC
            << "               Exibe esta ajuda\n\n"
            << BOLD << "Sintaxe de --user (<user>[:<pass>][:<r|rw>], padrao :r):" << NC << "\n"
            << "  erim:1234:rw       usuario 'erim', senha '1234', leitura e escrita\n"
            << "  jose:pass          usuario 'jose', senha 'pass', somente leitura (:r)\n"
            << "  gustavo            usuario 'gustavo' sem senha, somente leitura (:r)\n"
            << "  *:magic_code:r     qualquer usuario com senha 'magic_code', somente leitura\n"
            << "  ::r  (ou ::rw)     modo anonimo (qualquer usuario, sem senha)\n"
            << "  :pass              INVALIDO (senha sem usuario; use *:pass)\n\n"
            << BOLD << "Exemplos:" << NC << "\n"
            << "  erim-ftp-cli -d D:\\Downloads\n"
            << "  erim-ftp-cli -p 4545 --range=50000:50100 -d ./output\n"
            << "  erim-ftp-cli --user=erim:1234:rw,::r,gustavo,jose:pass,*:magic_code:r -d D:\\Downloads\n"
            << "  erim-ftp-cli -u erim:1234:rw -m sftp -p 2222 -d D:\\Downloads\n"
            << "  erim-ftp-cli -l\n"
            << "  erim-ftp-cli --logs\n"
            << "  erim-ftp-cli -s 2121\n\n";
    }
}
