#include <who_locks/file_locks.hpp>
#include <who_locks/port_locks.hpp>

#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <iomanip>
#include <iostream>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr const char* k_version = "0.1.0";

struct cli_opts {
    std::wstring target_path;
    std::optional<uint16_t> port;
    bool listen_all = false;
    bool deep = false;
    bool kill = false;
    bool yes = false;
    bool json = false;
    bool no_color = false;
    bool show_help = false;
    bool show_version = false;
};

struct palette {
    const char* dim = "";
    const char* bold = "";
    const char* yellow = "";
    const char* red = "";
    const char* green = "";
    const char* reset = "";
};

palette init_palette(bool no_color) {
    palette p{};
    if (no_color) return p;

    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (out == INVALID_HANDLE_VALUE || !GetConsoleMode(out, &mode)) {
        return p; // piped or redirected
    }
    if ((mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0) {
        if (!SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
            return p;
        }
    }

    p.dim = "\x1b[90m";
    p.bold = "\x1b[1m";
    p.yellow = "\x1b[33m";
    p.red = "\x1b[31m";
    p.green = "\x1b[32m";
    p.reset = "\x1b[0m";
    return p;
}

bool parse_port_str(const std::wstring& s, uint16_t& out) {
    if (s.empty()) return false;
    wchar_t* end = nullptr;
    unsigned long v = std::wcstoul(s.c_str(), &end, 10);
    if (!end || *end != L'\0' || v == 0 || v > 65535) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

void print_usage() {
    std::printf(
        "usage: who-locks <path | :port> [options]\n"
        "\n"
        "examples:\n"
        "  who-locks C:\\path\\to\\file.dll       find processes locking a file or folder\n"
        "  who-locks :8080                      find processes bound to TCP/UDP port 8080\n"
        "  who-locks --listen                   list all listening TCP/UDP ports\n"
        "  who-locks :3000 --kill               terminate process holding port 3000\n"
        "\n"
        "options:\n"
        "  -p, --port <n>    inspect a specific TCP/UDP port\n"
        "  -l, --listen      list all listening sockets and owning processes\n"
        "  -d, --deep        walk NT handle table and loaded modules even if RM responds\n"
        "  -k, --kill        terminate matching process(es)\n"
        "  -y, --yes         skip confirmation prompt with --kill\n"
        "  -j, --json        output results as json\n"
        "      --no-color    disable ANSI colors\n"
        "  -v, --version     print version\n"
        "  -h, --help        print this help\n");
}

bool parse_args(int argc, wchar_t** argv, cli_opts& opts, std::string& err) {
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"-h" || arg == L"--help") {
            opts.show_help = true;
            return true;
        }
        if (arg == L"-v" || arg == L"--version") {
            opts.show_version = true;
            return true;
        }
        if (arg == L"-l" || arg == L"--listen") {
            opts.listen_all = true;
        } else if (arg == L"-d" || arg == L"--deep") {
            opts.deep = true;
        } else if (arg == L"-k" || arg == L"--kill") {
            opts.kill = true;
        } else if (arg == L"-y" || arg == L"--yes") {
            opts.yes = true;
        } else if (arg == L"-j" || arg == L"--json") {
            opts.json = true;
        } else if (arg == L"--no-color") {
            opts.no_color = true;
        } else if (arg == L"-p" || arg == L"--port") {
            if (i + 1 >= argc) {
                err = "missing port number after " + who_locks::wide_to_utf8(arg);
                return false;
            }
            uint16_t p = 0;
            if (!parse_port_str(argv[++i], p)) {
                err = "invalid port: " + who_locks::wide_to_utf8(argv[i]);
                return false;
            }
            opts.port = p;
        } else if (!arg.empty() && arg[0] == L':') {
            uint16_t p = 0;
            if (!parse_port_str(arg.substr(1), p)) {
                err = "invalid port: " + who_locks::wide_to_utf8(arg);
                return false;
            }
            opts.port = p;
        } else if (!arg.empty() && arg[0] == L'-') {
            err = "unknown option: " + who_locks::wide_to_utf8(arg);
            return false;
        } else {
            if (!opts.target_path.empty()) {
                err = "unexpected positional argument: " + who_locks::wide_to_utf8(arg);
                return false;
            }
            opts.target_path = arg;
        }
    }
    return true;
}

void print_locks_json(const std::vector<who_locks::lock_entry>& rows) {
    std::printf("[\n");
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        std::printf(
            "  {\"pid\": %lu, \"process\": \"%s\", \"kind\": \"%s\", \"exe\": \"%s\", \"path\": \"%s\"}%s\n",
            static_cast<unsigned long>(r.pid),
            who_locks::json_escape(who_locks::wide_to_utf8(r.process_name)).c_str(),
            who_locks::json_escape(who_locks::wide_to_utf8(r.kind)).c_str(),
            who_locks::json_escape(who_locks::wide_to_utf8(r.exe_path)).c_str(),
            who_locks::json_escape(who_locks::wide_to_utf8(r.locked_path)).c_str(),
            (i + 1 < rows.size()) ? "," : "");
    }
    std::printf("]\n");
}

void print_ports_json(const std::vector<who_locks::port_entry>& rows) {
    std::printf("[\n");
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        std::printf(
            "  {\"pid\": %lu, \"process\": \"%s\", \"proto\": \"%s\", \"address\": \"%s\", \"port\": %u, \"state\": \"%s\", \"exe\": \"%s\"}%s\n",
            static_cast<unsigned long>(r.pid),
            who_locks::json_escape(who_locks::wide_to_utf8(r.process_name)).c_str(),
            who_locks::json_escape(r.proto).c_str(),
            who_locks::json_escape(r.local_addr).c_str(),
            static_cast<unsigned>(r.local_port),
            who_locks::json_escape(r.state).c_str(),
            who_locks::json_escape(who_locks::wide_to_utf8(r.exe_path)).c_str(),
            (i + 1 < rows.size()) ? "," : "");
    }
    std::printf("]\n");
}

void print_locks_table(const std::vector<who_locks::lock_entry>& rows, const palette& pal) {
    if (rows.empty()) {
        std::printf("no locking processes found\n");
        return;
    }

    int proc_w = 12;
    for (const auto& r : rows) {
        int len = static_cast<int>(who_locks::wide_to_utf8(r.process_name).size());
        if (len > proc_w) proc_w = len;
    }
    if (proc_w > 32) proc_w = 32;

    std::printf("%s%-8s %-*s %-8s %s%s\n",
                pal.dim, "PID", proc_w, "PROCESS", "KIND", "PATH", pal.reset);
    for (const auto& r : rows) {
        std::string pname = who_locks::wide_to_utf8(r.process_name);
        std::string kind = who_locks::wide_to_utf8(r.kind);
        std::string path = who_locks::wide_to_utf8(r.locked_path);
        std::printf("%s%-8lu%s %-*s %s%-8s%s %s\n",
                    pal.yellow, static_cast<unsigned long>(r.pid), pal.reset,
                    proc_w, pname.c_str(),
                    pal.dim, kind.c_str(), pal.reset,
                    path.c_str());
    }
}

void print_ports_table(const std::vector<who_locks::port_entry>& rows, const palette& pal) {
    if (rows.empty()) {
        std::printf("no matching sockets found\n");
        return;
    }

    std::vector<std::string> endpoints;
    endpoints.reserve(rows.size());
    int addr_w = 18;
    int proc_w = 12;

    for (const auto& r : rows) {
        std::string ep = r.proto.find('6') != std::string::npos
                             ? "[" + r.local_addr + "]:" + std::to_string(r.local_port)
                             : r.local_addr + ":" + std::to_string(r.local_port);
        if (static_cast<int>(ep.size()) > addr_w) addr_w = static_cast<int>(ep.size());
        int plen = static_cast<int>(who_locks::wide_to_utf8(r.process_name).size());
        if (plen > proc_w) proc_w = plen;
        endpoints.push_back(std::move(ep));
    }
    if (proc_w > 32) proc_w = 32;

    std::printf("%s%-6s %-*s %-12s %-8s %-*s %s%s\n",
                pal.dim, "PROTO", addr_w, "LOCAL ADDRESS", "STATE", "PID",
                proc_w, "PROCESS", "EXE", pal.reset);
    for (size_t i = 0; i < rows.size(); ++i) {
        const auto& r = rows[i];
        std::string pname = who_locks::wide_to_utf8(r.process_name);
        std::string exe = who_locks::wide_to_utf8(r.exe_path);
        std::printf("%-6s %-*s %s%-12s%s %s%-8lu%s %-*s %s%s%s\n",
                    r.proto.c_str(),
                    addr_w, endpoints[i].c_str(),
                    pal.dim, r.state.c_str(), pal.reset,
                    pal.yellow, static_cast<unsigned long>(r.pid), pal.reset,
                    proc_w, pname.c_str(),
                    pal.dim, exe.c_str(), pal.reset);
    }
}

void handle_kill(const std::set<DWORD>& pids, who_locks::process_cache& pcache,
                 bool skip_confirm, const palette& pal) {
    DWORD self_pid = GetCurrentProcessId();
    for (DWORD pid : pids) {
        if (pid == 0 || pid == 4 || pid == self_pid) {
            std::fprintf(stderr, "skipping protected pid %lu\n", static_cast<unsigned long>(pid));
            continue;
        }
        const auto& pi = pcache.get(pid);
        std::string pname = who_locks::wide_to_utf8(pi.name);

        if (!skip_confirm) {
            std::printf("terminate pid %lu (%s)? [y/N] ",
                        static_cast<unsigned long>(pid), pname.c_str());
            std::fflush(stdout);
            char ans[16]{};
            if (!std::fgets(ans, sizeof(ans), stdin) || (ans[0] != 'y' && ans[0] != 'Y')) {
                continue;
            }
        }

        DWORD err = 0;
        if (who_locks::terminate_pid(pid, err)) {
            std::printf("%skilled%s pid %lu (%s)\n",
                        pal.green, pal.reset,
                        static_cast<unsigned long>(pid), pname.c_str());
        } else {
            std::fprintf(stderr, "%sfailed%s to terminate pid %lu (%s): win32 error %lu\n",
                         pal.red, pal.reset,
                         static_cast<unsigned long>(pid), pname.c_str(),
                         static_cast<unsigned long>(err));
        }
    }
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);

    cli_opts opts{};
    std::string err;
    if (!parse_args(argc, argv, opts, err)) {
        std::fprintf(stderr, "error: %s\n", err.c_str());
        return 2;
    }

    if (opts.show_version) {
        std::printf("who-locks %s\n", k_version);
        return 0;
    }

    if (opts.show_help || (!opts.listen_all && !opts.port.has_value() && opts.target_path.empty())) {
        print_usage();
        return opts.show_help ? 0 : 2;
    }

    palette pal = init_palette(opts.no_color || opts.json);
    who_locks::process_cache pcache;
    std::set<DWORD> matched_pids;

    if (opts.port.has_value() || opts.listen_all) {
        auto rows = who_locks::find_port_owners(opts.port, opts.listen_all && !opts.port.has_value(), pcache);
        if (opts.json) {
            print_ports_json(rows);
        } else {
            print_ports_table(rows, pal);
        }
        for (const auto& r : rows) matched_pids.insert(r.pid);
    } else {
        auto rows = who_locks::find_file_locks(opts.target_path, opts.deep, pcache);
        if (opts.json) {
            print_locks_json(rows);
        } else {
            print_locks_table(rows, pal);
        }
        for (const auto& r : rows) matched_pids.insert(r.pid);
    }

    if (opts.kill && !matched_pids.empty()) {
        handle_kill(matched_pids, pcache, opts.yes, pal);
    }

    return matched_pids.empty() ? 1 : 0;
}
