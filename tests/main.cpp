#include <who_locks/file_locks.hpp>
#include <who_locks/port_locks.hpp>

#include <cstdio>
#include <cstring>
#include <string>

static int g_failures = 0;

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
            ++g_failures;                                                      \
        }                                                                      \
    } while (0)

static void test_json_and_utf8() {
    std::wstring wide = L"C:\\test\\dosya \"a\"\n";
    std::string utf8 = who_locks::wide_to_utf8(wide);
    CHECK(who_locks::utf8_to_wide(utf8) == wide);

    std::string esc = who_locks::json_escape(utf8);
    CHECK(esc == "C:\\\\test\\\\dosya \\\"a\\\"\\n");

    CHECK(who_locks::strip_extended_prefix(L"\\\\?\\C:\\Windows\\notepad.exe") == L"C:\\Windows\\notepad.exe");
    CHECK(who_locks::strip_extended_prefix(L"\\\\?\\UNC\\srv\\share\\a.txt") == L"\\\\srv\\share\\a.txt");
}

static void test_tcp_port_owner() {
    WSADATA wsa{};
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(sock != INVALID_SOCKET);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // ephemeral port

    CHECK(bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    CHECK(listen(sock, 1) == 0);

    int addr_len = sizeof(addr);
    CHECK(getsockname(sock, reinterpret_cast<sockaddr*>(&addr), &addr_len) == 0);
    uint16_t bound_port = ntohs(addr.sin_port);
    CHECK(bound_port > 0);

    who_locks::process_cache pcache;
    auto owners = who_locks::find_port_owners(bound_port, true, pcache);
    DWORD self_pid = GetCurrentProcessId();

    bool found_self = false;
    for (const auto& e : owners) {
        if (e.pid == self_pid && e.local_port == bound_port && e.proto == "tcp" && e.state == "LISTEN") {
            found_self = true;
            break;
        }
    }
    CHECK(found_self);

    closesocket(sock);
    WSACleanup();
}

static void test_file_lock_detection() {
    wchar_t self_exe[MAX_PATH * 4]{};
    CHECK(GetModuleFileNameW(nullptr, self_exe, static_cast<DWORD>(std::size(self_exe))) > 0);

    wchar_t temp_dir[MAX_PATH]{};
    CHECK(GetTempPathW(MAX_PATH, temp_dir) > 0);

    wchar_t temp_file[MAX_PATH]{};
    CHECK(GetTempFileNameW(temp_dir, L"wlx", 0, temp_file) != 0);

    std::wstring cmd = L"\"";
    cmd += self_exe;
    cmd += L"\" --hold \"";
    cmd += temp_file;
    cmd += L"\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);

    PROCESS_INFORMATION pi{};
    std::vector<wchar_t> cmd_buf(cmd.begin(), cmd.end());
    cmd_buf.push_back(L'\0');

    BOOL created = CreateProcessW(nullptr, cmd_buf.data(), nullptr, nullptr, FALSE,
                                  CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CHECK(created != FALSE);

    if (created) {
        Sleep(250);
        who_locks::process_cache pcache;
        auto rm_locks = who_locks::find_file_locks(temp_file, false, pcache);
        auto deep_locks = who_locks::find_file_locks(temp_file, true, pcache);

        auto has_child = [&](const std::vector<who_locks::lock_entry>& list) {
            for (const auto& l : list) {
                if (l.pid == pi.dwProcessId) return true;
            }
            return false;
        };
        CHECK(has_child(rm_locks));
        CHECK(has_child(deep_locks));

        TerminateProcess(pi.hProcess, 0);
        WaitForSingleObject(pi.hProcess, 2000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    DeleteFileW(temp_file);
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 3 && std::wcscmp(argv[1], L"--hold") == 0) {
        who_locks::unique_handle h(CreateFileW(
            argv[2], GENERIC_WRITE, FILE_SHARE_READ, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (h) {
            Sleep(5000);
        }
        return 0;
    }

    test_json_and_utf8();
    test_tcp_port_owner();
    test_file_lock_detection();

    if (g_failures == 0) {
        std::printf("all tests passed\n");
        return 0;
    }
    std::fprintf(stderr, "%d test(s) failed\n", g_failures);
    return 1;
}
