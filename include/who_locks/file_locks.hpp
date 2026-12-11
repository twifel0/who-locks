#pragma once

#include <who_locks/process.hpp>
#include <restartmanager.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <set>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace who_locks {

namespace detail {

using nt_status_t = LONG;
constexpr nt_status_t k_status_info_length_mismatch = static_cast<nt_status_t>(0xC0000004L);
constexpr ULONG k_system_extended_handle_info = 64;

struct system_handle_table_entry_info_ex {
    void* object;
    ULONG_PTR unique_process_id;
    ULONG_PTR handle_value;
    ULONG granted_access;
    USHORT creator_back_trace_index;
    USHORT object_type_index;
    ULONG handle_attributes;
    ULONG reserved;
};

struct system_handle_information_ex {
    ULONG_PTR number_of_handles;
    ULONG_PTR reserved;
    system_handle_table_entry_info_ex handles[1];
};

using nt_query_system_info_fn = nt_status_t(NTAPI*)(ULONG, void*, ULONG, ULONG*);

inline std::wstring canonicalize_path(const std::wstring& input, bool& out_is_dir) {
    out_is_dir = false;
    wchar_t full_buf[MAX_PATH * 4]{};
    DWORD n = GetFullPathNameW(input.c_str(), static_cast<DWORD>(std::size(full_buf)),
                               full_buf, nullptr);
    std::wstring path = (n > 0 && n < std::size(full_buf)) ? std::wstring(full_buf, n) : input;

    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        out_is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

        // Metadata-only open succeeds even on exclusively locked files
        unique_handle h(CreateFileW(
            path.c_str(), 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
        if (h) {
            wchar_t final_buf[MAX_PATH * 4]{};
            DWORD fn = GetFinalPathNameByHandleW(
                h.get(), final_buf, static_cast<DWORD>(std::size(final_buf)),
                FILE_NAME_NORMALIZED);
            if (fn > 0 && fn < std::size(final_buf)) {
                path = strip_extended_prefix(std::wstring(final_buf, fn));
            }
        }
    }

    while (path.size() > 3 && (path.back() == L'\\' || path.back() == L'/')) {
        path.pop_back();
    }
    return path;
}

inline bool path_matches_target(const std::wstring& candidate_lower,
                                const std::wstring& target_lower,
                                bool target_is_dir) {
    if (candidate_lower == target_lower) {
        return true;
    }
    if (target_is_dir && candidate_lower.size() > target_lower.size() &&
        candidate_lower.compare(0, target_lower.size(), target_lower) == 0 &&
        candidate_lower[target_lower.size()] == L'\\') {
        return true;
    }
    return false;
}

// Reusable worker thread so GetFinalPathNameByHandleW cannot hang the CLI on blocking named pipes
class timed_path_query {
public:
    timed_path_query() = default;
    ~timed_path_query() { stop_worker(); }

    timed_path_query(const timed_path_query&) = delete;
    timed_path_query& operator=(const timed_path_query&) = delete;

    bool query(HANDLE h, std::wstring& out_path, DWORD timeout_ms = 20) {
        out_path.clear();
        if (!ensure_worker()) return false;

        ctx_->target_handle = h;
        ctx_->result.clear();
        ctx_->ok = false;
        ResetEvent(ctx_->done_ev);
        SetEvent(ctx_->req_ev);

        DWORD wait = WaitForSingleObject(ctx_->done_ev, timeout_ms);
        if (wait == WAIT_OBJECT_0) {
            if (ctx_->ok) {
                out_path = std::move(ctx_->result);
                return true;
            }
            return false;
        }

        // Timed out on a blocking synchronous pipe; abandon this worker and spin a fresh one
        abandon_worker();
        return false;
    }

private:
    struct worker_ctx {
        HANDLE req_ev = nullptr;
        HANDLE done_ev = nullptr;
        HANDLE thread = nullptr;
        std::atomic<bool> stop{false};
        std::atomic<bool> abandoned{false};
        HANDLE target_handle = nullptr;
        std::wstring result;
        bool ok = false;
    };

    static DWORD WINAPI thread_proc(void* param) {
        auto* c = static_cast<worker_ctx*>(param);
        wchar_t buf[MAX_PATH * 4]{};

        for (;;) {
            if (WaitForSingleObject(c->req_ev, INFINITE) != WAIT_OBJECT_0) break;
            if (c->stop.load(std::memory_order_acquire)) break;

            DWORD n = GetFinalPathNameByHandleW(
                c->target_handle, buf, static_cast<DWORD>(std::size(buf)),
                FILE_NAME_NORMALIZED);

            if (c->abandoned.load(std::memory_order_acquire)) {
                CloseHandle(c->req_ev);
                CloseHandle(c->done_ev);
                delete c;
                return 0;
            }

            if (n > 0 && n < std::size(buf)) {
                c->result = strip_extended_prefix(std::wstring(buf, n));
                c->ok = true;
            } else {
                c->ok = false;
            }
            SetEvent(c->done_ev);
        }
        return 0;
    }

    bool ensure_worker() {
        if (ctx_) return true;
        if (abandoned_count_ >= 16) return false;

        auto* c = new worker_ctx();
        c->req_ev = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        c->done_ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!c->req_ev || !c->done_ev) {
            if (c->req_ev) CloseHandle(c->req_ev);
            if (c->done_ev) CloseHandle(c->done_ev);
            delete c;
            return false;
        }

        c->thread = CreateThread(nullptr, 0, thread_proc, c, 0, nullptr);
        if (!c->thread) {
            CloseHandle(c->req_ev);
            CloseHandle(c->done_ev);
            delete c;
            return false;
        }
        ctx_ = c;
        return true;
    }

    void abandon_worker() {
        if (!ctx_) return;
        ctx_->abandoned.store(true, std::memory_order_release);
        CloseHandle(ctx_->thread);
        ctx_ = nullptr;
        ++abandoned_count_;
    }

    void stop_worker() {
        if (!ctx_) return;
        ctx_->stop.store(true, std::memory_order_release);
        SetEvent(ctx_->req_ev);
        if (WaitForSingleObject(ctx_->thread, 200) == WAIT_OBJECT_0) {
            CloseHandle(ctx_->thread);
            CloseHandle(ctx_->req_ev);
            CloseHandle(ctx_->done_ev);
            delete ctx_;
        } else {
            abandon_worker();
        }
        ctx_ = nullptr;
    }

    worker_ctx* ctx_ = nullptr;
    int abandoned_count_ = 0;
};

inline void query_restart_manager(const std::wstring& target_path,
                                  process_cache& pcache,
                                  std::vector<lock_entry>& out) {
    DWORD session = 0;
    WCHAR key[CCH_RM_SESSION_KEY + 1]{};
    if (RmStartSession(&session, 0, key) != ERROR_SUCCESS) {
        return;
    }

    PCWSTR files[1] = { target_path.c_str() };
    if (RmRegisterResources(session, 1, files, 0, nullptr, 0, nullptr) == ERROR_SUCCESS) {
        UINT needed = 0;
        UINT count = 16;
        DWORD reboot = RmRebootReasonNone;
        std::vector<RM_PROCESS_INFO> infos(count);

        DWORD rc = RmGetList(session, &needed, &count, infos.data(), &reboot);
        if (rc == ERROR_MORE_DATA && needed > 0) {
            count = needed;
            infos.resize(count);
            rc = RmGetList(session, &needed, &count, infos.data(), &reboot);
        }

        if (rc == ERROR_SUCCESS) {
            for (UINT i = 0; i < count; ++i) {
                DWORD pid = infos[i].Process.dwProcessId;
                const auto& pi = pcache.get(pid);
                lock_entry e{};
                e.pid = pid;
                e.process_name = pi.name.empty() ? infos[i].strAppName : pi.name;
                e.exe_path = pi.exe_path;
                e.locked_path = target_path;
                e.kind = L"file";
                out.push_back(std::move(e));
            }
        }
    }

    RmEndSession(session);
}

inline void query_loaded_modules(const std::wstring& target_lower,
                                 bool target_is_dir,
                                 process_cache& pcache,
                                 std::vector<lock_entry>& out) {
    DWORD self_pid = GetCurrentProcessId();
    unique_handle psnap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!psnap) return;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(psnap.get(), &pe)) return;

    do {
        if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4 || pe.th32ProcessID == self_pid) {
            continue;
        }
        unique_handle msnap(CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pe.th32ProcessID));
        if (!msnap) continue;

        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(msnap.get(), &me)) {
            do {
                std::wstring mod_path = strip_extended_prefix(me.szExePath);
                if (path_matches_target(to_lower_copy(mod_path), target_lower, target_is_dir)) {
                    const auto& pi = pcache.get(pe.th32ProcessID);
                    lock_entry e{};
                    e.pid = pe.th32ProcessID;
                    e.process_name = pi.name;
                    e.exe_path = pi.exe_path;
                    e.locked_path = std::move(mod_path);
                    e.kind = L"module";
                    out.push_back(std::move(e));
                }
            } while (Module32NextW(msnap.get(), &me));
        }
    } while (Process32NextW(psnap.get(), &pe));
}

inline void query_nt_handles(const std::wstring& target_lower,
                             bool target_is_dir,
                             process_cache& pcache,
                             std::vector<lock_entry>& out) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return;

    auto query_sys_info = reinterpret_cast<nt_query_system_info_fn>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (!query_sys_info) return;

    // Open a dummy file handle so we discover the OS build's exact File ObjectTypeIndex
    unique_handle probe(CreateFileW(L"NUL", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, 0, nullptr));
    if (!probe) return;

    std::vector<uint8_t> buf(1024 * 1024);
    ULONG ret_len = 0;
    nt_status_t st = k_status_info_length_mismatch;
    for (int attempt = 0; attempt < 8; ++attempt) {
        st = query_sys_info(k_system_extended_handle_info, buf.data(),
                            static_cast<ULONG>(buf.size()), &ret_len);
        if (st == 0) break;
        if (st != k_status_info_length_mismatch) return;
        size_t next_sz = std::max(buf.size() * 2, static_cast<size_t>(ret_len) + 65536);
        if (next_sz > 256ULL * 1024 * 1024) return;
        buf.resize(next_sz);
    }
    if (st != 0) return;

    auto* info = reinterpret_cast<const system_handle_information_ex*>(buf.data());
    DWORD self_pid = GetCurrentProcessId();
    ULONG_PTR probe_val = reinterpret_cast<ULONG_PTR>(probe.get());

    USHORT file_type_idx = 0;
    bool found_type = false;
    for (ULONG_PTR i = 0; i < info->number_of_handles; ++i) {
        const auto& e = info->handles[i];
        if (e.unique_process_id == self_pid && e.handle_value == probe_val) {
            file_type_idx = e.object_type_index;
            found_type = true;
            break;
        }
    }
    if (!found_type) return;

    std::unordered_map<DWORD, std::vector<ULONG_PTR>> by_pid;
    for (ULONG_PTR i = 0; i < info->number_of_handles; ++i) {
        const auto& e = info->handles[i];
        if (e.object_type_index != file_type_idx) continue;
        DWORD pid = static_cast<DWORD>(e.unique_process_id);
        if (pid == 0 || pid == 4 || pid == self_pid) continue;

        // Access masks commonly associated with synchronous named pipes that block name queries
        if (e.granted_access == 0x0012019f || e.granted_access == 0x001a019f ||
            e.granted_access == 0x00120189 || e.granted_access == 0x00100000) {
            continue;
        }
        by_pid[pid].push_back(e.handle_value);
    }

    HANDLE self_proc = GetCurrentProcess();
    timed_path_query resolver;

    for (const auto& [pid, handles] : by_pid) {
        unique_handle proc(OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
        if (!proc) continue;

        for (ULONG_PTR hval : handles) {
            HANDLE dup_raw = nullptr;
            if (!DuplicateHandle(proc.get(), reinterpret_cast<HANDLE>(hval),
                                 self_proc, &dup_raw, 0, FALSE, 0)) {
                continue;
            }
            unique_handle dup(dup_raw);

            std::wstring resolved;
            if (!resolver.query(dup.get(), resolved, 20)) {
                continue;
            }

            if (path_matches_target(to_lower_copy(resolved), target_lower, target_is_dir)) {
                const auto& pi = pcache.get(pid);
                lock_entry e{};
                e.pid = pid;
                e.process_name = pi.name;
                e.exe_path = pi.exe_path;
                e.locked_path = std::move(resolved);
                e.kind = L"file";
                out.push_back(std::move(e));
            }
        }
    }
}

} // namespace detail

inline std::vector<lock_entry> find_file_locks(const std::wstring& input_path,
                                               bool deep_scan,
                                               process_cache& pcache) {
    bool is_dir = false;
    std::wstring canonical = detail::canonicalize_path(input_path, is_dir);
    std::wstring target_lower = to_lower_copy(canonical);

    std::vector<lock_entry> raw;
    if (!is_dir) {
        detail::query_restart_manager(canonical, pcache, raw);
    }

    if (deep_scan || is_dir || raw.empty()) {
        detail::query_nt_handles(target_lower, is_dir, pcache, raw);
        detail::query_loaded_modules(target_lower, is_dir, pcache, raw);
    }

    // Deduplicate by (pid, lower_path, kind)
    std::set<std::tuple<DWORD, std::wstring, std::wstring>> seen;
    std::vector<lock_entry> out;
    out.reserve(raw.size());
    for (auto& e : raw) {
        auto key = std::make_tuple(e.pid, to_lower_copy(e.locked_path), e.kind);
        if (seen.insert(std::move(key)).second) {
            out.push_back(std::move(e));
        }
    }

    std::sort(out.begin(), out.end(), [](const lock_entry& a, const lock_entry& b) {
        if (a.pid != b.pid) return a.pid < b.pid;
        if (a.kind != b.kind) return a.kind < b.kind;
        return a.locked_path < b.locked_path;
    });

    return out;
}

} // namespace who_locks
