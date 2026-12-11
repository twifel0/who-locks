#pragma once

#include <who_locks/types.hpp>
#include <tlhelp32.h>
#include <unordered_map>

namespace who_locks {

class process_cache {
public:
    const proc_info& get(DWORD pid) {
        auto it = cache_.find(pid);
        if (it != cache_.end()) {
            return it->second;
        }

        proc_info info{};
        info.pid = pid;

        if (pid == 0) {
            info.name = L"System Idle Process";
        } else if (pid == 4) {
            info.name = L"System";
        } else {
            unique_handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
            if (h) {
                wchar_t buf[MAX_PATH * 4]{};
                DWORD len = static_cast<DWORD>(std::size(buf));
                if (QueryFullProcessImageNameW(h.get(), 0, buf, &len) && len > 0) {
                    info.exe_path.assign(buf, len);
                    info.name = basename_of(info.exe_path);
                }
            }

            if (info.name.empty()) {
                ensure_snapshot();
                auto sit = snap_names_.find(pid);
                if (sit != snap_names_.end()) {
                    info.name = sit->second;
                } else {
                    info.name = L"<unknown>";
                }
            }
        }

        auto [ins, _] = cache_.emplace(pid, std::move(info));
        return ins->second;
    }

private:
    void ensure_snapshot() {
        if (snap_loaded_) return;
        snap_loaded_ = true;

        unique_handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
        if (!snap) return;

        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap.get(), &pe)) {
            do {
                snap_names_[pe.th32ProcessID] = pe.szExeFile;
            } while (Process32NextW(snap.get(), &pe));
        }
    }

    std::unordered_map<DWORD, proc_info> cache_;
    std::unordered_map<DWORD, std::wstring> snap_names_;
    bool snap_loaded_ = false;
};

inline bool terminate_pid(DWORD pid, DWORD& out_err) noexcept {
    out_err = 0;
    unique_handle h(OpenProcess(PROCESS_TERMINATE, FALSE, pid));
    if (!h) {
        out_err = GetLastError();
        return false;
    }
    if (!TerminateProcess(h.get(), 1)) {
        out_err = GetLastError();
        return false;
    }
    return true;
}

} // namespace who_locks
