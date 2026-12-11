#pragma once

#include <who_locks/process.hpp>
#include <iphlpapi.h>

#include <algorithm>
#include <cstring>
#include <optional>
#include <vector>

namespace who_locks {

namespace detail {

inline const char* tcp_state_name(DWORD st) noexcept {
    switch (st) {
        case MIB_TCP_STATE_CLOSED:     return "CLOSED";
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:    return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default:                       return "UNKNOWN";
    }
}

inline std::string fmt_ipv4(DWORD addr) {
    char buf[INET_ADDRSTRLEN]{};
    IN_ADDR in{};
    in.S_un.S_addr = addr;
    if (InetNtopA(AF_INET, &in, buf, sizeof(buf))) {
        return buf;
    }
    return "0.0.0.0";
}

inline std::string fmt_ipv6(const UCHAR addr[16]) {
    char buf[INET6_ADDRSTRLEN]{};
    IN6_ADDR in6{};
    std::memcpy(&in6, addr, 16);
    if (InetNtopA(AF_INET6, &in6, buf, sizeof(buf))) {
        return buf;
    }
    return "::";
}

inline uint16_t raw_port_to_host(DWORD raw_port) noexcept {
    return ntohs(static_cast<uint16_t>(raw_port & 0xFFFFu));
}

template <typename TableT, typename Fn>
inline bool fetch_table(std::vector<uint8_t>& buf, Fn&& call) {
    ULONG size = 0;
    DWORD rc = call(nullptr, &size);
    if (rc != ERROR_INSUFFICIENT_BUFFER && rc != NO_ERROR) {
        return false;
    }
    if (size == 0) return false;

    for (int attempt = 0; attempt < 4; ++attempt) {
        buf.resize(size + 4096);
        ULONG actual = static_cast<ULONG>(buf.size());
        rc = call(buf.data(), &actual);
        if (rc == NO_ERROR) {
            return true;
        }
        if (rc != ERROR_INSUFFICIENT_BUFFER) {
            return false;
        }
        size = actual;
    }
    return false;
}

} // namespace detail

inline std::vector<port_entry> find_port_owners(std::optional<uint16_t> port_filter,
                                                bool listen_only,
                                                process_cache& pcache) {
    std::vector<port_entry> out;
    std::vector<uint8_t> buf;

    auto push_entry = [&](DWORD pid, const char* proto, std::string addr,
                          uint16_t port, const char* state) {
        if (port_filter && port != *port_filter) return;
        const auto& pi = pcache.get(pid);
        port_entry e{};
        e.pid = pid;
        e.process_name = pi.name;
        e.exe_path = pi.exe_path;
        e.proto = proto;
        e.local_addr = std::move(addr);
        e.local_port = port;
        e.state = state;
        out.push_back(std::move(e));
    };

    // TCP IPv4
    if (detail::fetch_table<MIB_TCPTABLE_OWNER_PID>(buf, [](void* p, ULONG* sz) {
            return GetExtendedTcpTable(p, sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        })) {
        auto* tbl = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            const auto& row = tbl->table[i];
            if (listen_only && row.dwState != MIB_TCP_STATE_LISTEN) continue;
            push_entry(row.dwOwningPid, "tcp", detail::fmt_ipv4(row.dwLocalAddr),
                       detail::raw_port_to_host(row.dwLocalPort),
                       detail::tcp_state_name(row.dwState));
        }
    }

    // TCP IPv6
    if (detail::fetch_table<MIB_TCP6TABLE_OWNER_PID>(buf, [](void* p, ULONG* sz) {
            return GetExtendedTcpTable(p, sz, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        })) {
        auto* tbl = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            const auto& row = tbl->table[i];
            if (listen_only && row.dwState != MIB_TCP_STATE_LISTEN) continue;
            push_entry(row.dwOwningPid, "tcp6", detail::fmt_ipv6(row.ucLocalAddr),
                       detail::raw_port_to_host(row.dwLocalPort),
                       detail::tcp_state_name(row.dwState));
        }
    }

    // UDP IPv4
    if (detail::fetch_table<MIB_UDPTABLE_OWNER_PID>(buf, [](void* p, ULONG* sz) {
            return GetExtendedUdpTable(p, sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        })) {
        auto* tbl = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            const auto& row = tbl->table[i];
            push_entry(row.dwOwningPid, "udp", detail::fmt_ipv4(row.dwLocalAddr),
                       detail::raw_port_to_host(row.dwLocalPort), "-");
        }
    }

    // UDP IPv6
    if (detail::fetch_table<MIB_UDP6TABLE_OWNER_PID>(buf, [](void* p, ULONG* sz) {
            return GetExtendedUdpTable(p, sz, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        })) {
        auto* tbl = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(buf.data());
        for (DWORD i = 0; i < tbl->dwNumEntries; ++i) {
            const auto& row = tbl->table[i];
            push_entry(row.dwOwningPid, "udp6", detail::fmt_ipv6(row.ucLocalAddr),
                       detail::raw_port_to_host(row.dwLocalPort), "-");
        }
    }

    std::sort(out.begin(), out.end(), [](const port_entry& a, const port_entry& b) {
        if (a.local_port != b.local_port) return a.local_port < b.local_port;
        if (a.proto != b.proto) return a.proto < b.proto;
        if (a.pid != b.pid) return a.pid < b.pid;
        return a.local_addr < b.local_addr;
    });

    return out;
}

} // namespace who_locks
