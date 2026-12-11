# who-locks

single-binary windows cli to find which process is locking a file, holding a directory open, or bound to a tcp/udp port.

no installer, no eula prompt, no runtime dependencies (~250 KB static x64 binary).

### install

grab `who-locks.exe` from [releases](https://github.com/twifel0/who-locks/releases) and drop it somewhere on your `PATH`, or build from source below.

### usage

```text
# find who is locking a file or folder
who-locks .\build\app.exe
who-locks C:\work\locked-dir

# find who owns a tcp or udp port
who-locks :3000
who-locks --port 8080

# list all listening tcp/udp sockets
who-locks --listen

# terminate matching process (prompts before killing; add -y to skip)
who-locks :3000 --kill
who-locks .\app.log --kill -y

# machine-readable output
who-locks :135 --json
```

### example output

```text
> who-locks .\app.log
PID      PROCESS      KIND     PATH
18888    python.exe   file     C:\work\app.log

> who-locks :135
PROTO  LOCAL ADDRESS      STATE        PID      PROCESS      EXE
tcp    0.0.0.0:135        LISTEN       1228     svchost.exe
tcp6   [::]:135           LISTEN       1228     svchost.exe
```

### how it works

- files: queries the windows restart manager (`rstrtmgr.dll`) first so common file locks return immediately without admin privileges.
- directories / `--deep`: falls back to `NtQuerySystemInformation(SystemExtendedHandleInformation)` (discovering the current OS build's `File` object type index dynamically via a `NUL` probe handle) plus loaded module snapshots (`TH32CS_SNAPMODULE`). path lookups run behind a 20ms worker-thread timeout so synchronous named pipes never hang the tool.
- ports: reads IPv4 and IPv6 owner tables directly via `GetExtendedTcpTable` and `GetExtendedUdpTable`.
- exit code is `0` when at least one lock or socket matched, `1` when none matched, `2` on invalid arguments.

### build

```bash
cmake -B build -DWHO_LOCKS_STATIC_CRT=ON
cmake --build build --config Release
```

tested with msvc (`/W4 /O2 /MT`) and clang++ (`-Wall -Wextra`) on windows x64. run `who_locks_tests.exe` to execute the live file-lock and tcp-socket integration tests.

### notes

- inspecting elevated or protected system processes requires running from an elevated shell; non-elevated runs still see your own user processes cleanly.
- `--kill` skips PID 0, PID 4, and itself.

### license

mit
