# AGENTS.md - VPN_Service

## Goal and architecture

A transparent per-process proxy router targeting Windows 11 Pro 24H2 (build 26100+), using the signed Windows Packet Filter driver (`ndisrd.sys`) through `ndisapi` and a `mihomo.exe` sidecar without TUN. Rules match executable names, paths, or folders, with optional child-process inheritance. Selected processes use the local Mihomo SOCKS5 proxy for DNS, TCP and UDP; other processes and Mihomo itself bypass interception.

- `crates/proxy-common`: TOML configuration, named-pipe protocol and ring-buffer logging.
- `crates/proxy-service`: portable `--console` mode and `VpnProxyRouter` Windows service (LocalSystem); Mihomo job management, process and port attribution, adapter selection, packet interception, ETW DNS attribution, smoltcp TCP and SOCKS5 UDP ASSOCIATE.
- `crates/proxy-tray`: background tray and on-demand `eframe` window for rules, adapters, logs and service settings.
- An empty adapter selection means automatic selection. Service management and portable startup require elevation.
- External Controller, Zashboard and generated `runtime.config.yaml` are not yet integrated. Do not expose a LocalSystem Mihomo controller credential to ordinary IPC clients without an approved security design.

## Hard constraints

- No Wintun, TUN, TAP or other virtual network adapters; no Fake-IP.
- Select PROXY versus DIRECT by process, not domain lists or geosite rules.
- Do not disable Windows `Dnscache`, inject DLLs, hook APIs or develop a custom kernel driver.
- The named pipe grants SYSTEM, Administrators and Authenticated Users access. IPC clients must not be able to change the Mihomo executable path or otherwise gain LocalSystem privileges. Loopback alone does not authorize controller clients; an unrestricted Mihomo controller can change security-sensitive runtime settings.
- Keep Mihomo executables, configuration and parent directories protected from modification by untrusted users when running as a service.

## Critical invariants

- The dedicated NDIS interception thread must not block on `tokio::sync::Mutex`, synchronous `GetExtendedTcpTable`/`GetExtendedUdpTable`, ETW or network operations.
- Check UDP/53 (SEND destination and RECV source) before the LAN IPv4 bypass, including DNS on router addresses. Loopback, multicast/mDNS (5353), broadcast and Mihomo plus descendants always bypass.
- Rewrite DNS TTL to 1 in synthetic PROXY and incoming DIRECT replies, preserving real TTL in isolated RAM caches. Never modify OPT records (type 41 / EDNS0); recalculate IPv4 and UDP checksums after modification.
- For PROXY, return NOERROR/NODATA for AAAA, remove IPv6 hints or return NODATA for HTTPS records, and drop raw IPv6. Do not alter DIRECT IPv6.
- For DNS Client ETW Event ID 3006, stop the named session before `StartTraceW` and on shutdown; take the initiator PID from `EVENT_HEADER.ProcessId`. Rate-limit correlation-miss flushes to 10-15 ms and prefer PROXY when requests coalesce.
- smoltcp uses `medium-ip`, `set_any_ip(true)`, no `medium-ethernet` or `socket-udp`. Account for checksum offload and LSO. Create and listen on a TCP socket for each new SYN before `iface.poll()`.
- For SOCKS5 UDP ASSOCIATE, replace `BND.ADDR = 0.0.0.0` with `127.0.0.1`.

## Agent workflow

- Preserve working code and unrelated user changes. Do not scan `.cargo\registry` with repeated directory or text searches; use compiler diagnostics and read at most one specific registry file when necessary.
- After each substage run `cargo check --workspace` and `cargo test --workspace`; report changed files and test results briefly. Investigate warnings and report any checks that cannot be run.
