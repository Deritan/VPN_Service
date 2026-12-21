# AGENTS.md - VPN_Service

## Goal and architecture

A transparent per-process proxy router targeting Windows 11 Pro 24H2 (build 26100+), using the signed Windows Packet Filter driver (`ndisrd.sys`) through `ndisapi` and a `mihomo.exe` sidecar without TUN. Rules match executable names, paths, or folders, with optional child-process inheritance. Selected processes use the local Mihomo SOCKS5 proxy for DNS, TCP and UDP; other processes and Mihomo itself bypass interception.

- `crates/proxy-common`: TOML configuration, named-pipe protocol and ring-buffer logging.
- `crates/proxy-service`: portable `--console` mode and `VpnProxyRouter` Windows service (LocalSystem); Mihomo job management, process and port attribution, adapter selection, packet interception, ETW DNS attribution, smoltcp TCP and SOCKS5 UDP ASSOCIATE.
- `crates/proxy-tray`: background tray and on-demand `eframe` window for rules, adapters, logs and service settings. Its Components section checks local status and GitHub releases; installation and removal use the elevated `proxy-service` component CLI, not IPC.
- The Inno Setup installer and GitHub Releases application updater preserve user configuration and Mihomo files during upgrades and removal.
- An empty adapter selection means automatic selection. Service management and portable startup require elevation.
- `[subscription]` configures subscription updates; downloaded YAML is sanitized before Mihomo hot reload via `PUT /configs`. The service filters loopback `listeners` and exposes `ListSocksListeners`; the UI lists them and supports per-rule `socks_port` selection and `domains` filters, enforced by the service.
- External Controller (`127.0.0.1` + generated `secret` + strict `external-controller-cors`), a static web UI such as metacubexd (install from `compressed-dist.tgz`, with `index.html` directly in the configured UI directory) and generated `runtime.config.yaml` are supported for single-user desktop use. `proxy-tray` may retrieve controller metadata (including `secret` for clipboard copy) via `GetControllerInfo` so the local user can open and authenticate in the web UI without UAC prompts.

## Hard constraints

- No Wintun, TUN, TAP or other virtual network adapters; no Fake-IP.
- Primary routing selection is by process (not global geosite lists); individual process rules may optionally narrow proxying to specific domains (matching resolved IPv4s while keeping all other traffic of that process DIRECT) and select a specific local loopback Mihomo SOCKS5 listener port.
- Do not disable Windows `Dnscache`, inject DLLs, hook APIs or develop a custom kernel driver.
- Target deployment is a single-user desktop PC. The named pipe grants SYSTEM, Administrators and Authenticated Users access so `proxy-tray` works without elevation. IPC clients must not be able to change `mihomo.exe_path`, `mihomo.config_path`, `mihomo.working_dir`, `external_controller`, `external_ui` or `pipe_name`. Providing `controller_secret` via `GetControllerInfo` for local web UI access is an explicit, approved design decision; browser-side risks are mitigated by binding only to loopback, requiring a random `secret`, and enforcing strict `external-controller-cors` (no `*`, `allow-private-network: false`).
- Target deployment is a single-user desktop PC where the user may choose a custom installation directory on any drive (e.g. `D:\`, `G:\`). The Inno Setup installer sets restrictive permissions (`SYSTEM` and `Administrators` full control, `Users` read/execute) on `{app}` and `{app}\mihomo`, without modifying or rejecting parent directories on non-system drives. Elevated `--update-app` is explicitly approved to download `VpnProxy-Setup-x64.exe` from `Deritan/VPN_Service`, verify its SHA-256, and launch it with `/SILENT /SUPPRESSMSGBOXES /NORESTART /DIR="<install_dir>" /RESTARTTRAY`.
- The service generates `runtime.config.yaml` next to the source YAML; both it and `config.toml` contain the controller secret and must reside in protected directories. `GetControllerInfo` exposes that secret to every authorized named-pipe client; CORS is not isolation from local processes. Restrict pipe and file access in multi-user deployments.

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
