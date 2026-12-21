# AGENTS.md - VPN_Service (Kestrel)

## Goal and architecture

Kestrel is a transparent per-process proxy router targeting Windows 11 Pro 24H2 (build 26100+), using the signed Windows Packet Filter driver (`ndisrd.sys`) through `ndisapi` and a `mihomo.exe` sidecar without TUN. Rules match executable names, paths, or folders, with optional child-process inheritance. Selected processes use the local Mihomo SOCKS5/mixed listener for DNS, TCP and UDP; other processes and Mihomo itself bypass interception. The user-facing application is named **Kestrel**; internal binaries remain `proxy-tray.exe` and `proxy-service.exe`, the Windows service is `VpnProxyRouter`, and the installer/updater artifact remains `VpnProxy-Setup-x64.exe`.

Final status: all planned stages are implemented — per-process/folder/domain routing for TCP and UDP, per-rule SOCKS listener selection, Mihomo subscriptions with validation and hot reload, privileged component CLI, platform components tab, Inno Setup installer with arbitrary install directory, `--update-app` self-update, GitHub Actions release workflow, and the Kestrel / Omarchy Mechanoonna redesign.

### Crates and modules

- `crates/proxy-common`: TOML configuration, named-pipe IPC protocol, ring-buffer logging, domain rule matching, component release metadata and validation.
  - `config.rs`, `ipc.rs`, `logging.rs`, `rules.rs`, `components.rs`, `lib.rs`.
- `crates/proxy-service`: portable `--console` mode and `VpnProxyRouter` Windows service (LocalSystem); Mihomo job management, process and port attribution, adapter selection, packet interception, ETW DNS attribution, smoltcp TCP and SOCKS5 UDP ASSOCIATE, subscriptions, and component management.
  - Core library: `adapters.rs`, `dns.rs`, `dns_etw.rs`, `interceptor.rs`, `mihomo.rs`, `pipe_server.rs`, `process_table.rs`, `service.rs`, `stack.rs`, `subscription.rs`, `udp.rs`, `lib.rs`.
  - Binary/CLI in `main.rs`: `service_management.rs`, `components_cli.rs`, `components_archive.rs`, `components_runtime.rs`. Component installation and removal use the elevated `proxy-service` component CLI (UAC), never the named-pipe IPC.
- `crates/proxy-tray`: background tray and on-demand `eframe` window (Kestrel) for rules/processes, adapters, subscription, service/portable mode, components, logs and traffic graph. Includes `main.rs`, `ui.rs`, `theme.rs`, `icon.rs`, `traffic.rs`, `components.rs`, `pipe_client.rs`, `windows_settings.rs`, and embedded fonts in `assets/fonts/` (`IBMPlexSans-Regular.ttf`, `JetBrainsMono-Regular.ttf`).
  - UI theme follows Omarchy Mechanoonna, with a custom title bar, pixel `net` traffic graph, and tray operation (`proxy-tray.exe` is a Windows-subsystem binary so no extra console windows appear).
  - The Components tab checks local status and GitHub releases for WinpkFilter, Mihomo, metacubexd and the app itself; install/update/removal launches elevated component CLI actions and reads their status file.
- `installer/vpn-proxy.iss`: Inno Setup installer for `VpnProxy-Setup-x64.exe`; supports arbitrary install directories on any drive, upgrades preserving `config.toml` and `mihomo\*`, and stops/restores `VpnProxyRouter` around upgrades.
- `.github/workflows/release.yml`: on tags `v*` (and manual dispatch) runs check/test/release build, packages the portable archive, builds the installer via `ISCC.exe`, generates `dist/SHA256SUMS.txt`, uploads artifacts, and publishes installer + checksums to GitHub Releases.
- `scripts/package-portable.ps1`: local portable packaging to `dist/VpnProxy` and `dist/VpnProxy-win64.zip`.

### Configuration and extensions

- An empty adapter selection means automatic selection. Service management and portable startup require elevation.
- `[subscription]` configures subscription updates; downloaded YAML is sanitized before Mihomo hot reload via `PUT /configs`. Validation runs `mihomo -t` against a staged candidate before publishing; failed candidates leave working files unchanged. The service filters unsupported/unsafe `listeners` while preserving safe loopback SOCKS/mixed listeners and exposes `ListSocksListeners`; the UI supports per-rule `socks_port` selection and `domains` filters, enforced by the service.
- External Controller (`127.0.0.1` + generated `secret` + strict `external-controller-cors`) with a static web UI (`metacubexd`, installed from `compressed-dist.tgz` with `index.html` directly in the configured UI directory) and generated `runtime.config.yaml` are supported for single-user desktop use. `proxy-tray` may retrieve controller metadata (including `secret` for clipboard copy) via `GetControllerInfo` so the local user can open and authenticate in the web UI without UAC prompts.

## Hard constraints

- No Wintun, TUN, TAP or other virtual network adapters; no Fake-IP.
- Primary routing selection is by process (not global geosite lists); individual process rules may optionally narrow proxying to specific domains (matching resolved IPv4s while keeping all other traffic of that process DIRECT) and select a specific local loopback Mihomo SOCKS5 listener port.
- Do not disable Windows `Dnscache`, inject DLLs, hook APIs or develop a custom kernel driver.
- Target deployment is a single-user desktop PC. The named pipe grants SYSTEM, Administrators and Authenticated Users access so `proxy-tray` works without elevation. IPC clients must not be able to change `mihomo.exe_path`, `mihomo.config_path`, `mihomo.working_dir`, `external_controller`, `external_ui` or `pipe_name`. Providing `controller_secret` via `GetControllerInfo` for local web UI access is an explicit, approved design decision; browser-side risks are mitigated by binding only to loopback, requiring a random `secret`, and enforcing strict `external-controller-cors` (no `*`, `allow-private-network: false`).
- `StopPortable` is accepted only by a portable (`--console`) instance; service mode rejects it and must be managed through Windows service control. The elevated component CLI may stop a running portable instance only after verifying the pipe server PID and that its status reports portable mode.
- Privileged component operations are separated from IPC: `proxy-tray` launches `proxy-service.exe` with the `runas` verb and a `--status-file`, passing one of `--install-winpkfilter`, `--uninstall-winpkfilter`, `--install-mihomo`, `--install-ui`, `--update-app`. The CLI requires an elevated token, rejects combining component actions with service/`--console` modes, and publishes a validated JSON status file via an atomic replace.
- Component downloads are restricted to HTTPS URLs on trusted GitHub asset hosts (`github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`) with no credentials or custom port, follow at most 5 redirects that also pass the host check, and query only the fixed repositories `wiresock/ndisapi`, `MetaCubeX/mihomo`, `MetaCubeX/metacubexd`, and `Deritan/VPN_Service`. Downloads are capped (100 MiB for components, 5 MiB for subscriptions). Every downloaded component is verified by SHA-256 from release metadata/digest or the release `checksums.txt`/`SHA256SUMS.txt` before any installation action.
- Archive extraction is hardened against Zip/Tar Slip and unsafe entries: absolute paths, drive prefixes, backslashes, `.`/`..`, Windows reserved names, symlinks/hardlinks and other non-regular entry types are rejected; unpacked size is capped. Mihomo ZIP must contain exactly one regular `.exe`; metacubexd TAR.GZ must be flat or have a single root and contain root `index.html`. Staged binaries are version-checked before atomic replacement.
- Target deployment is a single-user desktop PC where the user may choose a custom installation directory on any drive (e.g. `D:\`, `G:\`). The Inno Setup installer sets restrictive permissions (`SYSTEM` and `Administrators` full control, `Users` read/execute) on `{app}` and `{app}\mihomo`, without modifying or rejecting parent directories on non-system drives. Elevated `--update-app` is explicitly approved to download `VpnProxy-Setup-x64.exe` from `Deritan/VPN_Service`, verify its SHA-256, stage it in a protected temporary directory, and launch it with `/SILENT /SUPPRESSMSGBOXES /NORESTART /DIR="<install_dir>" /RESTARTTRAY`.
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
