# AGENTS.md — VPN_Service (Windows 11 24H2 Per-Process Transparent Proxy)

## 1. Цель проекта
Прозрачный per-process маршрутизатор для **Windows 11 Pro 24H2 (build 26100+)** на базе подписанного драйвера **Windows Packet Filter (`ndisrd.sys` / NDISAPI)** и Sidecar-процесса **`mihomo.exe`** (без TUN).
Строгий Whitelist по процессам (`.exe` / путь / папка + наследование дочерних процессов): выбранные приложения целиком (DNS + TCP + UDP) идут в локальный SOCKS5 `mihomo.exe`, остальные (включая игры и сам `mihomo.exe`) идут напрямую по fast-path без вмешательства.

## 2. Жёсткие ограничения (НЕ НАРУШАТЬ)
- **БЕЗ Wintun / TUN / TAP** и любых виртуальных сетевых адаптеров.
- **БЕЗ Fake-IP** — все приложения и игры обязаны получать настоящие IPv4-адреса.
- **БЕЗ списков доменов** (`geosite` / domain rules) для выбора `PROXY` vs `DIRECT` — решение строго по процессу.
- **БЕЗ отключения `Dnscache`** (на Win 11 24H2 это полностью ломает сеть).
- **БЕЗ DLL Injection / API Hooking** (совместимость с игровыми античитами).
- **БЕЗ своего драйвера ядра** — только `ndisrd.sys` через крейт `ndisapi`.
- **Безопасность IPC:** Named Pipe открыт для `SYSTEM`, `Administrators` и `Authenticated Users`; клиент трея НЕ должен иметь возможности менять путь к `mihomo.exe` (защита от LPE).

## 3. Структура Workspace и текущий статус
- `crates/proxy-common` — `config.rs` (TOML), `ipc.rs` (Named Pipe протокол), `logging.rs` (`RingLogBuffer`).
- `crates/proxy-service` — Windows Service (`LocalSystem`) + `--console`, `mihomo.rs` (Job Object + валидация `config.yaml`), `process_table.rs`, `interceptor.rs`, `dns.rs`, `pipe_server.rs`, будущий `stack.rs`.
- `crates/proxy-tray` — лёгкий фоновый трей (`tray-icon` + `muda`, без GPU в фоне) + ленивое окно `eframe` через `proxy-tray --ui`.

**Статус:**
- **MVP-1** (каркас, IPC, Job Object для `mihomo.exe`, трей): готов.
- **MVP-2** (NDISAPI `SENT_TUNNEL | RECV_TUNNEL`, батчинг 128, async `port-resolver`, `process_table` с `PROCESS_QUERY_LIMITED_INFORMATION` и `CreationTime`, loop prevention для `mihomo.exe`, безопасный сброс адаптеров в `mode = 0`): готов.
- **MVP-3** (DNS-перехват, `TTL=1`, RAM-кэши, ETW Event ID 3006 + AutoDoH): в работе (разбит на MVP-3A и MVP-3B): готов.
- MVP-4A-1 (IpAddr keys + IPv6 drop) и MVP-4A-2a (socks5_connect + автономный smoltcp TcpStack в stack.rs): готовы. 
- MVP-4A-1 (IPv6 drop) и MVP-4A-2 (smoltcp TCP -> SOCKS5, проверено вживую на ndisrd.sys): готовы.
- В работе: MVP-4A-3 (UDP ASSOCIATE) и MVP-4B (UI в трее)

## 4. Критичные технические инварианты
- **Fast-path NDISAPI:** в выделенном OS-потоке перехвата запрещены `tokio::sync::Mutex`, синхронный `GetExtendedTcpTable`/`GetExtendedUdpTable` и ожидание ETW/сети.
- **Порядок проверок DNS:** проверка UDP/53 (`SEND` dst=53, `RECV` src=53) ДОЛЖНА выполняться ДО `is_bypass_ipv4` (LAN fast-path), чтобы перехватывать DNS на IP роутера (`192.168.x.1` / `10.x.x.1`). Loopback, multicast/mDNS (`5353`), broadcast и `mihomo.exe` (+ дети) всегда уходят в bypass.
- **DNS `TTL = 1` и EDNS0:** переписывать `TTL = 1` и в синтетических `PROXY`, и во входящих `RECV` `DIRECT` ответах (храня реальный TTL в двух изолированных RAM-кэшах). **СТРОГО не трогать записи `OPT` (Type 41 / EDNS0)**. После модификации пересчитывать IPv4/UDP checksum.
- **IPv6 для `PROXY`:** возвращать синтетический `NOERROR` (NODATA) для `AAAA` (Type 28), чистить `ipv6hint` / NODATA для `HTTPS` (Type 65), дропать сырой IPv6-трафик `PROXY`-процессов. `DIRECT` IPv6 не трогать.
- **ETW (`Microsoft-Windows-DNS-Client`, Event ID 3006):** перед `StartTraceW` и при shutdown всегда делать `ControlTraceW(..., STOP)` по имени сессии (защита от `ERROR_ALREADY_EXISTS`). PID инициатора брать из `EVENT_HEADER.ProcessId`. При промахе корреляции делать rate-limited `ControlTraceW(..., FLUSH)` не чаще раза в 10–15 мс. При DNS Coalescing (`DIRECT` + `PROXY` в одном окне) приоритет у `PROXY`.
- **`smoltcp` (MVP-4):** только `medium-ip` + `interface.set_any_ip(true)` (без `medium-ethernet` и без `socket-udp`). Учитывать TX Checksum Offload (отключить проверку входящих checksum в `ChecksumCapabilities`) и LSO (MTU 65535 или сегментация). На каждый новый TCP `SYN` создавать `tcp::Socket` и вызывать `listen((dst_ip, dst_port))` до `iface.poll()`.
- **SOCKS5 UDP ASSOCIATE (MVP-4):** если `mihomo.exe` возвращает `BND.ADDR = 0.0.0.0:port`, подменять адрес на `127.0.0.1`.

## 5. Правила работы агента (ОБЯЗАТЕЛЬНО)
- **НЕ сканируй `.cargo\registry`** сериями команд `Get-ChildItem` / `Select-String` — это забивает контекст и ведёт к зацикливанию. Если метод крейта не компилируется, ориентируйся по сообщению `cargo check` и читай максимум 1 конкретный файл при реальной необходимости.
- Не ломай и не переписывай без причины рабочий код прошлых MVP.
- После каждого подэтапа обязательно прогоняй `cargo check --workspace` и `cargo test --workspace` и давай краткий отчёт по изменённым файлам и тестам.
