//! MVP-3: DNS-подсистема.
//!
//! Содержит:
//! * ETW-коррелятор (`Microsoft-Windows-DNS-Client`, Event ID 3006) с управлением
//!   сессией через `ControlTraceW` (STOP перед стартом/при остановке, FLUSH по имени);
//! * разбор/сборку DNS-пакетов через `hickory-proto` (EDNS0 до 1232 байт, TTL=1,
//!   NODATA для AAAA/HTTPS у PROXY-процессов);
//! * побайтовый патч TTL=1 для входящих ответов DIRECT с пересчётом контрольных сумм;
//! * сборку синтетического Ethernet/IPv4/UDP ответа с корректным swap MAC/IP/портов;
//! * изолированные RAM-кэши PROXY и DIRECT (с original TTL);
//! * DNS-over-TCP через SOCKS5 CONNECT (2-байтовый length prefix);
//! * детектор AutoDoH в реестре Windows 11 для активных адаптеров.

use anyhow::{Context, Result, anyhow, bail};
use arc_swap::ArcSwap;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, RData, RecordType};
use proxy_common::config::RuleAction;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_QWORD, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};
use windows::core::{PCWSTR, PWSTR};

/// Имя ETW-сессии (используется для STOP/FLUSH через `ControlTraceW` по имени).
pub const ETW_SESSION_NAME: &str = "VpnProxyRouterDnsEtw";
#[cfg(any())]
mod etw {
    use super::*;
    use crate::AppState;
    use ferrisetw::EventRecord;
    use ferrisetw::native::TraceHandle;
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::{TraceProperties, TraceTrait, UserTrace};
    use proxy_common::logging::{LogCategory, LogLevel};
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread::JoinHandle;
    use windows::Win32::Foundation::{ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR};
    use windows::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
        EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
    };

    /// Event ID 3006 провайдера `Microsoft-Windows-DNS-Client` («DNS query is called»).
    const DNS_CLIENT_QUERY_EVENT_ID: u16 = 3006;
    /// GUID провайдера `Microsoft-Windows-DNS-Client`.
    const DNS_CLIENT_PROVIDER_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

    /// Минимальный интервал между принудительными FLUSH ETW-сессии (батчинг 10–15 мс).
    const ETW_FLUSH_MIN_INTERVAL: Duration = Duration::from_millis(12);
    /// Сколько живёт событие ETW в таблице корреляции.
    const ETW_EVENT_RETENTION: Duration = Duration::from_millis(2000);

    // ---------------------------------------------------------------------------
    // ETW: ControlTraceW по имени сессии
    // ---------------------------------------------------------------------------

    /// Вызывает `ControlTraceW` по имени сессии (CONTROLTRACE_HANDLE = 0).
    /// Буфер выровнен под `EVENT_TRACE_PROPERTIES` и содержит имя сессии после структуры.
    pub fn control_trace_by_name(name: &str, control: EVENT_TRACE_CONTROL) -> WIN32_ERROR {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let name_bytes = wide.len() * 2;
        let header_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let total = header_size + name_bytes;
        // Выравнивание 8 байт, чтобы приведение к *mut EVENT_TRACE_PROPERTIES было корректным.
        let mut storage = vec![0u64; total.div_ceil(8)];

        unsafe {
            let props = storage.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*props).Wnode.BufferSize = total as u32;
            (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*props).LoggerNameOffset = header_size as u32;
            (*props).LogFileNameOffset = 0;

            let name_dst = (storage.as_mut_ptr() as *mut u8).add(header_size) as *mut u16;
            std::ptr::copy_nonoverlapping(wide.as_ptr(), name_dst, wide.len());

            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                PCWSTR(wide.as_ptr()),
                props,
                control,
            )
        }
    }

    /// Останавливает ETW-сессию по имени; отсутствие сессии (`ERROR_WMI_INSTANCE_NOT_FOUND`)
    /// не считается ошибкой.
    pub fn stop_etw_session(name: &str) -> WIN32_ERROR {
        let res = control_trace_by_name(name, EVENT_TRACE_CONTROL_STOP);
        if res != ERROR_SUCCESS && res != ERROR_WMI_INSTANCE_NOT_FOUND {
            tracing::warn!(
                code = res.0,
                session = name,
                "ControlTraceW(STOP) вернул ошибку"
            );
        }
        res
    }

    // ---------------------------------------------------------------------------
    // ETW-коррелятор
    // ---------------------------------------------------------------------------

    #[derive(Debug, Clone)]
    pub struct EtwDnsEvent {
        pub domain: String,
        pub qtype: Option<u16>,
        pub pid: u32,
        pub at: Instant,
    }

    /// Таблица корреляции «нормализованное доменное имя -> недавние события 3006».
    pub struct EtwDnsCorrelator {
        events: Mutex<HashMap<String, VecDeque<EtwDnsEvent>>>,
        last_flush: Mutex<Option<Instant>>,
    }

    impl Default for EtwDnsCorrelator {
        fn default() -> Self {
            Self::new()
        }
    }

    impl EtwDnsCorrelator {
        pub fn new() -> Self {
            Self {
                events: Mutex::new(HashMap::new()),
                last_flush: Mutex::new(None),
            }
        }

        /// Регистрирует событие 3006. `pid` — инициатор запроса из `EVENT_HEADER.ProcessId`.
        pub fn record(&self, raw_name: &str, qtype: Option<u16>, pid: u32) {
            let domain = normalize_dns_name(raw_name);
            if domain.is_empty() || pid == 0 {
                return;
            }
            let now = Instant::now();
            if let Ok(mut map) = self.events.lock() {
                if map.len() > 4096 {
                    map.retain(|_, dq| {
                        dq.iter()
                            .any(|e| now.saturating_duration_since(e.at) <= ETW_EVENT_RETENTION)
                    });
                    if map.len() > 4096 {
                        map.clear();
                    }
                }
                let dq = map.entry(domain.clone()).or_default();
                dq.retain(|e| now.saturating_duration_since(e.at) <= ETW_EVENT_RETENTION);
                dq.push_back(EtwDnsEvent {
                    domain,
                    qtype,
                    pid,
                    at: now,
                });
                while dq.len() > 32 {
                    dq.pop_front();
                }
            }
        }

        /// Возвращает события для `domain` (с учётом `qtype`, если он известен) не старше `window`.
        pub fn matching(&self, domain: &str, qtype: u16, window: Duration) -> Vec<EtwDnsEvent> {
            let now = Instant::now();
            let Ok(mut map) = self.events.lock() else {
                return Vec::new();
            };
            let Some(dq) = map.get_mut(domain) else {
                return Vec::new();
            };
            dq.retain(|e| now.saturating_duration_since(e.at) <= ETW_EVENT_RETENTION);
            dq.iter()
                .filter(|e| {
                    now.saturating_duration_since(e.at) <= window
                        && (e.qtype.is_none() || e.qtype == Some(qtype))
                })
                .cloned()
                .collect()
        }

        /// Принудительный FLUSH ETW-сессии не чаще раза в 12 мс. Возвращает `true`, если FLUSH был вызван.
        pub fn flush_rate_limited(&self) -> bool {
            let now = Instant::now();
            let Ok(mut last) = self.last_flush.lock() else {
                return false;
            };
            let should_flush = last
                .map(|t| now.saturating_duration_since(t) >= ETW_FLUSH_MIN_INTERVAL)
                .unwrap_or(true);
            if !should_flush {
                return false;
            }
            *last = Some(now);
            drop(last);
            let _ = control_trace_by_name(ETW_SESSION_NAME, EVENT_TRACE_CONTROL_FLUSH);
            true
        }

        pub fn clear(&self) {
            if let Ok(mut map) = self.events.lock() {
                map.clear();
            }
        }
    }

    // ---------------------------------------------------------------------------
    // ETW-контроллер (жизненный цикл сессии)
    // ---------------------------------------------------------------------------

    /// Управляет временем жизни ETW-сессии и потока `ProcessTrace`.
    pub struct DnsEtwController {
        correlator: Arc<EtwDnsCorrelator>,
        thread: Mutex<Option<JoinHandle<()>>>,
        stopped: AtomicBool,
    }

    impl DnsEtwController {
        /// Синхронно запускает ETW-сессию. Перед `StartTraceW` всегда делает STOP по имени
        /// (игнорируя «не найдено»), при ошибке делает ещё одну попытку после STOP —
        /// это исключает конфликт `ERROR_ALREADY_EXISTS` (183).
        pub fn start(state: Arc<AppState>) -> Result<Arc<Self>> {
            let correlator = Arc::clone(&state.dns_correlator);

            let pre_stop = control_trace_by_name(ETW_SESSION_NAME, EVENT_TRACE_CONTROL_STOP);
            if pre_stop != ERROR_SUCCESS && pre_stop != ERROR_WMI_INSTANCE_NOT_FOUND {
                state.log(
                    LogLevel::Debug,
                    LogCategory::Dns,
                    None,
                    None,
                    None,
                    format!("ETW STOP перед стартом вернул код {}", pre_stop.0),
                );
            }

            let (tx, rx) = crossbeam_channel::bounded::<std::result::Result<(), String>>(1);
            let cb_correlator = Arc::clone(&correlator);
            let thread = std::thread::Builder::new()
                .name("dns-etw".into())
                .spawn(move || {
                    let started = start_user_trace(Arc::clone(&cb_correlator)).or_else(|first| {
                        // Возможный остаток прошлой сессии (в т.ч. ERROR_ALREADY_EXISTS 183):
                        // останавливаем по имени и пробуем ещё раз.
                        let _ = control_trace_by_name(ETW_SESSION_NAME, EVENT_TRACE_CONTROL_STOP);
                        start_user_trace(Arc::clone(&cb_correlator))
                            .map_err(|second| format!("{first}; после STOP: {second}"))
                    });

                    match started {
                        Ok((trace, handle)) => {
                            let _ = tx.send(Ok(()));
                            let res = <UserTrace as TraceTrait>::process_from_handle(handle);
                            if let Err(e) = res {
                                tracing::debug!(?e, "ETW DNS ProcessTrace завершился");
                            }
                            drop(trace);
                            tracing::debug!("ETW-сессия {} остановлена", ETW_SESSION_NAME);
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e));
                        }
                    }
                })
                .context("Не удалось создать поток dns-etw")?;

            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Ok(())) => {
                    state.log(
                        LogLevel::Info,
                        LogCategory::Dns,
                        None,
                        None,
                        None,
                        format!("ETW-сессия DNS-Client ({ETW_SESSION_NAME}) запущена"),
                    );
                    Ok(Arc::new(Self {
                        correlator,
                        thread: Mutex::new(Some(thread)),
                        stopped: AtomicBool::new(false),
                    }))
                }
                Ok(Err(e)) => {
                    let _ = thread.join();
                    bail!("Не удалось запустить ETW-сессию DNS-Client: {e}");
                }
                Err(_) => {
                    let _ = control_trace_by_name(ETW_SESSION_NAME, EVENT_TRACE_CONTROL_STOP);
                    let _ = thread.join();
                    bail!("Таймаут запуска ETW-сессии DNS-Client");
                }
            }
        }

        /// Останавливает ETW-сессию по имени, дожидается потока `ProcessTrace`,
        /// затем ещё раз вызывает STOP по имени (игнорируя «не найдено»).
        pub fn stop(&self) {
            if self.stopped.swap(true, Ordering::SeqCst) {
                return;
            }
            let _ = control_trace_by_name(ETW_SESSION_NAME, EVENT_TRACE_CONTROL_STOP);
            if let Ok(mut g) = self.thread.lock()
                && let Some(h) = g.take()
            {
                let _ = h.join();
            }
            let _ = stop_etw_session(ETW_SESSION_NAME);
            self.correlator.clear();
        }
    }

    impl Drop for DnsEtwController {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn start_user_trace(
        correlator: Arc<EtwDnsCorrelator>,
    ) -> std::result::Result<(UserTrace, TraceHandle), String> {
        let callback_correlator = Arc::clone(&correlator);
        let provider = Provider::by_guid(DNS_CLIENT_PROVIDER_GUID)
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    if record.event_id() != DNS_CLIENT_QUERY_EVENT_ID {
                        return;
                    }
                    let Ok(schema) = schema_locator.event_schema(record) else {
                        return;
                    };
                    let parser = Parser::create(record, &schema);
                    let Ok(query_name) = parser.try_parse::<String>("QueryName") else {
                        return;
                    };
                    // QueryType в манифесте может быть UInt16 или UInt32 — пробуем оба варианта.
                    let qtype = parser.try_parse::<u16>("QueryType").ok().or_else(|| {
                        parser
                            .try_parse::<u32>("QueryType")
                            .ok()
                            .and_then(|v| u16::try_from(v).ok())
                    });
                    // Реальный PID инициатора запроса — EVENT_HEADER.ProcessId (dnsapi.dll работает в контексте приложения).
                    callback_correlator.record(&query_name, qtype, record.process_id());
                },
            )
            .build();

        let props = TraceProperties {
            buffer_size: 64,
            ..Default::default()
        };

        UserTrace::new()
            .named(ETW_SESSION_NAME.to_string())
            .set_trace_properties(props)
            .enable(provider)
            .start()
            .map_err(|e| format!("{e:?}"))
    }

    // ---------------------------------------------------------------------------
}

pub const MIN_EDNS_PAYLOAD: u16 = 512;
pub const MAX_EDNS_PAYLOAD: u16 = 1232;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

pub fn normalize_dns_name(raw: &str) -> String {
    raw.trim()
        .trim_matches('\0')
        .trim_end_matches('.')
        .trim()
        .to_ascii_lowercase()
}

// DNS-пакеты: разбор запроса и сборка ответов (hickory-proto)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DnsQueryInfo {
    pub id: u16,
    pub op_code: OpCode,
    pub recursion_desired: bool,
    pub checking_disabled: bool,
    pub domain: String,
    pub qtype: RecordType,
    pub qtype_u16: u16,
    pub qtype_name: String,
    pub qclass: DNSClass,
    pub qclass_u16: u16,
    pub query: Query,
    pub has_edns: bool,
    pub edns_payload: u16,
    pub dnssec_ok: bool,
}

impl DnsQueryInfo {
    pub fn cache_key(&self) -> CacheKey {
        CacheKey {
            domain: self.domain.clone(),
            qtype: self.qtype_u16,
            qclass: self.qclass_u16,
        }
    }
}

/// Разбирает DNS-запрос (только сообщения типа Query с хотя бы одним вопросом).
pub fn parse_query(bytes: &[u8]) -> Option<DnsQueryInfo> {
    let msg = Message::from_vec(bytes).ok()?;
    if msg.metadata.message_type != MessageType::Query {
        return None;
    }
    let query = msg.queries.first()?.clone();
    let domain = normalize_dns_name(&query.name().to_string());
    if domain.is_empty() {
        return None;
    }
    let qtype = query.query_type();
    let qclass = query.query_class();
    let (has_edns, edns_payload, dnssec_ok) = match &msg.edns {
        Some(edns) => (true, edns.max_payload(), edns.flags().dnssec_ok),
        None => (false, MIN_EDNS_PAYLOAD, false),
    };

    Some(DnsQueryInfo {
        id: msg.metadata.id,
        op_code: msg.metadata.op_code,
        recursion_desired: msg.metadata.recursion_desired,
        checking_disabled: msg.metadata.checking_disabled,
        domain,
        qtype,
        qtype_u16: u16::from(qtype),
        qtype_name: qtype.to_string(),
        qclass,
        qclass_u16: u16::from(qclass),
        query,
        has_edns,
        edns_payload,
        dnssec_ok,
    })
}

/// Строит запрос к вышестоящему DNS (для передачи по TCP через SOCKS5):
/// гарантирует EDNS0 с payload 1232, чтобы получить полный ответ без TC=1.
pub fn build_upstream_query(original_query: &[u8]) -> Result<Vec<u8>> {
    let mut msg = Message::from_vec(original_query).context("Разбор исходного DNS-запроса")?;
    if msg.metadata.message_type != MessageType::Query || msg.queries.is_empty() {
        bail!("Не является DNS-запросом");
    }
    let mut edns = msg.edns.take().unwrap_or_default();
    edns.set_version(0);
    edns.set_max_payload(MAX_EDNS_PAYLOAD);
    msg.set_edns(edns);
    msg.to_vec().context("Сериализация DNS-запроса к upstream")
}

/// Сериализует ответ: подставляет ID/флаги запроса, вопрос, TTL=1 всем не-OPT записям,
/// согласует EDNS0 (payload до 1232), при превышении лимита ставит TC=1 и очищает секции.
fn finalize_response(info: &DnsQueryInfo, mut resp: Message) -> Result<Vec<u8>> {
    resp.metadata.id = info.id;
    resp.metadata.message_type = MessageType::Response;
    resp.metadata.op_code = info.op_code;
    resp.metadata.recursion_desired = info.recursion_desired;
    resp.metadata.checking_disabled = info.checking_disabled;
    resp.queries = vec![info.query.clone()];

    // OPT-запись хранится отдельно (resp.edns) и здесь не затрагивается.
    for rec in resp
        .answers
        .iter_mut()
        .chain(resp.authorities.iter_mut())
        .chain(resp.additionals.iter_mut())
    {
        rec.ttl = 1;
    }

    let max_payload = if info.has_edns {
        info.edns_payload.clamp(MIN_EDNS_PAYLOAD, MAX_EDNS_PAYLOAD)
    } else {
        MIN_EDNS_PAYLOAD
    };

    if info.has_edns {
        let mut edns = resp.edns.take().unwrap_or_default();
        edns.set_version(0);
        edns.set_max_payload(max_payload);
        if !info.dnssec_ok {
            edns.set_dnssec_ok(false);
        }
        resp.set_edns(edns);
    } else {
        resp.edns = None;
    }

    let mut bytes = resp.to_vec().context("Сериализация DNS-ответа")?;
    if bytes.len() > max_payload as usize {
        resp.metadata.truncation = true;
        resp.answers.clear();
        resp.authorities.clear();
        resp.additionals.clear();
        bytes = resp
            .to_vec()
            .context("Сериализация усечённого DNS-ответа")?;
    }
    Ok(bytes)
}

/// Синтетический ответ с кодом `rcode` и пустыми секциями (NOERROR NODATA / SERVFAIL).
pub fn build_empty_response(info: &DnsQueryInfo, rcode: ResponseCode) -> Result<Vec<u8>> {
    let mut msg = Message::response(info.id, info.op_code);
    msg.metadata.response_code = rcode;
    msg.metadata.recursion_desired = info.recursion_desired;
    msg.metadata.recursion_available = true;
    msg.metadata.checking_disabled = info.checking_disabled;
    if info.has_edns {
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(info.edns_payload.clamp(MIN_EDNS_PAYLOAD, MAX_EDNS_PAYLOAD));
        edns.set_dnssec_ok(info.dnssec_ok);
        msg.set_edns(edns);
    }
    finalize_response(info, msg)
}

/// Строит клиентский ответ из сообщения upstream-сервера (TTL=1 на проводе).
pub fn build_response_from_upstream(info: &DnsQueryInfo, upstream: &Message) -> Result<Vec<u8>> {
    let mut resp = upstream.clone();
    resp.metadata.response_code = upstream.metadata.response_code;
    // Расширенный rcode (если есть) уже в resp.edns.
    finalize_response(info, resp)
}

/// Строит клиентский ответ из записи RAM-кэша (исходные TTL сохранены внутри, на провод — TTL=1).
pub fn build_response_from_cache(info: &DnsQueryInfo, cached: &Message) -> Result<Vec<u8>> {
    finalize_response(info, cached.clone())
}

/// Извлекает IP-адреса из A/AAAA-ответов для лога.
pub fn extract_answer_ips(msg: &Message) -> Vec<String> {
    msg.answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(a.0.to_string()),
            RData::AAAA(a) => Some(a.0.to_string()),
            _ => None,
        })
        .collect()
}

fn min_cache_ttl(msg: &Message) -> Option<u32> {
    msg.answers
        .iter()
        .chain(msg.authorities.iter())
        .chain(msg.additionals.iter())
        .map(|r| r.ttl)
        .min()
}

/// Lock-free reader snapshot of IPv4-to-query-domain associations.
/// `insert_from_message` must be called by a single DNS worker.
pub struct DomainIpCache {
    snapshot: ArcSwap<HashMap<Ipv4Addr, Vec<(String, Instant)>>>,
    max_entries: usize,
}

impl DomainIpCache {
    /// Limits the total number of IPv4/domain associations (minimum one).
    pub fn new(max_entries: usize) -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// Call with the original response, before its TTLs are rewritten.
    pub fn insert_from_message(&self, domain: &str, message: &Message, now: Instant) {
        if message.metadata.message_type != MessageType::Response
            || message.metadata.response_code != ResponseCode::NoError
            || message.metadata.truncation
        {
            return;
        }
        let Some(domain) = proxy_common::rules::normalize_domain_pattern(domain) else {
            return;
        };
        if domain.starts_with("*.") {
            return;
        }
        let mut map = (**self.snapshot.load()).clone();
        map.retain(|_, entries| {
            entries.retain(|(_, expiry)| *expiry > now);
            !entries.is_empty()
        });
        let mut count: usize = map.values().map(Vec::len).sum();
        for record in &message.answers {
            let RData::A(address) = &record.data else {
                continue;
            };
            let Some(expiry) = now.checked_add(Duration::from_secs(u64::from(record.ttl.max(600))))
            else {
                continue;
            };
            if let Some(entry) = map
                .get_mut(&address.0)
                .and_then(|entries| entries.iter_mut().find(|(name, _)| *name == domain))
            {
                entry.1 = entry.1.max(expiry);
                continue;
            }
            if count == self.max_entries {
                let oldest = map
                    .iter()
                    .flat_map(|(ip, entries)| {
                        entries
                            .iter()
                            .enumerate()
                            .map(move |(index, (_, expiry))| (*ip, index, *expiry))
                    })
                    .min_by_key(|(_, _, expiry)| *expiry);
                if let Some((ip, index, _)) = oldest {
                    let entries = map.get_mut(&ip).unwrap();
                    entries.swap_remove(index);
                    if entries.is_empty() {
                        map.remove(&ip);
                    }
                    count -= 1;
                }
            }
            map.entry(address.0)
                .or_default()
                .push((domain.clone(), expiry));
            count += 1;
        }
        self.snapshot.store(Arc::new(map));
    }

    /// Matches live associations without locking or modifying the snapshot.
    pub fn matches(&self, ip: Ipv4Addr, patterns: &[String], now: Instant) -> bool {
        self.snapshot.load().get(&ip).is_some_and(|entries| {
            entries.iter().any(|(domain, expiry)| {
                *expiry > now
                    && patterns
                        .iter()
                        .any(|pattern| proxy_common::rules::domain_matches(pattern, domain))
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Изолированные RAM-кэши PROXY / DIRECT
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub domain: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl CacheKey {
    pub fn from_message(msg: &Message) -> Option<Self> {
        let q = msg.queries.first()?;
        let domain = normalize_dns_name(&q.name().to_string());
        if domain.is_empty() {
            return None;
        }
        Some(Self {
            domain,
            qtype: u16::from(q.query_type()),
            qclass: u16::from(q.query_class()),
        })
    }
}

struct CacheEntry {
    message: Message,
    inserted_at: Instant,
    expires_at: Instant,
}

struct CacheSide {
    map: Mutex<HashMap<(Option<u16>, CacheKey), CacheEntry>>,
}

impl CacheSide {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

/// Два независимых кэша: ответы, полученные через PROXY, никогда не попадают в DIRECT и наоборот.
pub struct DnsCache {
    proxy: CacheSide,
    direct: CacheSide,
    max_entries: AtomicUsize,
}

impl DnsCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            proxy: CacheSide::new(),
            direct: CacheSide::new(),
            max_entries: AtomicUsize::new(max_entries.max(1)),
        }
    }

    pub fn set_max_entries(&self, max_entries: usize) {
        self.max_entries
            .store(max_entries.max(1), Ordering::Relaxed);
    }

    fn side(&self, action: RuleAction) -> &CacheSide {
        match action {
            RuleAction::Proxy => &self.proxy,
            RuleAction::Direct => &self.direct,
        }
    }

    /// Возвращает копию сообщения с TTL, уменьшенными на прошедшее время (не менее 1).
    pub fn get(&self, action: RuleAction, key: &CacheKey, now: Instant) -> Option<Message> {
        self.get_from_side(self.side(action), None, key, now)
    }

    /// Looks up a PROXY response for the actual SOCKS listener port.
    pub fn get_proxy(&self, port: u16, key: &CacheKey, now: Instant) -> Option<Message> {
        self.get_from_side(&self.proxy, Some(port), key, now)
    }

    fn get_from_side(
        &self,
        side: &CacheSide,
        port: Option<u16>,
        key: &CacheKey,
        now: Instant,
    ) -> Option<Message> {
        let mut map = side.map.lock().ok()?;
        let key = (port, key.clone());
        let expired = match map.get(&key) {
            Some(entry) => entry.expires_at <= now,
            None => return None,
        };
        if expired {
            map.remove(&key);
            return None;
        }
        let entry = map.get(&key)?;
        let elapsed = now
            .saturating_duration_since(entry.inserted_at)
            .as_secs()
            .min(u32::MAX as u64) as u32;
        let mut msg = entry.message.clone();
        for rec in msg
            .answers
            .iter_mut()
            .chain(msg.authorities.iter_mut())
            .chain(msg.additionals.iter_mut())
        {
            rec.ttl = rec.ttl.saturating_sub(elapsed).max(1);
        }
        Some(msg)
    }

    /// Кладёт ответ в кэш выбранной стороны с original TTL (срок жизни = минимальный TTL записей).
    pub fn insert(&self, action: RuleAction, key: CacheKey, message: Message, now: Instant) {
        self.insert_into_side(self.side(action), None, key, message, now);
    }

    /// Caches a PROXY response for the actual SOCKS listener port.
    pub fn insert_proxy(&self, port: u16, key: CacheKey, message: Message, now: Instant) {
        self.insert_into_side(&self.proxy, Some(port), key, message, now);
    }

    fn insert_into_side(
        &self,
        side: &CacheSide,
        port: Option<u16>,
        key: CacheKey,
        message: Message,
        now: Instant,
    ) {
        // Ошибочные ответы не кэшируем.
        match message.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => {}
            _ => return,
        }
        let ttl = min_cache_ttl(&message).unwrap_or(30).min(3600);
        if ttl == 0 {
            return;
        }
        let expires_at = now + Duration::from_secs(ttl as u64);
        let max_entries = self.max_entries.load(Ordering::Relaxed).max(1);

        let Ok(mut map) = side.map.lock() else {
            return;
        };
        let key = (port, key);
        map.retain(|_, e| e.expires_at > now);
        if map.len() >= max_entries && !map.contains_key(&key) {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, e)| e.expires_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            key,
            CacheEntry {
                message,
                inserted_at: now,
                expires_at,
            },
        );
    }

    /// Сбрасывает оба кэша (например, при выключении прокси).
    pub fn clear(&self) {
        if let Ok(mut m) = self.proxy.map.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.direct.map.lock() {
            m.clear();
        }
    }

    #[cfg(test)]
    pub fn len(&self, action: RuleAction) -> usize {
        self.side(action).map.lock().map(|m| m.len()).unwrap_or(0)
    }
}

// ---------------------------------------------------------------------------
// Ethernet / IPv4 / UDP / DNS: разбор кадра, TTL-патч, сборка ответа
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UdpDnsFrameLayout {
    pub eth_header_len: usize,
    pub ip_offset: usize,
    pub ip_header_len: usize,
    pub udp_offset: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_ident: u16,
}

impl UdpDnsFrameLayout {
    pub fn payload_range(&self) -> std::ops::Range<usize> {
        self.payload_offset..(self.payload_offset + self.payload_len)
    }

    pub fn payload<'a>(&self, frame: &'a [u8]) -> Option<&'a [u8]> {
        frame.get(self.payload_range())
    }
}

/// Разбирает Ethernet II (при необходимости с одним VLAN-тегом 802.1Q) + IPv4 + UDP.
pub fn parse_udp_dns_frame(frame: &[u8]) -> Option<UdpDnsFrameLayout> {
    if frame.len() < 14 {
        return None;
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    src_mac.copy_from_slice(&frame[6..12]);
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut ip_offset = 14usize;
    if ethertype == 0x8100 {
        if frame.len() < 18 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        ip_offset = 18;
    }
    if ethertype != 0x0800 || frame.len() < ip_offset + 20 {
        return None;
    }

    let ver_ihl = frame[ip_offset];
    if ver_ihl >> 4 != 4 {
        return None;
    }
    let ip_header_len = ((ver_ihl & 0x0f) as usize) * 4;
    if ip_header_len < 20 || frame.len() < ip_offset + ip_header_len {
        return None;
    }
    let total_len = u16::from_be_bytes([frame[ip_offset + 2], frame[ip_offset + 3]]) as usize;
    if total_len < ip_header_len + 8 {
        return None;
    }
    if frame[ip_offset + 9] != 17 {
        return None;
    }
    let flags_frag = u16::from_be_bytes([frame[ip_offset + 6], frame[ip_offset + 7]]);
    if flags_frag & 0x3fff != 0 {
        // Фрагментированные UDP-датаграммы не обрабатываем.
        return None;
    }
    let ip_ident = u16::from_be_bytes([frame[ip_offset + 4], frame[ip_offset + 5]]);
    let src_ip = Ipv4Addr::new(
        frame[ip_offset + 12],
        frame[ip_offset + 13],
        frame[ip_offset + 14],
        frame[ip_offset + 15],
    );
    let dst_ip = Ipv4Addr::new(
        frame[ip_offset + 16],
        frame[ip_offset + 17],
        frame[ip_offset + 18],
        frame[ip_offset + 19],
    );

    let udp_offset = ip_offset + ip_header_len;
    if frame.len() < udp_offset + 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([frame[udp_offset], frame[udp_offset + 1]]);
    let dst_port = u16::from_be_bytes([frame[udp_offset + 2], frame[udp_offset + 3]]);
    let udp_len = u16::from_be_bytes([frame[udp_offset + 4], frame[udp_offset + 5]]) as usize;
    if udp_len < 8 {
        return None;
    }

    let payload_offset = udp_offset + 8;
    let ip_end = ip_offset + total_len;
    let udp_end = udp_offset + udp_len;
    let payload_end = ip_end.min(udp_end).min(frame.len());
    if payload_end < payload_offset {
        return None;
    }
    let payload_len = payload_end - payload_offset;

    Some(UdpDnsFrameLayout {
        eth_header_len: ip_offset,
        ip_offset,
        ip_header_len,
        udp_offset,
        payload_offset,
        payload_len,
        src_mac,
        dst_mac,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        ip_ident,
    })
}

fn skip_dns_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let len = *msg.get(off)?;
        if len == 0 {
            return Some(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            return if off + 1 < msg.len() {
                Some(off + 2)
            } else {
                None
            };
        }
        if len & 0xc0 != 0 {
            return None;
        }
        off += 1 + len as usize;
        if off > msg.len() {
            return None;
        }
    }
}

/// Побайтово выставляет TTL=1 всем RR, кроме OPT (Type 41 / EDNS0) и TSIG (Type 250).
/// Возвращает число изменённых записей; при некорректном пакете не меняет данные.
pub fn patch_dns_ttl_to_one(dns: &mut [u8]) -> Result<usize, &'static str> {
    if dns.len() < 12 {
        return Err("DNS-пакет короче заголовка");
    }
    let qd = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let an = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    let ns = u16::from_be_bytes([dns[8], dns[9]]) as usize;
    let ar = u16::from_be_bytes([dns[10], dns[11]]) as usize;

    let mut off = 12usize;
    for _ in 0..qd {
        off = skip_dns_name(dns, off).ok_or("Повреждённое имя вопроса")?;
        off = off.checked_add(4).ok_or("Переполнение смещения")?;
        if off > dns.len() {
            return Err("Усечённый вопрос");
        }
    }

    let mut ttl_offsets = Vec::with_capacity(an + ns + ar);
    for count in [an, ns, ar] {
        for _ in 0..count {
            off = skip_dns_name(dns, off).ok_or("Повреждённое имя RR")?;
            if off + 10 > dns.len() {
                return Err("Усечённый заголовок RR");
            }
            let rr_type = u16::from_be_bytes([dns[off], dns[off + 1]]);
            let rdlen = u16::from_be_bytes([dns[off + 8], dns[off + 9]]) as usize;
            // Type 41 = OPT (EDNS0): TTL-поле содержит extended RCODE/version/flags — не трогаем.
            // Type 250 = TSIG: изменение TTL ломает подпись.
            if rr_type != 41 && rr_type != 250 {
                ttl_offsets.push(off + 4);
            }
            off = off
                .checked_add(10)
                .and_then(|v| v.checked_add(rdlen))
                .ok_or("Переполнение смещения RR")?;
            if off > dns.len() {
                return Err("Усечённые данные RR");
            }
        }
    }

    // Применяем изменения только после успешной валидации всего сообщения.
    Ok(()).map(|_: ()| {
        for &pos in &ttl_offsets {
            dns[pos..pos + 4].copy_from_slice(&[0, 0, 0, 1]);
        }
        ttl_offsets.len()
    })
}

fn ones_complement_sum(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u16::from_be_bytes([c[0], c[1]]) as u32;
        acc = (acc & 0xffff) + (acc >> 16);
    }
    if let Some(&last) = chunks.remainder().first() {
        acc += (last as u32) << 8;
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc
}

fn checksum_fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn write_ipv4_header_checksum(frame: &mut [u8], layout: &UdpDnsFrameLayout) {
    let ip = layout.ip_offset;
    frame[ip + 10] = 0;
    frame[ip + 11] = 0;
    let sum = ones_complement_sum(&frame[ip..ip + layout.ip_header_len], 0);
    let csum = checksum_fold(sum);
    frame[ip + 10..ip + 12].copy_from_slice(&csum.to_be_bytes());
}

fn write_udp_checksum(frame: &mut [u8], layout: &UdpDnsFrameLayout) -> bool {
    let udp = layout.udp_offset;
    let udp_len = u16::from_be_bytes([frame[udp + 4], frame[udp + 5]]) as usize;
    let udp_end = udp + udp_len;
    if udp_len < 8 || udp_end > frame.len() {
        return false;
    }
    frame[udp + 6] = 0;
    frame[udp + 7] = 0;

    // Псевдозаголовок IPv4: src(4) + dst(4) + zero(1) + proto(1) + udp_len(2)
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&layout.src_ip.octets());
    pseudo[4..8].copy_from_slice(&layout.dst_ip.octets());
    pseudo[8] = 0;
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());

    let mut sum = ones_complement_sum(&pseudo, 0);
    sum = ones_complement_sum(&frame[udp..udp_end], sum);
    let mut csum = checksum_fold(sum);
    if csum == 0 {
        csum = 0xffff;
    }
    frame[udp + 6..udp + 8].copy_from_slice(&csum.to_be_bytes());
    true
}

/// Пересчитывает контрольные суммы IPv4-заголовка и UDP после модификации DNS-payload.
pub fn recalc_ipv4_udp_checksums(frame: &mut [u8]) -> bool {
    let Some(layout) = parse_udp_dns_frame(frame) else {
        return false;
    };
    write_ipv4_header_checksum(frame, &layout);
    write_udp_checksum(frame, &layout)
}

/// Патч TTL=1 на входящем DNS-ответе (DIRECT): правит DNS-payload на месте,
/// затем пересчитывает контрольные суммы UDP и IPv4.
pub fn patch_ttl_to_one_and_recalc(frame: &mut [u8]) -> bool {
    let Some(layout) = parse_udp_dns_frame(frame) else {
        return false;
    };
    let range = layout.payload_range();
    if range.end > frame.len() {
        return false;
    }
    if patch_dns_ttl_to_one(&mut frame[range]).is_err() {
        return false;
    }
    write_ipv4_header_checksum(frame, &layout);
    write_udp_checksum(frame, &layout)
}

/// Собирает синтетический ответный Ethernet-кадр на основе кадра запроса:
/// MAC/IP/порты меняются местами (src<->dst), IPv4 TTL=64, контрольные суммы считаются заново.
pub fn build_dns_response_frame(query_frame: &[u8], dns_response: &[u8]) -> Result<Vec<u8>> {
    let layout = parse_udp_dns_frame(query_frame)
        .ok_or_else(|| anyhow!("Не удалось разобрать Ethernet/IPv4/UDP кадр запроса"))?;
    let udp_len = 8usize
        .checked_add(dns_response.len())
        .ok_or_else(|| anyhow!("Слишком большой DNS-ответ"))?;
    let ip_total_len = 20usize
        .checked_add(udp_len)
        .ok_or_else(|| anyhow!("Слишком большой IP-пакет"))?;
    if ip_total_len > 1500 {
        bail!("Синтетический DNS-ответ превышает MTU 1500 ({ip_total_len} байт)");
    }
    if dns_response.is_empty() {
        bail!("Пустой DNS-ответ");
    }

    let mut frame = Vec::with_capacity(14 + ip_total_len);
    // Ethernet II: dst = MAC отправителя запроса, src = MAC получателя запроса (шлюза/DNS-сервера)
    frame.extend_from_slice(&layout.src_mac);
    frame.extend_from_slice(&layout.dst_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    // IPv4 заголовок (20 байт, без опций)
    let ip_off = frame.len();
    let src_ip = layout.dst_ip; // DNS-сервер
    let dst_ip = layout.src_ip; // клиент
    frame.push(0x45);
    frame.push(0x00);
    frame.extend_from_slice(&(ip_total_len as u16).to_be_bytes());
    frame.extend_from_slice(&layout.ip_ident.wrapping_add(1).to_be_bytes());
    frame.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    frame.push(64); // TTL
    frame.push(17); // UDP
    frame.extend_from_slice(&[0, 0]); // checksum placeholder
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());

    // UDP заголовок
    let udp_off = frame.len();
    frame.extend_from_slice(&layout.dst_port.to_be_bytes()); // src port = 53
    frame.extend_from_slice(&layout.src_port.to_be_bytes()); // dst port = порт клиента
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    frame.extend_from_slice(&[0, 0]); // checksum placeholder
    frame.extend_from_slice(dns_response);

    // Контрольные суммы
    let ip_hdr = &mut frame[ip_off..ip_off + 20];
    let ip_sum = checksum_fold(ones_complement_sum(ip_hdr, 0));
    frame[ip_off + 10..ip_off + 12].copy_from_slice(&ip_sum.to_be_bytes());

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.octets());
    pseudo[4..8].copy_from_slice(&dst_ip.octets());
    pseudo[8] = 0;
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
    let mut sum = ones_complement_sum(&pseudo, 0);
    sum = ones_complement_sum(&frame[udp_off..udp_off + udp_len], sum);
    let mut udp_sum = checksum_fold(sum);
    if udp_sum == 0 {
        udp_sum = 0xffff;
    }
    frame[udp_off + 6..udp_off + 8].copy_from_slice(&udp_sum.to_be_bytes());

    // Ethernet требует минимум 60 байт (без FCS) — добиваем нулями.
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    Ok(frame)
}

// ---------------------------------------------------------------------------
// DNS-over-TCP через SOCKS5 CONNECT
// ---------------------------------------------------------------------------

/// Разрешает DNS-запрос через SOCKS5 mihomo: TCP CONNECT на `upstream` (обычно 1.1.1.1:53),
/// затем DNS-over-TCP с 2-байтовым length prefix (RFC 1035 / RFC 7766).
pub fn resolve_via_socks5_tcp(
    socks_port: u16,
    upstream: SocketAddrV4,
    dns_query: &[u8],
) -> Result<Vec<u8>> {
    let query_len = u16::try_from(dns_query.len())
        .ok()
        .filter(|&l| l > 0)
        .ok_or_else(|| anyhow!("Некорректная длина DNS-запроса: {}", dns_query.len()))?;

    let proxy_addr = SocketAddr::from(([127, 0, 0, 1], socks_port));
    let mut stream = TcpStream::connect_timeout(&proxy_addr, Duration::from_secs(2))
        .with_context(|| format!("Не удалось подключиться к SOCKS5 mihomo на {proxy_addr}"))?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    // 1. Приветствие: VER=5, NMETHODS=1, METHOD=0 (no auth)
    stream.write_all(&[0x05, 0x01, 0x00])?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet)?;
    if greet != [0x05, 0x00] {
        bail!("SOCKS5: сервер отклонил метод аутентификации: {greet:?}");
    }

    // 2. CONNECT IPv4:upstream_port
    let mut req = [0u8; 10];
    req[0] = 0x05;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = 0x01; // ATYP IPv4
    req[4..8].copy_from_slice(&upstream.ip().octets());
    req[8..10].copy_from_slice(&upstream.port().to_be_bytes());
    stream.write_all(&req)?;

    // 3. Ответ CONNECT: VER REP RSV ATYP BND.ADDR BND.PORT
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)?;
    if head[0] != 0x05 {
        bail!("SOCKS5: некорректная версия в ответе: {}", head[0]);
    }
    if head[1] != 0x00 {
        bail!("SOCKS5 CONNECT отклонён, REP=0x{:02x}", head[1]);
    }
    match head[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b)?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b)?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l)?;
            let mut b = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut b)?;
        }
        other => bail!("SOCKS5: неизвестный ATYP=0x{other:02x} в ответе CONNECT"),
    }

    // 4. DNS-over-TCP: 2-байтовый length prefix + сообщение
    stream.write_all(&query_len.to_be_bytes())?;
    stream.write_all(dns_query)?;
    stream.flush()?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf)?;
    let resp_len = u16::from_be_bytes(len_buf) as usize;
    if resp_len == 0 || resp_len > 4096 {
        bail!("DNS-over-TCP: некорректная длина ответа {resp_len}");
    }
    let mut resp = vec![0u8; resp_len];
    stream.read_exact(&mut resp)?;
    Ok(resp)
}

// ---------------------------------------------------------------------------
// AutoDoH детектор (реестр Windows 11)
// ---------------------------------------------------------------------------

struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn reg_open(path: &str) -> Option<RegKey> {
    let w = to_wide(path);
    let mut hkey = HKEY(std::ptr::null_mut());
    let err = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if err == ERROR_SUCCESS && !hkey.is_invalid() {
        Some(RegKey(hkey))
    } else {
        None
    }
}

fn reg_enum_subkeys(key: HKEY) -> Vec<String> {
    let mut out = Vec::new();
    let mut index = 0u32;
    loop {
        let mut buf = [0u16; 256];
        let mut len = (buf.len() - 1) as u32;
        let err = unsafe {
            RegEnumKeyExW(
                key,
                index,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut len,
                None,
                None,
                None,
                None,
            )
        };
        if err != ERROR_SUCCESS || err == ERROR_NO_MORE_ITEMS {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
        index += 1;
        if index >= 512 {
            break;
        }
    }
    out
}

fn reg_query_raw(key: HKEY, value_name: &str) -> Option<(REG_VALUE_TYPE, Vec<u8>)> {
    let w = to_wide(value_name);
    let mut ty = REG_VALUE_TYPE(0);
    let mut size: u32 = 0;
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(w.as_ptr()),
            None,
            Some(&mut ty),
            None,
            Some(&mut size),
        )
    };
    if err != ERROR_SUCCESS || size == 0 || size > 1024 * 1024 {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(w.as_ptr()),
            None,
            Some(&mut ty),
            Some(data.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if err != ERROR_SUCCESS {
        return None;
    }
    data.truncate(size as usize);
    Some((ty, data))
}

fn raw_reg_value_is_enabled(ty: REG_VALUE_TYPE, data: &[u8]) -> bool {
    if ty == REG_DWORD {
        data.len() >= 4 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) != 0
    } else if ty == REG_QWORD {
        data.len() >= 8
            && u64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]) != 0
    } else if ty == REG_SZ || ty == REG_EXPAND_SZ {
        let units: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&c| c != 0)
            .collect();
        if data.len() % 2 != 0 {
            return false;
        }
        let Ok(s) = String::from_utf16(&units) else {
            return false;
        };
        let t = s.trim();
        !t.is_empty()
            && !t.eq_ignore_ascii_case("false")
            && t.parse::<u64>().map_or(true, |n| n != 0)
    } else if ty == REG_BINARY {
        data.iter().any(|&b| b != 0)
    } else {
        false
    }
}

/// Возвращает список (GUID, FriendlyName) активных IPv4-адаптеров (кроме loopback).
fn list_active_adapters() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut size: u32 = 16 * 1024;
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf;
    let mut attempts = 0;
    loop {
        // The returned structures require pointer alignment.
        buf = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if ret == 0 {
            break;
        }
        attempts += 1;
        if ret != ERROR_BUFFER_OVERFLOW.0 || attempts >= 3 || size > 16 * 1024 * 1024 {
            return out;
        }
    }

    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let adapter = unsafe { &*cur };
        if adapter.OperStatus == IfOperStatusUp && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
            let guid = unsafe { adapter.AdapterName.to_string() }.unwrap_or_default();
            let friendly = if adapter.FriendlyName.is_null() {
                String::new()
            } else {
                unsafe { adapter.FriendlyName.to_string() }.unwrap_or_default()
            };
            if !guid.is_empty() {
                out.push((guid, friendly));
            }
        }
        cur = adapter.Next;
    }
    out
}

fn format_auto_doh_warning(guid: &str, friendly: &str, source: &str) -> String {
    let adapter = if friendly.is_empty() {
        guid.to_string()
    } else {
        format!("{friendly} ({guid})")
    };
    format!(
        "Обнаружен AutoDoH/DoH ({source}) на активном адаптере {adapter}: Windows может разрешать DNS через DoH в обход перехвата. Отключите автоматический DoH в параметрах DNS."
    )
}

// The interface tree can contain Doh/Doh6 and then a server address.
fn find_doh_setting(path: &str, depth: usize) -> Option<String> {
    let key = reg_open(path)?;
    for value in [
        "AutoDoh",
        "DohFlags",
        "DohAutoFlags",
        "AutoDohFlags",
        "DohTemplate",
    ] {
        if let Some((ty, data)) = reg_query_raw(key.0, value)
            && raw_reg_value_is_enabled(ty, &data)
        {
            return Some(format!("{value}@{path}"));
        }
    }
    if depth > 0 {
        for sub in reg_enum_subkeys(key.0) {
            if let Some(found) = find_doh_setting(&format!(r"{path}\{sub}"), depth - 1) {
                return Some(found);
            }
        }
    }
    None
}

/// Проверяет `DohInterfaceSettings`/`AutoDoh` в реестре Windows 11 для активных адаптеров.
/// Возвращает текст предупреждения для лога/трея, если DoH/AutoDoH включён.
pub fn detect_auto_doh_warning() -> Option<String> {
    const PARAMS: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters";

    let mut targets = list_active_adapters();
    if targets.is_empty() {
        // Фолбэк: проверяем все GUID-поды ключа DohInterfaceSettings.
        if let Some(root) = reg_open(&format!(r"{PARAMS}\DohInterfaceSettings")) {
            for guid in reg_enum_subkeys(root.0) {
                targets.push((guid, String::new()));
            }
        }
    }

    for (guid, friendly) in &targets {
        let adapter_path = format!(r"{PARAMS}\DohInterfaceSettings\{guid}");
        if let Some(source) = find_doh_setting(&adapter_path, 2) {
            return Some(format_auto_doh_warning(guid, friendly, &source));
        }
    }

    // Глобальные значения AutoDoH в параметрах Dnscache.
    if let Some(params_key) = reg_open(PARAMS) {
        for value in ["AutoDoh", "EnableAutoDoh"] {
            if let Some((ty, data)) = reg_query_raw(params_key.0, value)
                && raw_reg_value_is_enabled(ty, &data)
            {
                return Some(format!(
                    "Обнаружен AutoDoH ({value}) в параметрах Dnscache: Windows может разрешать DNS через DoH в обход перехвата. Отключите автоматический DoH в параметрах DNS."
                ));
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Тесты
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Name, RData, Record};
    use std::net::Ipv6Addr;
    use std::thread::JoinHandle;

    #[test]
    fn domain_ip_cache_ttl_patterns_and_capacity() {
        let now = Instant::now();
        let ip = Ipv4Addr::new(1, 2, 3, 4);
        let response = |ttl| {
            let mut message = Message::response(1, OpCode::Query);
            message.answers.push(Record::from_rdata(
                Name::from_ascii("alias.example.").unwrap(),
                ttl,
                RData::A(hickory_proto::rr::rdata::A(ip)),
            ));
            message
        };
        let cache = DomainIpCache::new(2);
        cache.insert_from_message("A.Example.", &response(1), now);
        cache.insert_from_message("b.example", &response(900), now);
        let patterns = vec!["example".to_string()];
        assert!(cache.matches(ip, &patterns, now + Duration::from_secs(599)));
        assert!(!cache.matches(ip, &["a.example".into()], now + Duration::from_secs(600)));
        assert!(cache.matches(ip, &["b.example".into()], now + Duration::from_secs(899)));
        assert!(!cache.matches(ip, &patterns, now + Duration::from_secs(900)));
        cache.insert_from_message("c.example", &response(1000), now);
        assert!(!cache.matches(ip, &["a.example".into()], now));
        assert!(cache.matches(ip, &["c.example".into()], now));
        assert_eq!(
            cache.snapshot.load().values().map(Vec::len).sum::<usize>(),
            2
        );
        let mut error = response(1000);
        error.metadata.response_code = ResponseCode::ServFail;
        cache.insert_from_message("ignored.example", &error, now);
        assert!(!cache.matches(ip, &["ignored.example".into()], now));
    }

    #[test]
    fn registry_status_parsing() {
        let wide = |s: &str| {
            s.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        for s in ["", "0", "00", " false ", "FALSE"] {
            assert!(!raw_reg_value_is_enabled(REG_SZ, &wide(s)), "{s:?}");
        }
        for s in ["1", " https://dns.example/dns-query "] {
            assert!(raw_reg_value_is_enabled(REG_SZ, &wide(s)), "{s:?}");
        }
        assert!(!raw_reg_value_is_enabled(REG_SZ, &[1]));
        assert!(!raw_reg_value_is_enabled(REG_SZ, &[0, 0xd8]));
        assert!(!raw_reg_value_is_enabled(REG_DWORD, &[1, 0, 0]));
        assert!(!raw_reg_value_is_enabled(REG_DWORD, &0u32.to_le_bytes()));
        assert!(raw_reg_value_is_enabled(REG_DWORD, &2u32.to_le_bytes()));
        assert!(raw_reg_value_is_enabled(REG_QWORD, &1u64.to_le_bytes()));
        assert!(!raw_reg_value_is_enabled(REG_BINARY, &[0, 0]));
        assert!(raw_reg_value_is_enabled(REG_BINARY, &[0, 1]));
    }

    fn make_query(domain: &str, qtype: RecordType, edns_payload: Option<u16>) -> Vec<u8> {
        let mut msg = Message::new(0x4242, MessageType::Query, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
        if let Some(p) = edns_payload {
            let mut edns = Edns::new();
            edns.set_max_payload(p);
            msg.set_edns(edns);
        }
        msg.to_vec().unwrap()
    }

    fn make_response(
        id: u16,
        domain: &str,
        qtype: RecordType,
        answers: Vec<Record>,
        edns_payload: Option<u16>,
        rcode: ResponseCode,
    ) -> Message {
        let mut msg = Message::response(id, OpCode::Query);
        msg.metadata.recursion_desired = true;
        msg.metadata.recursion_available = true;
        msg.metadata.response_code = rcode;
        msg.add_query(Query::query(Name::from_ascii(domain).unwrap(), qtype));
        msg.add_answers(answers);
        if let Some(p) = edns_payload {
            let mut edns = Edns::new();
            edns.set_max_payload(p);
            edns.set_dnssec_ok(true);
            msg.set_edns(edns);
        }
        msg
    }

    /// Строит тестовый Ethernet/IPv4/UDP кадр (для проверки сборки ответа и TTL-патча).
    fn build_test_udp_frame(
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let ip_total = 20 + udp_len;
        let mut f = Vec::new();
        f.extend_from_slice(&dst_mac);
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        let ip_off = f.len();
        f.push(0x45);
        f.push(0);
        f.extend_from_slice(&(ip_total as u16).to_be_bytes());
        f.extend_from_slice(&0x1234u16.to_be_bytes());
        f.extend_from_slice(&0x4000u16.to_be_bytes());
        f.push(64);
        f.push(17);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&src_ip.octets());
        f.extend_from_slice(&dst_ip.octets());
        let ip_sum = checksum_fold(ones_complement_sum(&f[ip_off..ip_off + 20], 0));
        f[ip_off + 10..ip_off + 12].copy_from_slice(&ip_sum.to_be_bytes());

        let udp_off = f.len();
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&(udp_len as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);

        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&src_ip.octets());
        pseudo[4..8].copy_from_slice(&dst_ip.octets());
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let mut sum = ones_complement_sum(&pseudo, 0);
        sum = ones_complement_sum(&f[udp_off..udp_off + udp_len], sum);
        let mut c = checksum_fold(sum);
        if c == 0 {
            c = 0xffff;
        }
        f[udp_off + 6..udp_off + 8].copy_from_slice(&c.to_be_bytes());
        f
    }

    fn verify_udp_and_ip_checksums(frame: &[u8]) {
        let layout = parse_udp_dns_frame(frame).expect("layout");
        let ip = layout.ip_offset;
        let ip_sum = checksum_fold(ones_complement_sum(
            &frame[ip..ip + layout.ip_header_len],
            0,
        ));
        assert_eq!(ip_sum, 0, "IPv4 header checksum must validate");

        let udp = layout.udp_offset;
        let udp_len = u16::from_be_bytes([frame[udp + 4], frame[udp + 5]]) as usize;
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&layout.src_ip.octets());
        pseudo[4..8].copy_from_slice(&layout.dst_ip.octets());
        pseudo[9] = 17;
        pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
        let mut sum = ones_complement_sum(&pseudo, 0);
        sum = ones_complement_sum(&frame[udp..udp + udp_len], sum);
        assert_eq!(checksum_fold(sum), 0, "UDP checksum must validate");
    }

    #[test]
    fn normalize_names() {
        assert_eq!(normalize_dns_name("Example.COM."), "example.com");
        assert_eq!(normalize_dns_name("  A.B.C.\0 "), "a.b.c");
        assert_eq!(
            normalize_dns_name("already-normal.example"),
            "already-normal.example"
        );
    }

    #[test]
    fn parse_query_and_normalize() {
        let raw = make_query("Example.COM.", RecordType::A, Some(1232));
        let info = parse_query(&raw).expect("query parsed");
        assert_eq!(info.domain, "example.com");
        assert_eq!(info.qtype, RecordType::A);
        assert_eq!(info.qtype_name, "A");
        assert!(info.has_edns);
        assert_eq!(info.edns_payload, 1232);
        assert_eq!(info.id, 0x4242);

        let raw_aaaa = make_query("ipv6.example.", RecordType::AAAA, Some(1232));
        let info = parse_query(&raw_aaaa).unwrap();
        assert_eq!(info.qtype_name, "AAAA");
    }

    #[test]
    fn patch_ttl_preserves_opt_and_recalculates_checksums() {
        let a1 = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            300,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(93, 184, 216, 34))),
        );
        let a2 = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            42,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(93, 184, 216, 35))),
        );
        let resp = make_response(
            0x4242,
            "example.com.",
            RecordType::A,
            vec![a1, a2],
            Some(1232),
            ResponseCode::NoError,
        );
        let mut dns = resp.to_vec().unwrap();
        let orig_edns = resp.edns.clone().unwrap();

        // Проверяем, что OPT реально присутствует в wire-формате (Type 41).
        assert!(
            dns.windows(2).any(|w| w == [0x00, 0x29]),
            "OPT RR must be in wire message"
        );

        let patched = patch_dns_ttl_to_one(&mut dns).unwrap();
        assert_eq!(patched, 2, "only A records patched, OPT untouched");

        let parsed = Message::from_vec(&dns).unwrap();
        assert_eq!(parsed.answers.len(), 2);
        assert!(parsed.answers.iter().all(|r| r.ttl == 1));
        let edns_after = parsed.edns.expect("OPT preserved");
        assert_eq!(edns_after.max_payload(), orig_edns.max_payload());
        assert_eq!(edns_after.version(), orig_edns.version());
        assert_eq!(edns_after.rcode_high(), orig_edns.rcode_high());
        assert_eq!(edns_after.flags().dnssec_ok, orig_edns.flags().dnssec_ok);

        // Полный кадр: патч + контрольные суммы.
        let frame = build_test_udp_frame(
            [1, 2, 3, 4, 5, 6],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            Ipv4Addr::new(192, 168, 1, 50),
            Ipv4Addr::new(192, 168, 1, 1),
            50000,
            53,
            &resp.to_vec().unwrap(),
        );
        let mut frame = frame;
        assert!(patch_ttl_to_one_and_recalc(&mut frame));
        verify_udp_and_ip_checksums(&frame);
        let layout = parse_udp_dns_frame(&frame).unwrap();
        let msg = Message::from_vec(layout.payload(&frame).unwrap()).unwrap();
        assert!(msg.answers.iter().all(|r| r.ttl == 1));
        assert!(msg.edns.is_some());
    }

    #[test]
    fn proxy_nodata_for_aaaa_and_https_keeps_edns() {
        let raw_aaaa = make_query("ipv6.example.", RecordType::AAAA, Some(1232));
        let info_aaaa = parse_query(&raw_aaaa).unwrap();
        assert_eq!(info_aaaa.qtype_name, "AAAA");
        let resp_bytes = build_empty_response(&info_aaaa, ResponseCode::NoError).unwrap();
        let resp = Message::from_vec(&resp_bytes).unwrap();
        assert_eq!(resp.metadata.response_code, ResponseCode::NoError);
        assert!(resp.answers.is_empty());
        assert_eq!(resp.metadata.id, info_aaaa.id);
        assert_eq!(resp.queries.len(), 1);
        let edns = resp.edns.unwrap();
        assert!(edns.max_payload() >= 512 && edns.max_payload() <= 1232);

        let raw_https = make_query("svc.example.", RecordType::HTTPS, Some(1232));
        let info_https = parse_query(&raw_https).unwrap();
        assert_eq!(info_https.qtype_name, "HTTPS");
        let resp_https =
            Message::from_vec(&build_empty_response(&info_https, ResponseCode::NoError).unwrap())
                .unwrap();
        assert!(resp_https.answers.is_empty());
        assert_eq!(resp_https.metadata.response_code, ResponseCode::NoError);
    }

    #[test]
    fn upstream_response_ttl_rewritten_to_one_and_id_restored() {
        let raw = make_query("Example.COM.", RecordType::A, Some(1232));
        let info = parse_query(&raw).unwrap();
        let a = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            3600,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(1, 2, 3, 4))),
        );
        let upstream = make_response(
            0x9999,
            "example.com.",
            RecordType::A,
            vec![a],
            Some(4096),
            ResponseCode::NoError,
        );
        let bytes = build_response_from_upstream(&info, &upstream).unwrap();
        let resp = Message::from_vec(&bytes).unwrap();
        assert_eq!(resp.metadata.id, info.id, "query ID must be restored");
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].ttl, 1);
        assert_eq!(resp.edns.as_ref().unwrap().max_payload(), 1232);
        assert_eq!(extract_answer_ips(&resp), vec!["1.2.3.4".to_string()]);

        // Без EDNS у клиента OPT не должен появляться в ответе.
        let raw_no_edns = make_query("example.com.", RecordType::A, None);
        let info_no_edns = parse_query(&raw_no_edns).unwrap();
        let bytes2 = build_response_from_upstream(&info_no_edns, &upstream).unwrap();
        let resp2 = Message::from_vec(&bytes2).unwrap();
        assert!(resp2.edns.is_none());
    }

    #[test]
    fn upstream_query_has_edns_1232() {
        let raw = make_query("example.com.", RecordType::A, None);
        let up = build_upstream_query(&raw).unwrap();
        let msg = Message::from_vec(&up).unwrap();
        let edns = msg.edns.expect("EDNS added to upstream query");
        assert_eq!(edns.max_payload(), 1232);
    }

    #[test]
    fn synthetic_response_frame_swaps_endpoints_and_checksums() {
        let query_dns = make_query("example.com.", RecordType::A, Some(1232));
        let info = parse_query(&query_dns).unwrap();
        let resp_dns = build_empty_response(&info, ResponseCode::NoError).unwrap();

        let client_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let gateway_mac = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let client_ip = Ipv4Addr::new(192, 168, 1, 50);
        let router_ip = Ipv4Addr::new(192, 168, 1, 1);
        let query_frame = build_test_udp_frame(
            client_mac,
            gateway_mac,
            client_ip,
            router_ip,
            55555,
            53,
            &query_dns,
        );

        let resp_frame = build_dns_response_frame(&query_frame, &resp_dns).unwrap();
        assert!(resp_frame.len() >= 60);
        let layout = parse_udp_dns_frame(&resp_frame).unwrap();
        assert_eq!(
            layout.dst_mac, client_mac,
            "dst MAC must be client adapter MAC"
        );
        assert_eq!(layout.src_mac, gateway_mac, "src MAC must be gateway MAC");
        assert_eq!(layout.src_ip, router_ip);
        assert_eq!(layout.dst_ip, client_ip);
        assert_eq!(layout.src_port, 53);
        assert_eq!(layout.dst_port, 55555);
        assert_eq!(layout.payload(&resp_frame).unwrap(), &resp_dns[..]);
        verify_udp_and_ip_checksums(&resp_frame);

        let parsed = Message::from_vec(layout.payload(&resp_frame).unwrap()).unwrap();
        assert_eq!(parsed.metadata.message_type, MessageType::Response);
        assert_eq!(parsed.metadata.id, info.id);
    }

    #[test]
    fn proxy_cache_is_isolated_by_socks_port() {
        let cache = DnsCache::new(16);
        let key = CacheKey {
            domain: "example.com".into(),
            qtype: 1,
            qclass: 1,
        };
        let now = Instant::now();
        let response = |id| {
            make_response(
                id,
                "example.com.",
                RecordType::A,
                vec![],
                None,
                ResponseCode::NoError,
            )
        };
        cache.insert_proxy(1080, key.clone(), response(1), now);
        cache.insert_proxy(1081, key.clone(), response(2), now);
        cache.insert(RuleAction::Proxy, key.clone(), response(3), now);
        cache.insert(RuleAction::Direct, key.clone(), response(4), now);
        assert_eq!(cache.get_proxy(1080, &key, now).unwrap().metadata.id, 1);
        assert_eq!(cache.get_proxy(1081, &key, now).unwrap().metadata.id, 2);
        assert!(cache.get_proxy(1082, &key, now).is_none());
        assert_eq!(
            cache.get(RuleAction::Proxy, &key, now).unwrap().metadata.id,
            3
        );
        assert_eq!(
            cache
                .get(RuleAction::Direct, &key, now)
                .unwrap()
                .metadata
                .id,
            4
        );
        assert!(
            cache
                .get_proxy(1080, &key, now + Duration::from_secs(30))
                .is_none()
        );
        assert!(cache.get_proxy(1081, &key, now).is_some());
        cache.clear();
        assert!(cache.get_proxy(1081, &key, now).is_none());
        assert!(cache.get(RuleAction::Proxy, &key, now).is_none());
        assert!(cache.get(RuleAction::Direct, &key, now).is_none());
    }

    #[test]
    fn caches_are_isolated_and_ttl_expires() {
        let cache = DnsCache::new(16);
        let key = CacheKey {
            domain: "example.com".into(),
            qtype: 1,
            qclass: 1,
        };
        let a = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            2,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(5, 6, 7, 8))),
        );
        let msg = make_response(
            1,
            "example.com.",
            RecordType::A,
            vec![a],
            None,
            ResponseCode::NoError,
        );

        let t0 = Instant::now();
        cache.insert(RuleAction::Proxy, key.clone(), msg.clone(), t0);
        assert!(
            cache
                .get(RuleAction::Proxy, &key, t0 + Duration::from_millis(500))
                .is_some()
        );
        assert!(
            cache
                .get(RuleAction::Direct, &key, t0 + Duration::from_millis(500))
                .is_none()
        );
        assert!(
            cache
                .get(RuleAction::Proxy, &key, t0 + Duration::from_millis(2500))
                .is_none()
        );
        assert_eq!(cache.len(RuleAction::Proxy), 0);
        assert_eq!(cache.len(RuleAction::Direct), 0);

        // NODATA (без записей) кэшируется с дефолтным TTL 30с и не попадает в чужую сторону.
        let nodata = make_response(
            2,
            "example.com.",
            RecordType::AAAA,
            vec![],
            None,
            ResponseCode::NoError,
        );
        cache.insert(RuleAction::Direct, key.clone(), nodata, t0);
        assert!(
            cache
                .get(RuleAction::Direct, &key, t0 + Duration::from_secs(10))
                .is_some()
        );
        assert!(
            cache
                .get(RuleAction::Proxy, &key, t0 + Duration::from_secs(10))
                .is_none()
        );
    }

    #[cfg(any())]
    #[test]
    fn etw_correlator_matches_qtype_and_prunes() {
        let c = EtwDnsCorrelator::new();
        c.record("Example.COM.", Some(1), 100);
        c.record("example.com.", Some(28), 101);
        let a = c.matching("example.com", 1, Duration::from_millis(300));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].pid, 100);
        let aaaa = c.matching("example.com", 28, Duration::from_millis(300));
        assert_eq!(aaaa.len(), 1);
        assert_eq!(aaaa[0].pid, 101);
        let https = c.matching("example.com", 65, Duration::from_millis(300));
        assert!(https.is_empty());

        c.record("unknown-type.example.", None, 200);
        let e = c.matching("unknown-type.example", 65, Duration::from_millis(300));
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].pid, 200);
    }

    #[test]
    fn raw_registry_value_truthiness() {
        assert!(raw_reg_value_is_enabled(REG_DWORD, &1u32.to_le_bytes()));
        assert!(!raw_reg_value_is_enabled(REG_DWORD, &0u32.to_le_bytes()));
        assert!(raw_reg_value_is_enabled(REG_QWORD, &1u64.to_le_bytes()));
        assert!(!raw_reg_value_is_enabled(REG_QWORD, &0u64.to_le_bytes()));
        let sz: Vec<u8> = "1\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(raw_reg_value_is_enabled(REG_SZ, &sz));
        let empty: Vec<u8> = "\0".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(!raw_reg_value_is_enabled(REG_SZ, &empty));
    }

    /// Мини-сервер SOCKS5 для проверки DNS-over-TCP: принимает CONNECT на 1.1.1.1:53
    /// и возвращает заранее заданный DNS-ответ.
    fn spawn_mock_socks5(expected_query: Vec<u8>, dns_answer: Vec<u8>) -> (u16, JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x01]);
            assert_eq!(&req[4..8], &[1, 1, 1, 1]);
            assert_eq!(&req[8..10], &53u16.to_be_bytes());
            // BND.ADDR = 0.0.0.0 (как у Mihomo) — клиент обязан корректно это принять.
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).unwrap();
            let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut q).unwrap();
            assert_eq!(q, expected_query);
            s.write_all(&(dns_answer.len() as u16).to_be_bytes())
                .unwrap();
            s.write_all(&dns_answer).unwrap();
        });
        (port, handle)
    }

    #[test]
    fn dns_over_tcp_via_socks5_roundtrip() {
        let raw = make_query("example.com.", RecordType::A, Some(1232));
        let info = parse_query(&raw).unwrap();
        let a = Record::from_rdata(
            Name::from_ascii("example.com.").unwrap(),
            120,
            RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(9, 9, 9, 9))),
        );
        let upstream = make_response(
            info.id,
            "example.com.",
            RecordType::A,
            vec![a],
            Some(1232),
            ResponseCode::NoError,
        );
        let answer = upstream.to_vec().unwrap();

        let (port, handle) = spawn_mock_socks5(raw.clone(), answer.clone());
        let got =
            resolve_via_socks5_tcp(port, SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53), &raw)
                .expect("DNS-over-TCP via mock SOCKS5");
        assert_eq!(got, answer);
        handle.join().unwrap();
    }

    #[test]
    fn socks5_rejects_refused_connect() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).unwrap();
            s.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
        });
        let err = resolve_via_socks5_tcp(
            port,
            SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53),
            &[0u8; 12],
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("REP"));
        h.join().unwrap();
    }

    // Подавляем предупреждение о неиспользуемом импорте Ipv6Addr в некоторых конфигурациях.
    #[allow(dead_code)]
    fn _ipv6_marker() -> Ipv6Addr {
        Ipv6Addr::LOCALHOST
    }
}
