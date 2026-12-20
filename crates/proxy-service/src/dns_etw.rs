//! DNS Client ETW subscription and short-lived per-name correlation.
//!
//! `matching` and `flush_rate_limited` can block and must not run on the packet
//! interception thread. Correlation callers should resolve every matching PID;
//! `action` gives PROXY priority when Windows coalesces requests.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use ferrisetw::EventRecord;
use ferrisetw::native::TraceHandle;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceProperties, TraceTrait, UserTrace};
use proxy_common::config::RuleAction;
use windows::Win32::Foundation::{ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES, WNODE_FLAG_TRACED_GUID,
};
use windows::core::PCWSTR;

pub const ETW_SESSION_NAME: &str = "VpnProxyRouterDnsEtw";
const PROVIDER_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
const QUERY_EVENT_ID: u16 = 3006;
const RETENTION: Duration = Duration::from_secs(2);
const FLUSH_INTERVAL: Duration = Duration::from_millis(12);
const MAX_NAMES: usize = 4096;
const MAX_PER_NAME: usize = 32;

/// ControlTraceW requires an aligned properties buffer with a logger name slot.
pub fn control_trace_by_name(name: &str, control: EVENT_TRACE_CONTROL) -> WIN32_ERROR {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let header = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total = header + wide.len() * 2;
    let mut storage = vec![0u64; total.div_ceil(8)];
    unsafe {
        let props = storage.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        (*props).Wnode.BufferSize = total as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).LoggerNameOffset = header as u32;
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            storage.as_mut_ptr().cast::<u8>().add(header).cast::<u16>(),
            wide.len(),
        );
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(wide.as_ptr()),
            props,
            control,
        )
    }
}

pub fn stop_etw_session() -> WIN32_ERROR {
    let status = control_trace_by_name(ETW_SESSION_NAME, EVENT_TRACE_CONTROL_STOP);
    if status != ERROR_SUCCESS && status != ERROR_WMI_INSTANCE_NOT_FOUND {
        tracing::warn!(code = status.0, "DNS ETW STOP failed");
    }
    status
}

#[derive(Debug, Clone)]
pub struct EtwDnsEvent {
    pub domain: String,
    pub qtype: Option<u16>,
    pub pid: u32,
    pub at: Instant,
}

#[derive(Default)]
pub struct EtwDnsCorrelator {
    events: Mutex<HashMap<String, VecDeque<EtwDnsEvent>>>,
    last_flush: Mutex<Option<Instant>>,
}

fn normalize(name: &str) -> String {
    name.trim()
        .trim_matches('\0')
        .trim_end_matches('.')
        .trim()
        .to_ascii_lowercase()
}

fn reserve_flush(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < FLUSH_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}

impl EtwDnsCorrelator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a query; `pid` must be EVENT_HEADER.ProcessId, not a payload PID.
    pub fn record(&self, name: &str, qtype: Option<u16>, pid: u32) {
        self.record_at(name, qtype, pid, Instant::now());
    }

    fn record_at(&self, name: &str, qtype: Option<u16>, pid: u32, now: Instant) {
        let domain = normalize(name);
        if domain.is_empty() || pid == 0 {
            return;
        }
        let Ok(mut events) = self.events.lock() else {
            return;
        };
        if !events.contains_key(&domain) && events.len() >= MAX_NAMES {
            events.retain(|_, queue| {
                queue
                    .back()
                    .is_some_and(|e| now.saturating_duration_since(e.at) <= RETENTION)
            });
            if events.len() >= MAX_NAMES {
                if let Some(oldest) = events
                    .iter()
                    .min_by_key(|(_, q)| q.back().map(|e| e.at))
                    .map(|(name, _)| name.clone())
                {
                    events.remove(&oldest);
                }
            }
        }
        let queue = events.entry(domain.clone()).or_default();
        queue.retain(|e| now.saturating_duration_since(e.at) <= RETENTION);
        queue.push_back(EtwDnsEvent {
            domain,
            qtype,
            pid,
            at: now,
        });
        while queue.len() > MAX_PER_NAME {
            queue.pop_front();
        }
    }

    /// Returns all matching recent initiators. Unknown query types match any type.
    pub fn matching(&self, domain: &str, qtype: u16, window: Duration) -> Vec<EtwDnsEvent> {
        let now = Instant::now();
        let Ok(mut events) = self.events.lock() else {
            return Vec::new();
        };
        let key = normalize(domain);
        let Some(queue) = events.get_mut(&key) else {
            return Vec::new();
        };
        queue.retain(|e| now.saturating_duration_since(e.at) <= RETENTION);
        queue
            .iter()
            .filter(|e| {
                now.saturating_duration_since(e.at) <= window && e.qtype.is_none_or(|t| t == qtype)
            })
            .cloned()
            .collect()
    }

    /// Resolve all initiators; unknown PIDs are ignored, PROXY wins over DIRECT.
    pub fn action(
        &self,
        domain: &str,
        qtype: u16,
        window: Duration,
        mut resolve: impl FnMut(u32) -> Option<RuleAction>,
    ) -> Option<RuleAction> {
        let mut result = None;
        for event in self.matching(domain, qtype, window) {
            match resolve(event.pid) {
                Some(RuleAction::Proxy) => return Some(RuleAction::Proxy),
                Some(RuleAction::Direct) => result = Some(RuleAction::Direct),
                None => {}
            }
        }
        result
    }

    /// Calls FLUSH at most once per 12 ms. Returns the status when attempted.
    pub fn flush_rate_limited(&self) -> Option<WIN32_ERROR> {
        let mut last = self.last_flush.lock().ok()?;
        let now = Instant::now();
        if !reserve_flush(&mut last, now) {
            return None;
        }
        // Keep the lock during the call so actual FLUSH calls cannot overlap or reorder.
        Some(control_trace_by_name(
            ETW_SESSION_NAME,
            EVENT_TRACE_CONTROL_FLUSH,
        ))
    }

    pub fn clear(&self) {
        if let Ok(mut events) = self.events.lock() {
            events.clear();
        }
    }
}

/// Owns one named ETW session. Start/stop require sufficient ETW privileges.
pub struct DnsEtwController {
    correlator: Arc<EtwDnsCorrelator>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl DnsEtwController {
    pub fn start(correlator: Arc<EtwDnsCorrelator>) -> Result<Self> {
        let status = stop_etw_session();
        if status != ERROR_SUCCESS && status != ERROR_WMI_INSTANCE_NOT_FOUND {
            bail!("DNS ETW pre-start STOP failed: {}", status.0);
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let callback = Arc::clone(&correlator);
        let thread = std::thread::Builder::new()
            .name("dns-etw".into())
            .spawn(move || match start_user_trace(callback) {
                Ok((trace, handle)) => {
                    if tx.send(Ok(())).is_ok() {
                        if let Err(error) = <UserTrace as TraceTrait>::process_from_handle(handle) {
                            tracing::warn!(?error, "DNS ETW processing stopped");
                        }
                    }
                    drop(trace);
                }
                Err(error) => {
                    let _ = tx.send(Err(error));
                }
            })
            .context("Cannot spawn DNS ETW thread")?;
        // Wait for definitive startup; timing out here could leak a session created later.
        match rx.recv() {
            Ok(Ok(())) => Ok(Self {
                correlator,
                thread: Mutex::new(Some(thread)),
            }),
            result => {
                let _ = thread.join();
                let _ = stop_etw_session();
                bail!("DNS ETW startup failed: {result:?}")
            }
        }
    }

    pub fn stop(&self) {
        let Ok(mut thread) = self.thread.lock() else {
            return;
        };
        if let Some(handle) = thread.take() {
            let _ = stop_etw_session();
            let _ = handle.join();
            let _ = stop_etw_session();
            self.correlator.clear();
        }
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
    let provider = Provider::by_guid(PROVIDER_GUID)
        .add_callback(move |record: &EventRecord, locator: &SchemaLocator| {
            if record.event_id() != QUERY_EVENT_ID {
                return;
            }
            let Ok(schema) = locator.event_schema(record) else {
                return;
            };
            let parser = Parser::create(record, &schema);
            let Ok(name) = parser.try_parse::<String>("QueryName") else {
                return;
            };
            let qtype = parser.try_parse::<u16>("QueryType").ok().or_else(|| {
                parser
                    .try_parse::<u32>("QueryType")
                    .ok()
                    .and_then(|v| u16::try_from(v).ok())
            });
            correlator.record(&name, qtype, record.process_id());
        })
        .build();
    UserTrace::new()
        .named(ETW_SESSION_NAME.to_string())
        .set_trace_properties(TraceProperties {
            buffer_size: 64,
            ..Default::default()
        })
        .enable(provider)
        .start()
        .map_err(|e| format!("{e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flush_is_rate_limited() {
        let now = Instant::now();
        let mut last = None;
        assert!(reserve_flush(&mut last, now));
        assert!(!reserve_flush(&mut last, now + Duration::from_millis(11)));
        assert!(reserve_flush(&mut last, now + FLUSH_INTERVAL));
    }

    #[test]
    fn matches_normalized_names_types_and_pids() {
        let c = EtwDnsCorrelator::new();
        c.record(" Example.COM. ", Some(1), 10);
        c.record("example.com", None, 11);
        c.record("example.com", Some(28), 12);
        c.record("example.com", Some(1), 0);
        let events = c.matching("EXAMPLE.com.", 1, Duration::from_secs(1));
        assert_eq!(
            events.iter().map(|e| e.pid).collect::<Vec<_>>(),
            vec![10, 11]
        );
    }

    #[test]
    fn proxy_wins_coalesced_queries() {
        let c = EtwDnsCorrelator::new();
        c.record("x", Some(1), 1);
        c.record("x", Some(1), 2);
        assert!(matches!(
            c.action("x", 1, Duration::from_secs(1), |pid| Some(if pid == 2 {
                RuleAction::Proxy
            } else {
                RuleAction::Direct
            })),
            Some(RuleAction::Proxy)
        ));
        assert!(
            c.action("x", 28, Duration::from_secs(1), |_| Some(RuleAction::Proxy))
                .is_none()
        );
    }

    #[test]
    fn expired_and_capacity_are_bounded() {
        let c = EtwDnsCorrelator::new();
        c.record_at(
            "old",
            None,
            1,
            Instant::now() - RETENTION - Duration::from_secs(1),
        );
        assert!(c.matching("old", 1, Duration::from_secs(30)).is_empty());
        for pid in 1..=40 {
            c.record("x", None, pid);
        }
        let events = c.matching("x", 1, Duration::from_secs(1));
        assert_eq!(events.len(), MAX_PER_NAME);
        assert_eq!(events[0].pid, 9);
        c.clear();
        assert!(c.matching("x", 1, Duration::from_secs(1)).is_empty());
    }
}
