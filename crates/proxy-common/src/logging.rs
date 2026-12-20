use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogCategory {
    Service,
    Mihomo,
    Interceptor,
    Dns,
    Ipc,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub category: LogCategory,
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub action: Option<String>,
    pub message: String,
}

pub struct RingLogBuffer {
    next_seq: AtomicU64,
    capacity: usize,
    entries: Mutex<VecDeque<LogEntry>>,
}

impl RingLogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            next_seq: AtomicU64::new(1),
            capacity: capacity.max(64),
            entries: Mutex::new(VecDeque::with_capacity(capacity.max(64))),
        }
    }

    pub fn push(
        &self,
        level: LogLevel,
        category: LogCategory,
        pid: Option<u32>,
        process: Option<String>,
        action: Option<String>,
        message: impl Into<String>,
    ) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        if let Ok(mut guard) = self.entries.lock() {
            let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
            let entry = LogEntry {
                seq,
                timestamp_ms,
                level,
                category,
                pid,
                process,
                action,
                message: message.into(),
            };
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry);
        }
    }

    pub fn poll_since(&self, since_seq: u64, limit: usize) -> Vec<LogEntry> {
        let Ok(guard) = self.entries.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .filter(|e| e.seq > since_seq)
            .take(limit)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn concurrent_entries_follow_sequence_order() {
        let buffer = Arc::new(RingLogBuffer::new(4000));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let buffer = Arc::clone(&buffer);
                scope.spawn(move || {
                    for _ in 0..500 {
                        buffer.push(LogLevel::Info, LogCategory::Service, None, None, None, "test");
                    }
                });
            }
        });
        let entries = buffer.poll_since(0, 4000);
        assert_eq!(entries.len(), 4000);
        assert!(entries.windows(2).all(|pair| pair[0].seq + 1 == pair[1].seq));
    }
}
