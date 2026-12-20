use crate::logging::LogEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    SetEnabled { enabled: bool },
    ReloadConfig,
    RestartMihomo,
    PollLogs { since_seq: u64, limit: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Status(ServiceStatus),
    Ok,
    Error(String),
    Logs(Vec<LogEntry>),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub enabled: bool,
    pub mihomo_running: bool,
    pub mihomo_pid: Option<u32>,
    pub mihomo_socks_port: Option<u16>,
    pub mihomo_restarts: u64,
    pub last_error: Option<String>,
    pub auto_doh_warning: Option<String>,
}
