use crate::config::{RuleEntry, RulesConfig};
use crate::logging::LogEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    SetEnabled { enabled: bool },
    ReloadConfig,
    GetRules,
    UpdateRules { entries: Vec<RuleEntry>, inherit_children: bool },
    ListRunningProcesses,
    ListAdapters,
    UpdateAdapters { adapters: Vec<String> },
    RestartMihomo,
    PollLogs { since_seq: u64, limit: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Status(ServiceStatus),
    Ok,
    Error(String),
    Logs(Vec<LogEntry>),
    Rules(RulesConfig),
    RunningProcesses(Vec<RunningProcess>),
    Adapters(Vec<AdapterInfo>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub device_name: String,
    pub friendly_name: String,
    pub description: String,
    pub is_up: bool,
    pub is_selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningProcess {
    pub sample_pid: u32,
    pub exe_name: String,
    pub exe_path: Option<String>,
    pub is_proxied: bool,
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
