use crate::config::{RuleEntry, RulesConfig};
use crate::logging::LogEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    GetControllerInfo,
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
    ControllerInfo(ControllerInfo),
    Ok,
    Error(String),
    Logs(Vec<LogEntry>),
    Rules(RulesConfig),
    RunningProcesses(Vec<RunningProcess>),
    Adapters(Vec<AdapterInfo>),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ControllerInfo {
    pub controller_url: String,
    pub ui_url: String,
    pub secret: String,
    pub ui_installed: bool,
    pub ui_dir: String,
}

impl std::fmt::Debug for ControllerInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerInfo")
            .field("controller_url", &self.controller_url)
            .field("ui_url", &self.ui_url)
            .field("secret", &"[REDACTED]")
            .field("ui_installed", &self.ui_installed)
            .field("ui_dir", &self.ui_dir)
            .finish()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn controller_info_debug_redacts_secret() {
        let info = ControllerInfo {
            controller_url: "http://127.0.0.1:9090".into(),
            ui_url: "http://127.0.0.1:9090/ui/".into(),
            secret: "test-secret".into(),
            ui_installed: true,
            ui_dir: "zashboard".into(),
        };
        for output in [format!("{info:?}"), format!("{:#?}", IpcResponse::ControllerInfo(info))] {
            assert!(!output.contains("test-secret"));
            assert!(output.contains("[REDACTED]"));
            assert!(output.contains("127.0.0.1:9090"));
        }
    }

    #[test]
    fn controller_info_roundtrip_includes_secret() {
        let response = IpcResponse::ControllerInfo(ControllerInfo {
            controller_url: "http://127.0.0.1:9090".into(),
            ui_url: "http://127.0.0.1:9090/ui/".into(),
            secret: "test-secret".into(),
            ui_installed: true,
            ui_dir: "zashboard".into(),
        });
        let encoded = toml::to_string(&response).unwrap();
        let decoded: IpcResponse = toml::from_str(&encoded).unwrap();
        match decoded {
            IpcResponse::ControllerInfo(info) => {
                assert_eq!(info.controller_url, "http://127.0.0.1:9090");
                assert_eq!(info.ui_url, "http://127.0.0.1:9090/ui/");
                assert_eq!(info.secret, "test-secret");
                assert!(info.ui_installed);
                assert_eq!(info.ui_dir, "zashboard");
            }
            _ => panic!("unexpected response"),
        }
    }
}
