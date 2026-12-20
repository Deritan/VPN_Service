use crate::config::{RuleEntry, RulesConfig};
use crate::logging::LogEntry;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcRequest {
    GetStatus,
    StopPortable,
    GetControllerInfo,
    GetSubscription,
    UpdateSubscriptionSettings { url: String, auto_update_hours: u32 },
    RefreshSubscription,
    SetEnabled { enabled: bool },
    ReloadConfig,
    GetRules,
    UpdateRules { entries: Vec<RuleEntry>, inherit_children: bool },
    ListRunningProcesses,
    ListAdapters,
    ListSocksListeners,
    UpdateAdapters { adapters: Vec<String> },
    RestartMihomo,
    PollLogs { since_seq: u64, limit: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IpcResponse {
    Status(ServiceStatus),
    ControllerInfo(ControllerInfo),
    SubscriptionStatus(SubscriptionStatus),
    Ok,
    Error(String),
    Logs(Vec<LogEntry>),
    Rules(RulesConfig),
    RunningProcesses(Vec<RunningProcess>),
    Adapters(Vec<AdapterInfo>),
    SocksListeners(Vec<SocksListenerInfo>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocksListenerInfo {
    pub name: String,
    pub port: u16,
    pub is_default: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionStatus {
    pub url: String,
    pub auto_update_hours: u32,
    pub last_updated_unix: u64,
    pub updating: bool,
    pub last_error: Option<String>,
    pub user_info: Option<SubscriptionUserInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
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
    #[serde(default)]
    pub portable: bool,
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
    fn stop_portable_ipc_roundtrip() {
        let encoded = serde_json::to_string(&IpcRequest::StopPortable).unwrap();
        assert!(matches!(serde_json::from_str::<IpcRequest>(&encoded).unwrap(), IpcRequest::StopPortable));
        let mut value = serde_json::to_value(ServiceStatus::default()).unwrap();
        value.as_object_mut().unwrap().remove("portable");
        let status: ServiceStatus = serde_json::from_value(value).unwrap();
        assert!(!status.portable);
    }

    #[test]
    fn socks_listeners_ipc_roundtrip() {
        let request = serde_json::to_string(&IpcRequest::ListSocksListeners).unwrap();
        assert!(matches!(serde_json::from_str::<IpcRequest>(&request).unwrap(), IpcRequest::ListSocksListeners));
        let listeners = vec![SocksListenerInfo { name: "node".into(), port: 1080, is_default: false }];
        let encoded = serde_json::to_string(&IpcResponse::SocksListeners(listeners.clone())).unwrap();
        assert!(matches!(serde_json::from_str::<IpcResponse>(&encoded).unwrap(), IpcResponse::SocksListeners(decoded) if decoded == listeners));
    }

    #[test]
    fn subscription_ipc_roundtrip() {
        let requests = [
            IpcRequest::GetSubscription,
            IpcRequest::UpdateSubscriptionSettings { url: "https://example.com/sub".into(), auto_update_hours: 12 },
            IpcRequest::RefreshSubscription,
        ];
        for request in requests {
            let encoded = serde_json::to_string(&request).unwrap();
            let decoded: IpcRequest = serde_json::from_str(&encoded).unwrap();
            assert_eq!(serde_json::to_string(&decoded).unwrap(), encoded);
        }
        let status = SubscriptionStatus {
            url: "https://example.com/sub".into(),
            auto_update_hours: 12,
            last_updated_unix: 123,
            updating: true,
            last_error: None,
            user_info: Some(SubscriptionUserInfo { upload: Some(10), download: None, total: Some(100), expire: None }),
        };
        let encoded = serde_json::to_string(&IpcResponse::SubscriptionStatus(status.clone())).unwrap();
        match serde_json::from_str::<IpcResponse>(&encoded).unwrap() {
            IpcResponse::SubscriptionStatus(decoded) => assert_eq!(decoded, status),
            _ => panic!("unexpected response"),
        }
    }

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
