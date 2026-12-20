use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Ошибка чтения файла конфигурации {0}: {1}")]
    Io(PathBuf, #[source] std::io::Error),
    #[error("Ошибка парсинга TOML конфигурации: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("Ошибка сериализации TOML конфигурации: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("Некорректная конфигурация: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_pipe_name")]
    pub pipe_name: String,
    #[serde(default)]
    pub adapters: Vec<String>,
    #[serde(default)]
    pub mihomo: MihomoConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub dns: DnsConfig,
}

fn default_enabled() -> bool {
    true
}

fn default_pipe_name() -> String {
    crate::DEFAULT_PIPE_NAME.to_string()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            enabled: default_enabled(),
            pipe_name: default_pipe_name(),
            adapters: Vec::new(),
            mihomo: MihomoConfig::default(),
            rules: RulesConfig::default(),
            dns: DnsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Адрес вышестоящего DNS-сервера (DNS-over-TCP через SOCKS5 mihomo) для PROXY-процессов.
    #[serde(default = "default_proxy_upstream")]
    pub proxy_upstream: SocketAddrV4,
    /// Максимум записей в каждой из изолированных RAM-кэшей (PROXY / DIRECT).
    #[serde(default = "default_dns_cache_entries")]
    pub cache_max_entries: usize,
}

fn default_proxy_upstream() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)
}

fn default_dns_cache_entries() -> usize {
    2048
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            proxy_upstream: default_proxy_upstream(),
            cache_max_entries: default_dns_cache_entries(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoConfig {
    pub exe_path: PathBuf,
    pub config_path: PathBuf,
    pub working_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub auto_restart: bool,
    #[serde(default = "default_restart_backoff_ms")]
    pub restart_backoff_ms: u64,
    #[serde(default = "default_max_restart_backoff_ms")]
    pub max_restart_backoff_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_restart_backoff_ms() -> u64 {
    1000
}

fn default_max_restart_backoff_ms() -> u64 {
    30_000
}

impl Default for MihomoConfig {
    fn default() -> Self {
        Self {
            exe_path: PathBuf::from(r"C:\Program Files\Mihomo\mihomo.exe"),
            config_path: PathBuf::from(r"C:\Program Files\Mihomo\config.yaml"),
            working_dir: Some(PathBuf::from(r"C:\Program Files\Mihomo")),
            auto_restart: true,
            restart_backoff_ms: default_restart_backoff_ms(),
            max_restart_backoff_ms: default_max_restart_backoff_ms(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_true")]
    pub inherit_children: bool,
    #[serde(default)]
    pub entries: Vec<RuleEntry>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            inherit_children: true,
            entries: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    ExeName,
    ExePath,
    Folder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    Proxy,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleEntry {
    pub kind: RuleKind,
    pub pattern: String,
    pub action: RuleAction,
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Io(path.to_path_buf(), e))?;
        let cfg: Self = toml::from_str(&content)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let content = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| ConfigError::Io(path.to_path_buf(), e))?;
        }
        std::fs::write(path, content).map_err(|e| ConfigError::Io(path.to_path_buf(), e))?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.pipe_name.starts_with(r"\\.\pipe\") {
            return Err(ConfigError::Validation(
                "pipe_name должен начинаться с \\\\.\\pipe\\".into(),
            ));
        }
        if self.mihomo.restart_backoff_ms == 0 {
            return Err(ConfigError::Validation(
                "restart_backoff_ms должен быть > 0".into(),
            ));
        }
        if self.dns.cache_max_entries == 0 {
            return Err(ConfigError::Validation(
                "dns.cache_max_entries должен быть > 0".into(),
            ));
        }
        if self.dns.proxy_upstream.port() == 0 {
            return Err(ConfigError::Validation(
                "dns.proxy_upstream должен содержать ненулевой порт (например 1.1.1.1:53)".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_default_and_example_config() {
        let def = AppConfig::default();
        assert!(def.validate().is_ok());

        let sample = r#"
enabled = true
pipe_name = '\\.\pipe\VpnServiceControl'

[mihomo]
exe_path = "C:\\Program Files\\Mihomo\\mihomo.exe"
config_path = "C:\\Program Files\\Mihomo\\config.yaml"

[rules]
inherit_children = true

[dns]
# DNS-over-TCP через SOCKS5 mihomo для PROXY-процессов
proxy_upstream = "1.1.1.1:53"
cache_max_entries = 2048

[[rules.entries]]
kind = "exe_name"
pattern = "chrome.exe"
action = "proxy"
"#;
        let parsed: AppConfig = toml::from_str(sample).expect("valid toml");
        assert!(parsed.validate().is_ok());
        assert_eq!(parsed.dns.proxy_upstream.to_string(), "1.1.1.1:53");
        assert_eq!(parsed.dns.cache_max_entries, 2048);
        assert_eq!(parsed.rules.entries.len(), 1);
    }
}
