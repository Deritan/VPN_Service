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
    #[serde(default)]
    pub subscription: SubscriptionConfig,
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
            subscription: SubscriptionConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SubscriptionConfig {
    pub url: String,
    pub auto_update_hours: u32,
    pub last_updated_unix: u64,
    pub user_agent: String,
}

impl Default for SubscriptionConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            auto_update_hours: 0,
            last_updated_unix: 0,
            user_agent: "clash.meta".into(),
        }
    }
}

impl SubscriptionConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.url.is_empty() {
            let valid = url::Url::parse(&self.url).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https") && url.host().is_some()
            });
            if !valid {
                return Err(ConfigError::Validation(
                    "subscription.url must be empty or an HTTP(S) URL with a host".into(),
                ));
            }
        }
        Ok(())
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
    #[serde(default = "default_external_controller")]
    pub external_controller: String,
    #[serde(default = "default_external_ui")]
    pub external_ui: String,
    #[serde(default)]
    pub controller_secret: String,
    #[serde(default = "default_true")]
    pub auto_restart: bool,
    #[serde(default = "default_restart_backoff_ms")]
    pub restart_backoff_ms: u64,
    #[serde(default = "default_max_restart_backoff_ms")]
    pub max_restart_backoff_ms: u64,
}

fn default_external_controller() -> String {
    "127.0.0.1:9090".into()
}

fn default_external_ui() -> String {
    "ui".into()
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
            external_controller: default_external_controller(),
            external_ui: default_external_ui(),
            controller_secret: String::new(),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socks_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
}

impl RulesConfig {
    pub fn normalize_and_validate(&mut self) -> Result<(), ConfigError> {
        for entry in &mut self.entries {
            if entry.pattern.trim().is_empty() || entry.pattern.contains('\0') {
                return Err(ConfigError::Validation("Rule patterns must not be empty or contain NUL".into()));
            }
            if entry.socks_port == Some(0) {
                return Err(ConfigError::Validation("Rule socks_port must be nonzero".into()));
            }
            entry.domains = entry.domains.iter()
                .filter_map(|domain| crate::rules::normalize_domain_pattern(domain))
                .collect();
            entry.domains.sort_unstable();
            entry.domains.dedup();
        }
        Ok(())
    }
}

impl AppConfig {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content =
            std::fs::read_to_string(path).map_err(|e| ConfigError::Io(path.to_path_buf(), e))?;
        let mut cfg: Self = toml::from_str(&content)?;
        cfg.rules.normalize_and_validate()?;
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
        self.subscription.validate()?;
        self.rules.clone().normalize_and_validate()?;
        if !self.pipe_name.starts_with(r"\\.\pipe\") {
            return Err(ConfigError::Validation(
                "pipe_name должен начинаться с \\\\.\\pipe\\".into(),
            ));
        }
        let valid_controller = self.mihomo.external_controller.rsplit_once(':')
            .is_some_and(|(host, port)| {
                (host == "127.0.0.1" || host == "localhost")
                    && port.parse::<u16>().is_ok_and(|port| port != 0)
            });
        if !valid_controller {
            return Err(ConfigError::Validation(
                "mihomo.external_controller must use 127.0.0.1 or localhost and a nonzero port".into(),
            ));
        }
        if self.mihomo.external_ui.trim().is_empty() {
            return Err(ConfigError::Validation(
                "mihomo.external_ui must not be empty".into(),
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
    fn rule_fields_default_normalize_and_validate() {
        let mut rules: RulesConfig = toml::from_str("[[entries]]\nkind = 'exe_name'\npattern = 'app.exe'\naction = 'proxy'\n").unwrap();
        assert_eq!(rules.entries[0].socks_port, None);
        assert!(rules.entries[0].domains.is_empty());
        rules.entries[0].socks_port = Some(7891);
        rules.entries[0].domains = vec![" Example.COM. ".into(), "example.com".into(), "bad..Example".into(), "  ".into(), ".".into()];
        rules.normalize_and_validate().unwrap();
        assert_eq!(rules.entries[0].domains, ["bad..example", "example.com"]);
        let decoded: RulesConfig = toml::from_str(&toml::to_string(&rules).unwrap()).unwrap();
        assert_eq!(decoded.entries, rules.entries);
        rules.entries[0].socks_port = Some(0);
        assert!(rules.normalize_and_validate().is_err());
        rules.entries[0].socks_port = None;
        rules.entries[0].domains = vec!["bad..example".into()];
        assert!(rules.normalize_and_validate().is_ok());
    }

    #[test]
    fn subscription_defaults_roundtrip_and_url_validation() {
        let mut config: AppConfig = toml::from_str("").unwrap();
        assert_eq!(config.subscription, SubscriptionConfig::default());
        assert_eq!(config.subscription.user_agent, "clash.meta");
        let partial: SubscriptionConfig = toml::from_str("url = 'https://example.com/sub' ").unwrap();
        assert_eq!(partial.auto_update_hours, 0);
        assert_eq!(partial.last_updated_unix, 0);
        assert_eq!(partial.user_agent, "clash.meta");
        for url in ["", "http://example.com/path", "https://example.com/sub?token=abc", "https://[::1]/"] {
            config.subscription.url = url.into();
            assert!(config.validate().is_ok(), "{url}");
            let decoded: AppConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
            assert_eq!(decoded.subscription, config.subscription);
        }
        for url in ["not a url", "ftp://example.com", "file:///config.yaml", "http://", "https://:443/"] {
            config.subscription.url = url.into();
            assert!(config.validate().is_err(), "{url}");
        }
    }

    #[test]
    fn controller_configuration_validation_and_roundtrip() {
        let mut config = AppConfig::default();
        assert_eq!(config.mihomo.external_controller, "127.0.0.1:9090");
        assert_eq!(config.mihomo.external_ui, "ui");
        config.mihomo.external_controller = "localhost:9090".into();
        config.mihomo.external_ui = "zashboard".into();
        assert!(config.validate().is_ok());
        let encoded = toml::to_string(&config).unwrap();
        let decoded: AppConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded.mihomo.external_controller, config.mihomo.external_controller);
        assert_eq!(decoded.mihomo.external_ui, config.mihomo.external_ui);
        for address in ["0.0.0.0:9090", "127.0.0.2:9090", "127.0.0.1:0", "localhost.evil:9090", "localhost:65536", "localhost"] {
            config.mihomo.external_controller = address.into();
            assert!(config.validate().is_err(), "{address}");
        }
        config.mihomo.external_controller = default_external_controller();
        config.mihomo.external_ui = String::new();
        assert!(config.validate().is_err());
    }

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
