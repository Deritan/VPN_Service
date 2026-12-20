use anyhow::{Context, Result, bail};
use proxy_common::config::MihomoConfig;
use proxy_common::logging::{LogCategory, LogLevel};
use proxy_common::ipc::SocksListenerInfo;
use serde::Deserialize;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};

use crate::AppState;

#[derive(Debug, Clone, Default)]
pub struct MihomoSnapshot {
    pub running: bool,
    pub pid: Option<u32>,
    pub socks_port: Option<u16>,
    pub restarts: u64,
    pub last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MihomoYamlCheck {
    #[serde(rename = "socks-port")]
    socks_port: Option<u16>,
    #[serde(rename = "mixed-port")]
    mixed_port: Option<u16>,
    #[serde(rename = "bind-address")]
    bind_address: Option<String>,
    #[serde(rename = "allow-lan")]
    allow_lan: Option<bool>,
    tun: Option<MihomoTunCheck>,
}

#[derive(Debug, Deserialize)]
struct MihomoTunCheck {
    enable: Option<bool>,
}

struct JobHandle(HANDLE);

unsafe impl Send for JobHandle {}
unsafe impl Sync for JobHandle {}

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub struct MihomoManager {
    state: Mutex<MihomoSnapshot>,
    job: Mutex<Option<JobHandle>>,
    child: Mutex<Option<Child>>,
    restart_notify: Notify,
}

impl Default for MihomoManager {
    fn default() -> Self {
        Self::new()
    }
}

impl MihomoManager {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MihomoSnapshot::default()),
            job: Mutex::new(None),
            child: Mutex::new(None),
            restart_notify: Notify::new(),
        }
    }

    pub fn snapshot(&self) -> MihomoSnapshot {
        self.state.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn request_restart(&self) {
        self.kill_current();
        self.restart_notify.notify_one();
    }

    pub fn stop(&self) {
        self.kill_current();
        if let Ok(mut job_guard) = self.job.lock() {
            *job_guard = None;
        }
        if let Ok(mut st) = self.state.lock() {
            st.running = false;
            st.pid = None;
        }
    }

    fn kill_current(&self) {
        if let Ok(mut child_guard) = self.child.lock()
            && let Some(mut child) = child_guard.take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn ensure_job_object(&self) -> Result<()> {
        let mut job_guard = self
            .job
            .lock()
            .map_err(|_| anyhow::anyhow!("Job lock poisoned"))?;
        if job_guard.is_some() {
            return Ok(());
        }

        let handle = unsafe { CreateJobObjectW(None, None)? };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )?;
        }

        *job_guard = Some(JobHandle(handle));
        Ok(())
    }

    fn assign_to_job(&self, child: &Child) -> Result<()> {
        let job_guard = self
            .job
            .lock()
            .map_err(|_| anyhow::anyhow!("Job lock poisoned"))?;
        let job = job_guard
            .as_ref()
            .context("Job Object не инициализирован")?;
        let proc_handle = HANDLE(child.as_raw_handle() as _);
        unsafe {
            AssignProcessToJobObject(job.0, proc_handle)?;
        }
        Ok(())
    }
}

pub fn validate_mihomo_yaml(config_path: &Path) -> Result<u16> {
    if !config_path.exists() {
        bail!(
            "Файл конфигурации mihomo не найден: {}",
            config_path.display()
        );
    }

    let raw = std::fs::read_to_string(config_path)
        .with_context(|| format!("Не удалось прочитать {}", config_path.display()))?;
    let parsed: MihomoYamlCheck = serde_yaml_ng::from_str(&raw)
        .with_context(|| format!("Ошибка парсинга YAML {}", config_path.display()))?;

    if let Some(tun) = &parsed.tun
        && tun.enable == Some(true)
    {
        bail!("В config.yaml включён TUN (tun.enable: true), что запрещено архитектурой");
    }

    let port = parsed
        .socks_port
        .filter(|&p| p > 0)
        .or_else(|| parsed.mixed_port.filter(|&p| p > 0))
        .context("В config.yaml должен быть задан socks-port или mixed-port > 0")?;

    if let Some(bind) = &parsed.bind_address
        && bind != "127.0.0.1"
        && bind != "localhost"
        && bind != "*"
        && bind != "0.0.0.0"
    {
        bail!("bind-address должен включать 127.0.0.1 (текущее значение: {bind})");
    }

    if parsed.allow_lan == Some(true) && parsed.bind_address.as_deref() == Some("0.0.0.0") {
        // Разрешено, но слушаем локально на 127.0.0.1
    }

    Ok(port)
}

pub(crate) fn resolve_mihomo_paths(cfg: &MihomoConfig, app_config_path: &Path) -> Result<MihomoConfig> {
    let config_path = if app_config_path.is_absolute() {
        app_config_path.to_path_buf()
    } else {
        std::env::current_dir()?.join(app_config_path)
    };
    let base = config_path.parent().context("Config path has no parent directory")?;
    let resolve = |path: &Path| -> PathBuf {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            base.join(path)
        }
    };
    let mut resolved = cfg.clone();
    resolved.exe_path = resolve(&cfg.exe_path);
    resolved.config_path = resolve(&cfg.config_path);
    resolved.working_dir = cfg.working_dir.as_deref().map(resolve);
    Ok(resolved)
}

/// Resolve the UI directory in the same context used by Mihomo.
pub fn resolve_external_ui_path(cfg: &MihomoConfig, app_config_path: &Path) -> Result<Option<PathBuf>> {
    let cfg = resolve_mihomo_paths(cfg, app_config_path)?;
    if cfg.external_ui.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(&cfg.external_ui);
    if path.is_absolute() {
        Ok(Some(path))
    } else {
        Ok(Some(cfg.working_dir.as_deref().or_else(|| cfg.config_path.parent())
            .context("Mihomo config has no parent directory")?.join(path)))
    }
}

fn generate_runtime_yaml(cfg: &MihomoConfig) -> Result<PathBuf> {
    let source = &cfg.config_path;
    let runtime = source.parent().context("Mihomo config has no parent directory")?.join("runtime.config.yaml");
    let source_canonical = std::fs::canonicalize(source)?;
    if runtime.exists() && std::fs::canonicalize(&runtime)? == source_canonical {
        bail!("Runtime Mihomo configuration must not overwrite the source configuration");
    }
    let raw = std::fs::read_to_string(source)?;
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(&raw)?;
    let map = parsed.as_mapping().context("Mihomo configuration must be a YAML mapping")?;
    let socks_port = validate_mihomo_yaml(&runtime).ok().or_else(|| ["socks-port", "mixed-port"].iter().find_map(|name| {
        map.get(serde_yaml_ng::Value::String((*name).into())).and_then(|v| v.as_u64()).and_then(|v| u16::try_from(v).ok()).filter(|&v| v != 0)
    })).unwrap_or(7891);
    let yaml = sanitize_runtime_yaml(&raw, cfg, socks_port)?;
    // Unlink an existing runtime file first, so even a hard link cannot overwrite the source.
    match std::fs::remove_file(&runtime) {
        Ok(()) => {},
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
        Err(e) => return Err(e).with_context(|| format!("Failed to remove {}", runtime.display())),
    }
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&runtime)
        .with_context(|| format!("Failed to create {}", runtime.display()))?;
    file.write_all(yaml.as_bytes())?;
    Ok(runtime)
}

fn is_loopback_listener(entry: &serde_yaml_ng::Value) -> bool {
    let Some(map) = entry.as_mapping() else { return false; };
    if !matches!(map.get("listen").and_then(|v| v.as_str()), Some("127.0.0.1" | "localhost")) {
        return false;
    }
    // Reject alternate address/binding fields and YAML merge keys, regardless of spelling.
    map.keys().all(|key| {
        let Some(key) = key.as_str() else { return false; };
        let normalized: String = key.chars().filter(|c| c.is_ascii_alphanumeric()).flat_map(char::to_lowercase).collect();
        key != "<<" && (key == "listen" || !(normalized.contains("listen") || normalized.contains("bind") || normalized.contains("address") || normalized.contains("interface") || normalized.contains("socket") || normalized.contains("pipe") || matches!(normalized.as_str(), "host" | "addr" | "ip" | "unix")))
    })
}

/// Extract the listeners present in a sanitized runtime configuration.
pub(crate) fn socks_listeners_from_yaml(raw: &str) -> Result<Vec<SocksListenerInfo>> {
    let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw)?;
    let map = yaml.as_mapping().context("Mihomo configuration must be a YAML mapping")?;
    let mut listeners = Vec::new();
    if let Some(port) = map.get("socks-port").and_then(|v| v.as_u64()).and_then(|v| u16::try_from(v).ok()).filter(|&v| v != 0) {
        listeners.push(SocksListenerInfo { name: "Default".into(), port, is_default: true });
    }
    if let Some(entries) = map.get("listeners").and_then(|v| v.as_sequence()) {
        for entry in entries {
            if !matches!(entry.get("type").and_then(|v| v.as_str()), Some("socks" | "mixed")) || !is_loopback_listener(entry) {
                continue;
            }
            if let (Some(name), Some(port)) = (entry.get("name").and_then(|v| v.as_str()), entry.get("port").and_then(|v| v.as_u64()).and_then(|v| u16::try_from(v).ok()).filter(|&v| v != 0)) {
                listeners.push(SocksListenerInfo { name: name.into(), port, is_default: false });
            }
        }
    }
    Ok(listeners)
}

/// Generate the runtime configuration without reading or writing files.
pub(crate) fn sanitize_runtime_yaml(raw: &str, cfg: &MihomoConfig, socks_port: u16) -> Result<String> {
    if socks_port == 0 {
        bail!("SOCKS port must be nonzero");
    }
    let mut yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(raw)?;
    let map = yaml.as_mapping_mut().context("Mihomo configuration must be a YAML mapping")?;
    if map.is_empty() {
        bail!("Mihomo configuration must not be empty");
    }
    let key = |s: &str| serde_yaml_ng::Value::String(s.to_owned());
    let mut ports = std::collections::HashSet::from([socks_port]);
    if let Some(port) = cfg.external_controller.rsplit_once(':').and_then(|(_, port)| port.parse::<u16>().ok()) {
        ports.insert(port);
    }
    let mut names = std::collections::HashSet::new();
    let listeners: Vec<_> = map.get(key("listeners")).and_then(|v| v.as_sequence()).into_iter().flatten().filter_map(|entry| {
        if !is_loopback_listener(entry) { return None; }
        let mapping = entry.as_mapping()?;
        let name = mapping.get(key("name"))?.as_str()?;
        let kind = mapping.get(key("type"))?.as_str()?;
        let port = mapping.get(key("port"))?.as_u64().and_then(|v| u16::try_from(v).ok()).filter(|&v| v != 0)?;
        if name.trim().is_empty() || kind.trim().is_empty() || kind.eq_ignore_ascii_case("tun") || ports.contains(&port) || names.contains(name) { return None; }
        ports.insert(port);
        names.insert(name.to_owned());
        Some(entry.clone())
    }).collect();
    for name in ["port", "mixed-port", "redir-port", "tproxy-port", "listeners", "external-ui-url", "external-ui-name", "external-controller-unix", "external-controller-pipe", "external-controller-tls"] {
        map.remove(key(name));
    }
    map.insert(key("socks-port"), serde_yaml_ng::Value::Number(socks_port.into()));
    if !listeners.is_empty() {
        map.insert(key("listeners"), serde_yaml_ng::Value::Sequence(listeners));
    }
    let port = if cfg.external_controller.is_empty() {
        None
    } else {
        let (host, port) = cfg.external_controller.rsplit_once(':').context("Invalid external controller address")?;
        let port: u16 = port.parse().context("Invalid external controller port")?;
        if !matches!(host, "127.0.0.1" | "localhost") || port == 0 || cfg.controller_secret.is_empty() {
            bail!("External controller requires a loopback address, a nonzero port and a secret");
        }
        Some(port)
    };
    let key = |s: &str| serde_yaml_ng::Value::String(s.to_owned());
    let controller = &cfg.external_controller;
    let home = cfg.working_dir.as_deref().or_else(|| cfg.config_path.parent()).context("Mihomo config has no parent directory")?;
    let ui = (!cfg.external_ui.is_empty()).then(|| PathBuf::from(&cfg.external_ui)).map(|path| if path.is_absolute() { path } else { home.join(path) });
    let ui = ui.as_deref().map(|path| path.to_str().context("UI path is not valid Unicode")).transpose()?.unwrap_or("");
    map.insert(key("external-controller"), key(&controller));
    map.insert(key("secret"), key(&cfg.controller_secret));
    map.insert(key("external-ui"), key(ui));
    map.insert(key("allow-lan"), serde_yaml_ng::Value::Bool(false));
    map.insert(key("bind-address"), key("127.0.0.1"));
    map.insert(key("ipv6"), serde_yaml_ng::Value::Bool(false));
    let mut tun = serde_yaml_ng::Mapping::new();
    tun.insert(key("enable"), serde_yaml_ng::Value::Bool(false));
    map.insert(key("tun"), serde_yaml_ng::Value::Mapping(tun));
    let mut cors = serde_yaml_ng::Mapping::new();
    let origins = port.map(|port| vec![key(&format!("http://127.0.0.1:{port}")), key(&format!("http://localhost:{port}"))]).unwrap_or_default();
    cors.insert(key("allow-origins"), serde_yaml_ng::Value::Sequence(origins));
    cors.insert(key("allow-private-network"), serde_yaml_ng::Value::Bool(false));
    map.insert(key("external-controller-cors"), serde_yaml_ng::Value::Mapping(cors));
    Ok(serde_yaml_ng::to_string(&yaml)?)
}

fn mihomo_command(cfg: &MihomoConfig, runtime_path: &Path) -> Result<Command> {
    let home = cfg.working_dir.as_deref().or_else(|| cfg.config_path.parent()).context("Mihomo config has no parent directory")?;
    let mut cmd = Command::new(&cfg.exe_path);
    cmd.arg("-d").arg(home).arg("-f").arg(runtime_path).current_dir(home);
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    cmd.creation_flags(0x0800_0000);
    Ok(cmd)
}

fn spawn_mihomo(cfg: &MihomoConfig, app_config_path: &Path, manager: &MihomoManager) -> Result<(u32, u16)> {
    let cfg = resolve_mihomo_paths(cfg, app_config_path)?;
    if !cfg.exe_path.exists() {
        bail!("Бинарник mihomo.exe не найден: {}", cfg.exe_path.display());
    }

    let runtime_path = generate_runtime_yaml(&cfg)?;
    let socks_port = validate_mihomo_yaml(&runtime_path)?;
    manager.ensure_job_object()?;

    let mut cmd = mihomo_command(&cfg, &runtime_path)?;

    let child = cmd
        .spawn()
        .with_context(|| format!("Не удалось запустить {}", cfg.exe_path.display()))?;
    let pid = child.id();

    if let Err(e) = manager.assign_to_job(&child) {
        let mut c = child;
        let _ = c.kill();
        return Err(e).context("Не удалось привязать mihomo.exe к Job Object");
    }

    if let Ok(mut guard) = manager.child.lock() {
        *guard = Some(child);
    }

    Ok((pid, socks_port))
}

pub async fn run_supervisor(state: Arc<AppState>) {
    let mut backoff_ms = state.config.load().mihomo.restart_backoff_ms;

    loop {
        let cfg = state.config.load().mihomo.clone();

        let spawn_result = {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            spawn_mihomo(&cfg, &state.config_path, &state.mihomo)
        };
        match spawn_result {
            Ok((pid, socks_port)) => {
                backoff_ms = cfg.restart_backoff_ms;
                if let Ok(mut st) = state.mihomo.state.lock() {
                    st.running = true;
                    st.pid = Some(pid);
                    st.socks_port = Some(socks_port);
                    st.last_error = None;
                }
                state.log(
                    LogLevel::Info,
                    LogCategory::Mihomo,
                    Some(pid),
                    Some("mihomo.exe".into()),
                    None,
                    format!("Запущен mihomo.exe (PID {pid}, SOCKS5 порт {socks_port})"),
                );

                // Ожидание завершения процесса или запроса на перезапуск
                loop {
                    tokio::select! {
                        _ = state.mihomo.restart_notify.notified() => {
                            state.log(
                                LogLevel::Info,
                                LogCategory::Mihomo,
                                Some(pid),
                                Some("mihomo.exe".into()),
                                None,
                                "Перезапуск mihomo.exe по запросу",
                            );
                            break;
                        }
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {
                            let exited = {
                                let mut guard = state.mihomo.child.lock().unwrap();
                                match guard.as_mut() {
                                    Some(c) => match c.try_wait() {
                                        Ok(Some(status)) => {
                                            *guard = None;
                                            Some(format!("Процесс завершился с кодом: {status}"))
                                        }
                                        Ok(None) => None,
                                        Err(e) => {
                                            *guard = None;
                                            Some(format!("Ошибка проверки статуса: {e}"))
                                        }
                                    },
                                    None => Some("Процесс остановлен".into()),
                                }
                            };

                            if let Some(reason) = exited {
                                if let Ok(mut st) = state.mihomo.state.lock() {
                                    st.running = false;
                                    st.pid = None;
                                    st.restarts += 1;
                                    st.last_error = Some(reason.clone());
                                }
                                state.log(
                                    LogLevel::Warn,
                                    LogCategory::Mihomo,
                                    Some(pid),
                                    Some("mihomo.exe".into()),
                                    None,
                                    reason,
                                );
                                break;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                let err_msg = format!("{e:#}");
                if let Ok(mut st) = state.mihomo.state.lock() {
                    st.running = false;
                    st.pid = None;
                    st.last_error = Some(err_msg.clone());
                }
                state.log(
                    LogLevel::Error,
                    LogCategory::Mihomo,
                    None,
                    Some("mihomo.exe".into()),
                    None,
                    format!("Ошибка запуска mihomo.exe: {err_msg}"),
                );
            }
        }

        if !cfg.auto_restart {
            tokio::select! {
                _ = state.mihomo.restart_notify.notified() => {},
            }
        } else {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                _ = state.mihomo.restart_notify.notified() => {
                    backoff_ms = cfg.restart_backoff_ms;
                }
            }
            backoff_ms = (backoff_ms * 2).min(cfg.max_restart_backoff_ms.max(1000));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_selects_socks_and_removes_other_listeners() {
        let cfg = MihomoConfig { controller_secret: "test-secret".into(), ..MihomoConfig::default() };
        let raw = "socks-port: 10808\nmixed-port: 10809\nport: 7890\nredir-port: 7891\ntproxy-port: 7892\nlisteners: [{name: other}]\nexternal-ui-url: https://example.com/ui\nexternal-ui-name: other\nexternal-controller-unix: /tmp/controller\nexternal-controller-pipe: pipe\nexternal-controller-tls: '0.0.0.0:9443'\nrules: [MATCH,DIRECT]\n";
        let output = sanitize_runtime_yaml(raw, &cfg, 10808).unwrap();
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&output).unwrap();
        assert_eq!(yaml["socks-port"].as_u64(), Some(10808));
        for name in ["mixed-port", "port", "redir-port", "tproxy-port", "listeners", "external-ui-url", "external-ui-name", "external-controller-unix", "external-controller-pipe", "external-controller-tls"] {
            assert!(yaml.get(name).is_none(), "{name} remains");
        }
        assert!(yaml.get("rules").is_some());
        assert_eq!(yaml["tun"]["enable"].as_bool(), Some(false));
        assert_eq!(yaml["allow-lan"].as_bool(), Some(false));
    }

    #[test]
    fn sanitizer_preserves_safe_listeners_and_extracts_socks_and_mixed() {
        let cfg = MihomoConfig { external_controller: "127.0.0.1:9090".into(), controller_secret: "test-secret".into(), ..MihomoConfig::default() };
        let raw = r#"
socks-port: 7891
listeners:
  - {name: selected, type: socks, port: 1765, proxy: node, listen: 127.0.0.1, udp: true, users: [{username: x, password: y}], custom: keep}
  - {name: mixed, type: mixed, port: 7892, listen: localhost}
  - {name: web, type: http, port: 7893, listen: 127.0.0.1, proxy: node}
  - {name: default-conflict, type: socks, port: 7891, listen: 127.0.0.1}
  - {name: controller-conflict, type: socks, port: 9090, listen: 127.0.0.1}
  - {name: duplicate, type: socks, port: 1765, listen: 127.0.0.1}
  - {name: external, type: socks, port: 7894, listen: 0.0.0.0}
  - {name: bypass, type: socks, port: 7895, listen: 127.0.0.1, listen_address: 0.0.0.0}
  - {name: missing, type: socks, port: 7896}
  - {name: virtual, type: tun, port: 7897, listen: 127.0.0.1}
"#;
        let output = sanitize_runtime_yaml(raw, &cfg, 7891).unwrap();
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&output).unwrap();
        let listeners = yaml["listeners"].as_sequence().unwrap();
        assert_eq!(listeners.len(), 3);
        assert_eq!(listeners[0]["users"][0]["username"].as_str(), Some("x"));
        assert_eq!(listeners[0]["custom"].as_str(), Some("keep"));
        assert_eq!(listeners[2]["type"].as_str(), Some("http"));
        assert_eq!(socks_listeners_from_yaml(&output).unwrap(), vec![
            SocksListenerInfo { name: "Default".into(), port: 7891, is_default: true },
            SocksListenerInfo { name: "selected".into(), port: 1765, is_default: false },
            SocksListenerInfo { name: "mixed".into(), port: 7892, is_default: false },
        ]);
    }

    #[test]
    fn sanitizer_uses_requested_port_and_rejects_invalid_input() {
        let cfg = MihomoConfig { controller_secret: "test-secret".into(), ..MihomoConfig::default() };
        let output = sanitize_runtime_yaml("socks-port: 0\nmixed-port: 10809\n", &cfg, 10810).unwrap();
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&output).unwrap();
        assert_eq!(yaml["socks-port"].as_u64(), Some(10810));
        assert!(sanitize_runtime_yaml("{}", &cfg, 0).is_err());
        assert!(sanitize_runtime_yaml("{}", &cfg, 10810).is_err());
        assert!(sanitize_runtime_yaml("[]", &cfg, 10810).is_err());
    }

    #[test]
    fn resolve_paths_relative_to_app_config_without_mutating_it() {
        let base = std::env::temp_dir().join("portable-vpn");
        let cfg = MihomoConfig {
            exe_path: PathBuf::from("mihomo/mihomo.exe"),
            config_path: PathBuf::from("mihomo/config.yaml"),
            working_dir: Some(PathBuf::from("mihomo")),
            ..MihomoConfig::default()
        };
        let resolved = resolve_mihomo_paths(&cfg, &base.join("config.toml")).unwrap();
        assert_eq!(resolved.exe_path, base.join("mihomo/mihomo.exe"));
        assert_eq!(resolved.config_path, base.join("mihomo/config.yaml"));
        assert_eq!(resolved.working_dir, Some(base.join("mihomo")));
        assert_eq!(cfg.exe_path, PathBuf::from("mihomo/mihomo.exe"));
        assert_eq!(cfg.config_path, PathBuf::from("mihomo/config.yaml"));
        assert_eq!(cfg.working_dir, Some(PathBuf::from("mihomo")));
    }

    #[test]
    fn resolve_paths_preserves_absolute_paths_and_handles_relative_config() {
        let absolute = std::env::temp_dir().join("external");
        let cfg = MihomoConfig {
            exe_path: absolute.join("mihomo.exe"),
            config_path: PathBuf::from("config.yaml"),
            working_dir: None,
            ..MihomoConfig::default()
        };
        let resolved = resolve_mihomo_paths(&cfg, Path::new("portable/config.toml")).unwrap();
        assert_eq!(resolved.exe_path, cfg.exe_path);
        assert_eq!(resolved.config_path, std::env::current_dir().unwrap().join("portable/config.yaml"));
        assert_eq!(resolved.working_dir, None);
    }

    #[test]
    fn runtime_yaml_preserves_source_and_overrides_controller_settings() {
        let dir = std::env::temp_dir().join(format!("mihomo-runtime-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("config.yaml");
        let raw = "mixed-port: 10809\nallow-lan: true\nbind-address: 0.0.0.0\nipv6: true\ntun:\n  enable: true\n  stack: system\nproxies:\n  - name: example\n    type: direct\nrules:\n  - DOMAIN,example.com,DIRECT\n  - MATCH,example\nexternal-controller: 0.0.0.0:9090\nsecret: old\nexternal-controller-cors:\n  allow-origins: ['*']\n  allow-private-network: true\n";
        std::fs::write(&source, raw).unwrap();
        let cfg = MihomoConfig { config_path: source.clone(), working_dir: Some(dir.clone()), external_controller: "localhost:9090".into(), external_ui: "ui".into(), controller_secret: "test-secret".into(), ..MihomoConfig::default() };
        let runtime = generate_runtime_yaml(&cfg).unwrap();
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&source).unwrap(), raw);
        assert_eq!(yaml["proxies"][0]["name"].as_str(), Some("example"));
        assert_eq!(yaml["rules"].as_sequence().unwrap(), &vec![serde_yaml_ng::Value::String("DOMAIN,example.com,DIRECT".into()), serde_yaml_ng::Value::String("MATCH,example".into())]);
        assert_eq!(validate_mihomo_yaml(&runtime).unwrap(), 10809);
        assert_eq!(yaml["allow-lan"].as_bool(), Some(false));
        assert_eq!(yaml["bind-address"].as_str(), Some("127.0.0.1"));
        assert_eq!(yaml["ipv6"].as_bool(), Some(false));
        assert_eq!(yaml["tun"]["enable"].as_bool(), Some(false));
        assert_eq!(yaml["tun"].as_mapping().unwrap().len(), 1);
        assert_eq!(yaml["external-controller"].as_str(), Some("localhost:9090"));
        assert_eq!(yaml["external-ui"].as_str(), dir.join("ui").to_str());
        assert_eq!(yaml["external-controller-cors"]["allow-private-network"].as_bool(), Some(false));
        let origins = yaml["external-controller-cors"]["allow-origins"].as_sequence().unwrap();
        assert_eq!(origins, &vec![serde_yaml_ng::Value::String("http://127.0.0.1:9090".into()), serde_yaml_ng::Value::String("http://localhost:9090".into())]);
        assert_eq!(yaml["secret"].as_str(), Some("test-secret"));
        assert_eq!(resolve_external_ui_path(&cfg, &dir.join("app.toml")).unwrap(), Some(dir.join("ui")));
        let cmd = mihomo_command(&cfg, &runtime).unwrap();
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), vec![std::ffi::OsStr::new("-d"), dir.as_os_str(), std::ffi::OsStr::new("-f"), runtime.as_os_str()]);
        assert_eq!(cmd.get_current_dir(), Some(dir.as_path()));
        std::fs::remove_file(runtime).unwrap();
        std::fs::remove_file(source).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn runtime_yaml_rejects_source_collision() {
        let dir = std::env::temp_dir().join(format!("mihomo-collision-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("runtime.config.yaml");
        std::fs::write(&source, "mixed-port: 10809\n").unwrap();
        let cfg = MihomoConfig { config_path: source.clone(), ..MihomoConfig::default() };
        assert!(generate_runtime_yaml(&cfg).is_err());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), "mixed-port: 10809\n");
        std::fs::remove_file(source).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn accepts_localhost_bind() {
        let path = std::env::temp_dir().join(format!("mihomo-localhost-{}.yaml", std::process::id()));
        std::fs::write(&path, "socks-port: 10808\nbind-address: localhost\n").unwrap();
        assert_eq!(validate_mihomo_yaml(&path).unwrap(), 10808);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_unprotected_controller() {
        let dir = std::env::temp_dir().join(format!("mihomo-controller-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("config.yaml");
        std::fs::write(&source, "socks-port: 10808\n").unwrap();
        let mut cfg = MihomoConfig { config_path: source.clone(), external_controller: "127.0.0.1:9090".into(), ..MihomoConfig::default() };
        assert!(generate_runtime_yaml(&cfg).is_err());
        cfg.controller_secret = "secret".into();
        cfg.external_controller = "0.0.0.0:9090".into();
        assert!(generate_runtime_yaml(&cfg).is_err());
        std::fs::remove_file(source).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn reject_tun_in_mihomo_yaml() {
        let dir = std::env::temp_dir();
        let path = dir.join("test_mihomo_tun.yaml");
        std::fs::write(&path, "socks-port: 10808\ntun:\n  enable: true\n").unwrap();
        let res = validate_mihomo_yaml(&path);
        let _ = std::fs::remove_file(&path);
        assert!(res.is_err());
    }

    #[test]
    fn accept_valid_socks_mihomo_yaml() {
        let dir = std::env::temp_dir();
        let path = dir.join("test_mihomo_ok.yaml");
        std::fs::write(&path, "mixed-port: 10809\nbind-address: 127.0.0.1\n").unwrap();
        let res = validate_mihomo_yaml(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(res.unwrap(), 10809);
    }
}
