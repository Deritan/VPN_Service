use anyhow::{Context, Result, bail};
use proxy_common::config::MihomoConfig;
use proxy_common::logging::{LogCategory, LogLevel};
use serde::Deserialize;
use std::os::windows::io::AsRawHandle;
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

fn resolve_mihomo_paths(cfg: &MihomoConfig, app_config_path: &Path) -> Result<MihomoConfig> {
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

fn spawn_mihomo(cfg: &MihomoConfig, app_config_path: &Path, manager: &MihomoManager) -> Result<(u32, u16)> {
    let cfg = resolve_mihomo_paths(cfg, app_config_path)?;
    if !cfg.exe_path.exists() {
        bail!("Бинарник mihomo.exe не найден: {}", cfg.exe_path.display());
    }

    let socks_port = validate_mihomo_yaml(&cfg.config_path)?;
    manager.ensure_job_object()?;

    let mut cmd = Command::new(&cfg.exe_path);
    cmd.arg("-f").arg(&cfg.config_path);
    if let Some(dir) = &cfg.working_dir {
        cmd.current_dir(dir);
    } else if let Some(parent) = cfg.config_path.parent() {
        cmd.current_dir(parent);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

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

        match spawn_mihomo(&cfg, &state.config_path, &state.mihomo) {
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
