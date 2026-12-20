use anyhow::{Context, Result, bail};
use proxy_common::config::MihomoConfig;
use proxy_common::ipc::{SubscriptionStatus, SubscriptionUserInfo};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex as AsyncMutex;

use crate::{AppState, mihomo};

const MAX_BYTES: usize = 5 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const TEST_TIMEOUT: Duration = Duration::from_secs(15);
static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Default)]
pub struct SubscriptionManager {
    update_lock: AsyncMutex<()>,
    status: Mutex<SubscriptionStatus>,
}

impl SubscriptionManager {
    pub fn new() -> Self { Self::default() }

    pub fn status(&self, config: &proxy_common::config::SubscriptionConfig) -> SubscriptionStatus {
        let mut status = self.status.lock().map(|s| s.clone()).unwrap_or_default();
        status.url = config.url.clone();
        status.auto_update_hours = config.auto_update_hours;
        status.last_updated_unix = config.last_updated_unix;
        status
    }

    pub async fn update(&self, state: &AppState) -> Result<()> {
        let _guard = self.update_lock.try_lock().map_err(|_| anyhow::anyhow!("Subscription update is already in progress"))?;
        if let Ok(mut s) = self.status.lock() { s.updating = true; }
        let result = update_inner(state).await;
        if let Ok(mut s) = self.status.lock() {
            s.updating = false;
            match &result {
                Ok(info) => {
                    s.last_error = None;
                    s.user_info = info.clone();
                }
                Err(e) => s.last_error = Some(format!("{e:#}")),
            }
        }
        if let Err(error) = &result {
            state.log(proxy_common::logging::LogLevel::Warn, proxy_common::logging::LogCategory::Mihomo, None, None, None, format!("Subscription update failed: {error:#}"));
        }
        result.map(|_| ())
    }
}

fn parse_userinfo(value: &str) -> SubscriptionUserInfo {
    let mut info = SubscriptionUserInfo::default();
    for pair in value.split(';') {
        let Some((key, value)) = pair.trim().split_once('=') else { continue };
        let Ok(value) = value.trim().parse::<u64>() else { continue };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = Some(value),
            "download" => info.download = Some(value),
            "total" => info.total = Some(value),
            "expire" => info.expire = Some(value),
            _ => {},
        }
    }
    info
}

struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.0); }
}

fn stage_file(parent: &Path, bytes: &[u8]) -> Result<TempFile> {
    use std::io::Write;
    for _ in 0..100 {
        let id = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".subscription-{}-{id}.tmp", std::process::id()));
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let temp = TempFile(path);
                file.write_all(bytes)?;
                file.sync_all()?;
                return Ok(temp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("Cannot create a unique subscription temporary file")
}

fn stage_candidate(parent: &Path, bytes: &[u8]) -> Result<TempFile> {
    use std::io::Write;
    let path = parent.join("runtime.config.yaml.candidate");
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path)
        .context("Cannot create subscription candidate")?;
    let temp = TempFile(path);
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(temp)
}

fn replace_file(from: &Path, to: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) }
        .context("Failed to replace configuration file")
}

async fn download(url: &str, user_agent: &str) -> Result<(String, Option<SubscriptionUserInfo>)> {
    let parsed = reqwest::Url::parse(url).context("Invalid subscription URL")?;
    if !matches!(parsed.scheme(), "http" | "https") { bail!("Subscription URL must use HTTP or HTTPS"); }
    let client = reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).timeout(HTTP_TIMEOUT).redirect(reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 || !matches!(attempt.url().scheme(), "http" | "https") { attempt.stop() } else { attempt.follow() }
    })).no_proxy().build()?;
    // Do not include the URL in errors: it commonly contains credentials or tokens.
    let mut response = client.get(parsed).header(reqwest::header::USER_AGENT, user_agent).send().await.map_err(|e| e.without_url()).context("Subscription download failed")?.error_for_status().map_err(|e| e.without_url()).context("Subscription server returned an error")?;
    if !response.status().is_success() { bail!("Subscription server returned an unexpected redirect"); }
    if response.content_length().is_some_and(|n| n > MAX_BYTES as u64) { bail!("Subscription exceeds 5 MiB"); }
    let info = response.headers().get("subscription-userinfo").and_then(|v| v.to_str().ok()).map(parse_userinfo);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.without_url()).context("Subscription download failed")? {
        if chunk.len() > MAX_BYTES.saturating_sub(body.len()) { bail!("Subscription exceeds 5 MiB"); }
        body.extend_from_slice(&chunk);
    }
    Ok((String::from_utf8(body).context("Subscription is not UTF-8")?, info))
}

async fn test_candidate(cfg: &MihomoConfig, candidate: &Path) -> Result<()> {
    let home = cfg.working_dir.as_deref().or_else(|| cfg.config_path.parent()).context("Mihomo config has no parent")?;
    let mut command = tokio::process::Command::new(&cfg.exe_path);
    command.creation_flags(0x0800_0000);
    command.arg("-t").arg("-d").arg(home).arg("-f").arg(candidate).current_dir(home)
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).kill_on_drop(true);
    let status = tokio::time::timeout(TEST_TIMEOUT, command.status()).await.context("Mihomo candidate check timed out")?.context("Failed to run Mihomo candidate check")?;
    if !status.success() { bail!("Mihomo rejected the subscription configuration ({status})"); }
    Ok(())
}

async fn update_inner(state: &AppState) -> Result<Option<SubscriptionUserInfo>> {
    let initial = state.config.load_full();
    if initial.subscription.url.is_empty() { bail!("Subscription URL is empty"); }
    let (raw, info) = download(&initial.subscription.url, &initial.subscription.user_agent).await?;
    let cfg = mihomo::resolve_mihomo_paths(&initial.mihomo, &state.config_path)?;
    let parent = cfg.config_path.parent().context("Mihomo config has no parent")?;
    let port = state.mihomo.snapshot().socks_port
        .or_else(|| mihomo::validate_mihomo_yaml(&parent.join("runtime.config.yaml")).ok())
        .or_else(|| mihomo::validate_mihomo_yaml(&cfg.config_path).ok())
        .unwrap_or(7891);
    let sanitized = mihomo::sanitize_runtime_yaml(&raw, &cfg, port)?;
    let candidate = stage_candidate(parent, sanitized.as_bytes())?;
    test_candidate(&cfg, &candidate.0).await?;
    let source = stage_file(parent, raw.as_bytes())?;
    {
        let _guard = state.config_update_lock.lock().map_err(|_| anyhow::anyhow!("Config lock poisoned"))?;
        let current = state.config.load_full();
        // Do not commit a download validated against a configuration which changed while downloading.
        if toml::to_string(&current.mihomo)? != toml::to_string(&initial.mihomo)? || current.subscription != initial.subscription { bail!("Configuration changed during subscription update"); }
        let runtime = parent.join("runtime.config.yaml");
        if cfg.config_path == runtime || cfg.config_path == candidate.0 {
            bail!("Mihomo source path conflicts with runtime configuration");
        }
        crate::pipe_server::reject_reparse_point(&cfg.config_path)?;
        crate::pipe_server::reject_reparse_point(&runtime)?;
        let backup = if cfg.config_path.exists() { Some(stage_file(parent, &std::fs::read(&cfg.config_path)?)?) } else { None };
        replace_file(&source.0, &cfg.config_path).context("Failed to publish subscription source")?;
        if let Err(error) = replace_file(&candidate.0, &runtime) {
            let rollback = match backup {
                Some(backup) => replace_file(&backup.0, &cfg.config_path),
                None => std::fs::remove_file(&cfg.config_path).map_err(Into::into),
            };
            if let Err(rollback_error) = rollback {
                bail!("Runtime publication failed: {error:#}; source rollback failed: {rollback_error:#}");
            }
            return Err(error).context("Runtime publication failed; source restored");
        }
        let mut updated = (*current).clone();
        updated.subscription.last_updated_unix = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        crate::pipe_server::persist_config(&state.config_path, &updated).context("Files updated, but subscription timestamp could not be saved")?;
        state.config.store(Arc::new(updated));
    }
    let before = state.mihomo.snapshot();
    if before.running {
        hot_reload(&cfg, &parent.join("runtime.config.yaml")).await.context("Subscription files updated, but hot reload failed")?;
        let after = state.mihomo.snapshot();
        if !after.running || before.pid != after.pid {
            bail!("Mihomo changed during hot reload; subscription files were updated");
        }
        state.log(proxy_common::logging::LogLevel::Info, proxy_common::logging::LogCategory::Mihomo, before.pid, None, None, "Subscription configuration hot reload succeeded");
    }
    Ok(info)
}

async fn hot_reload(cfg: &MihomoConfig, candidate: &Path) -> Result<()> {
    let (host, port) = cfg.external_controller.rsplit_once(':').context("Controller is unavailable")?;
    if !matches!(host, "127.0.0.1" | "localhost") || port.parse::<u16>().ok().filter(|p| *p != 0).is_none() || cfg.controller_secret.is_empty() { bail!("Controller is unavailable"); }
    let path = candidate.to_str().context("Candidate path is not Unicode")?;
    let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(10)).build()?;
    let response = client.put(format!("http://{}/configs?force=true", cfg.external_controller))
        .bearer_auth(&cfg.controller_secret).json(&serde_json::json!({"path": path}))
        .send().await.map_err(|e| e.without_url())?;
    if !response.status().is_success() { bail!("Controller returned HTTP {}", response.status()); }
    Ok(())
}

pub async fn refresh_subscription(state: &AppState) -> Result<()> {
    state.subscription.update(state).await
}

pub async fn run_auto_update(state: Arc<AppState>) {
    loop {
        tokio::time::sleep(Duration::from_secs(300)).await;
        let config = state.config.load().subscription.clone();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        if !config.url.is_empty() && config.auto_update_hours > 0
            && now.saturating_sub(config.last_updated_unix) >= u64::from(config.auto_update_hours) * 3600
        {
            let (level, message) = match refresh_subscription(&state).await {
                Ok(()) => (proxy_common::logging::LogLevel::Info, "Subscription update succeeded".to_owned()),
                Err(e) => (proxy_common::logging::LogLevel::Warn, format!("Subscription update failed: {e:#}")),
            };
            state.log(level, proxy_common::logging::LogCategory::Mihomo, None, None, None, message);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn userinfo_parses_known_numbers_and_ignores_invalid_values() {
        let info = parse_userinfo("upload=10; download = 20; total=bad; expire=42; other=1");
        assert_eq!(info.upload, Some(10));
        assert_eq!(info.download, Some(20));
        assert_eq!(info.total, None);
        assert_eq!(info.expire, Some(42));
    }
    #[tokio::test]
    async fn rejected_candidate_does_not_change_working_files() {
        let dir = std::env::temp_dir().join(format!("vpn-subscription-reject-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("config.yaml");
        let runtime = dir.join("runtime.config.yaml");
        std::fs::write(&source, "original source").unwrap();
        std::fs::write(&runtime, "original runtime").unwrap();
        let candidate_path;
        {
            let candidate = stage_candidate(&dir, b"socks-port: 7891\n").unwrap();
            candidate_path = candidate.0.clone();
            let cfg = MihomoConfig { exe_path: dir.join("missing-mihomo.exe"), config_path: source.clone(), working_dir: Some(dir.clone()), ..MihomoConfig::default() };
            assert!(test_candidate(&cfg, &candidate.0).await.is_err());
        }
        assert!(!candidate_path.exists());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), "original source");
        assert_eq!(std::fs::read_to_string(&runtime).unwrap(), "original runtime");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn staged_file_is_removed_on_drop() {
        let path = {
            let temp = stage_file(&std::env::temp_dir(), b"candidate").unwrap();
            assert_eq!(std::fs::read(&temp.0).unwrap(), b"candidate");
            temp.0.clone()
        };
        assert!(!path.exists());
    }
}
