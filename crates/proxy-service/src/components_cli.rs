use anyhow::{Context, Result, bail, ensure};
use proxy_common::components::{self, ComponentActionResult, ReleaseAsset, ReleaseComponent};
use reqwest::redirect::{Attempt, Policy};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_DOWNLOAD: u64 = 100 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const USER_AGENT: &str = concat!("VPN_Service/", env!("CARGO_PKG_VERSION"));
const WINPKFILTER_REPOSITORY: &str = "wiresock/ndisapi";
const MIHOMO_REPOSITORY: &str = "MetaCubeX/mihomo";
const UI_REPOSITORY: &str = "MetaCubeX/metacubexd";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentKind { WinpkFilter, Mihomo, ExternalUi }
impl ComponentKind {
    fn repository(self) -> &'static str { match self { Self::WinpkFilter => WINPKFILTER_REPOSITORY, Self::Mihomo => MIHOMO_REPOSITORY, Self::ExternalUi => UI_REPOSITORY } }
    fn release_component(self) -> ReleaseComponent { match self { Self::WinpkFilter => ReleaseComponent::WinpkFilter, Self::Mihomo => ReleaseComponent::Mihomo, Self::ExternalUi => ReleaseComponent::ExternalUi } }
}

fn api_url(repository: &str) -> Option<String> {
    [WINPKFILTER_REPOSITORY, MIHOMO_REPOSITORY, UI_REPOSITORY].contains(&repository).then(|| format!("https://api.github.com/repos/{repository}/releases/latest"))
}
fn redirect_policy() -> Policy {
    Policy::custom(|attempt: Attempt| {
        if attempt.previous().len() >= 5 { return attempt.error("too many redirects"); }
        if components::valid_download_url(attempt.url().as_str()) { attempt.follow() }
        else { attempt.error("redirect URL is not trusted HTTPS GitHub asset host") }
    })
}
fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder().user_agent(USER_AGENT).timeout(REQUEST_TIMEOUT).redirect(redirect_policy()).build().context("create component HTTP client")
}
async fn read_response(mut response: reqwest::Response) -> Result<Vec<u8>> {
    ensure!(response.content_length().unwrap_or(0) <= MAX_DOWNLOAD, "download exceeds 100 MiB");
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(bytes.len() as u64 + chunk.len() as u64 <= MAX_DOWNLOAD, "download exceeds 100 MiB");
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
async fn release(kind: ComponentKind) -> Result<Value> {
    let url = api_url(kind.repository()).context("unknown repository")?;
    let response = client()?.get(url).header(reqwest::header::ACCEPT, "application/vnd.github+json").send().await?.error_for_status()?;
    serde_json::from_slice(&read_response(response).await?).context("invalid GitHub release JSON")
}
async fn download(url: &str) -> Result<Vec<u8>> {
    ensure!(components::valid_download_url(url), "untrusted download URL");
    let response = client()?.get(url).send().await?.error_for_status()?;
    read_response(response).await
}
async fn fetch(kind: ComponentKind) -> Result<(ReleaseAsset, Vec<u8>)> {
    let release = release(kind).await?;
    let asset = components::select_release_asset(&release, kind.release_component()).context("release asset not found")?;
    let bytes = download(&asset.download_url).await?;
    let digest = match asset.sha256.as_deref() {
        Some(value) => value.to_owned(),
        None if kind == ComponentKind::Mihomo => {
            let url = release.get("assets").and_then(Value::as_array).and_then(|assets| assets.iter().find(|a| a.get("name").and_then(Value::as_str) == Some("checksums.txt"))).and_then(|a| a.get("browser_download_url")).and_then(Value::as_str).context("checksums.txt missing")?;
            let text = String::from_utf8(download(url).await?).context("checksums.txt is not UTF-8")?;
            components::parse_checksums(&text, &asset.name).context("mihomo SHA-256 missing from checksums.txt")?
        }
        None => bail!("release asset has no SHA-256 digest"),
    };
    crate::components_archive::verify_sha256(bytes.as_slice(), &digest)?;
    Ok((asset, bytes))
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let p = if p.exists() { fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf()) } else {
            let parent = p.parent().unwrap_or_else(|| Path::new("."));
            fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()).join(p.file_name().unwrap_or_default())
        };
        p.to_string_lossy().to_ascii_lowercase()
    };
    norm(a) == norm(b)
}
pub fn write_status(path: Option<&Path>, result: &ComponentActionResult) -> Result<()> {
    let Some(path) = path else { return Ok(()); };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let metadata = fs::symlink_metadata(parent).context("status-file parent is unavailable")?;
    ensure!(metadata.is_dir() && !metadata.file_type().is_symlink(), "unsafe status-file parent");
    if let Ok(metadata) = fs::symlink_metadata(path) { ensure!(metadata.is_file() && !metadata.file_type().is_symlink(), "unsafe status-file target"); }
    let name = path.file_name().context("status-file has no filename")?.to_string_lossy();
    let temp = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let result = (|| -> std::io::Result<()> { file.write_all(&serde_json::to_vec(result).expect("serializable result"))?; file.sync_all()?; drop(file); fs::rename(&temp, path) })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result.context("publish status-file")
}

pub fn run(kind: ComponentKind, config_path: &Path, status_path: Option<&Path>, uninstall: bool) -> Result<()> {
    ensure!(crate::components_runtime::is_admin()?, "Запустите команду с повышением прав администратора (UAC)");
    if let Some(path) = status_path { ensure!(!same_path(path, config_path), "status-file must not overwrite config"); }
    let operation = if uninstall {
        uninstall_component(kind, config_path).map(|_| (None, false))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        rt.block_on(fetch(kind)).and_then(|(asset, bytes)| install_component(kind, &bytes, config_path, &asset.tag).map(|reboot| (Some(asset), reboot)))
    };
    let (status, result) = match operation {
        Ok((asset, reboot_required)) => {
            let version = asset.as_ref().map(|a| a.tag.clone());
            (ComponentActionResult { ok: true, message: if uninstall { "WinpkFilter удалён" } else { "Компонент установлен" }.into(), reboot_required, version }, Ok(()))
        }
        Err(error) => (ComponentActionResult { ok: false, message: format!("{error:#}"), reboot_required: false, version: None }, Err(error)),
    };
    write_status(status_path, &status)?;
    result
}
fn install_component(kind: ComponentKind, bytes: &[u8], config_path: &Path, version: &str) -> Result<bool> {
    if kind == ComponentKind::WinpkFilter {
        return crate::components_archive::install_winpkfilter(bytes);
    }
    let config = proxy_common::config::AppConfig::load(config_path)?;
    let _ = crate::components_runtime::stop_portable_if_present(&config.pipe_name)?;
    let mut restart = crate::components_runtime::stop_service()?;
    restart.wait_stopped()?;
    let operation = match kind {
        ComponentKind::Mihomo => crate::components_archive::install_mihomo(bytes, config_path),
        ComponentKind::ExternalUi => crate::components_archive::install_external_ui(bytes, config_path, version).map(|_| ()), 
        ComponentKind::WinpkFilter => unreachable!(),
    };
    let restarted = restart.restart();
    operation?;
    restarted.context("component installed, but service restart failed")?;
    Ok(false)
}
fn uninstall_component(kind: ComponentKind, config_path: &Path) -> Result<()> {
    let config = proxy_common::config::AppConfig::load(config_path)?;
    if kind != ComponentKind::WinpkFilter {
        let _ = crate::components_runtime::stop_portable_if_present(&config.pipe_name)?;
        let mut restart = crate::components_runtime::stop_service()?;
        restart.wait_stopped()?;
        let result = uninstall_local(kind, config_path, &config);
        let restarted = restart.restart();
        result?;
        restarted.context("component removed, but service restart failed")?;
        return Ok(());
    }
    uninstall_local(kind, config_path, &config)
}
fn uninstall_local(kind: ComponentKind, config_path: &Path, config: &proxy_common::config::AppConfig) -> Result<()> {
    match kind {
        ComponentKind::WinpkFilter => crate::components_archive::uninstall_winpkfilter(),
        ComponentKind::Mihomo => {
            let target = components::resolve_paths(&config.mihomo, config_path).0;
            if target.exists() { ensure!(!fs::symlink_metadata(&target)?.file_type().is_symlink(), "Mihomo path is a symlink"); fs::remove_file(target)?; }
            Ok(())
        }
        ComponentKind::ExternalUi => {
            let target = components::resolve_paths(&config.mihomo, config_path).1.context("external UI path is not configured")?;
            if target.exists() { ensure!(!fs::symlink_metadata(&target)?.file_type().is_symlink(), "UI path is a symlink"); fs::remove_dir_all(target)?; }
            Ok(())
        }
    }
}

pub fn is_service_mode(args: &[String]) -> bool { args.iter().any(|arg| matches!(arg.as_str(), "--console" | "--install-service" | "--uninstall-service" | "--start-service" | "--stop-service")) }
pub fn parse_component_args(args: &[String]) -> Result<Option<(ComponentKind, PathBuf, Option<PathBuf>, bool)>> {
    let mut operation = None;
    let mut config = std::env::current_exe()?.with_file_name("config.toml");
    let mut status = None;
    let mut i = 0;
    while i < args.len() {
        let parsed = match args[i].as_str() {
            "--install-winpkfilter" => Some((ComponentKind::WinpkFilter, false)),
            "--uninstall-winpkfilter" => Some((ComponentKind::WinpkFilter, true)),
            "--install-mihomo" => Some((ComponentKind::Mihomo, false)),
            "--install-ui" => Some((ComponentKind::ExternalUi, false)),
            "--config" => { i += 1; config = PathBuf::from(args.get(i).context("--config needs a path")?); None }
            "--status-file" => { i += 1; status = Some(PathBuf::from(args.get(i).context("--status-file needs a path")?)); None }
            _ => None,
        };
        if let Some(parsed) = parsed { ensure!(operation.replace(parsed).is_none(), "only one component command may be specified"); }
        i += 1;
    }
    Ok(operation.map(|(kind, uninstall)| (kind, config, status, uninstall)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_file_round_trip() {
        let root = std::env::temp_dir().join(format!("component-status-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root); fs::create_dir_all(&root).unwrap();
        let path = root.join("status.json");
        let expected = ComponentActionResult { ok: true, message: "ok".into(), reboot_required: false, version: Some("v1".into()) };
        write_status(Some(&path), &expected).unwrap();
        let decoded: ComponentActionResult = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(decoded, expected);
        let _ = fs::remove_dir_all(root);
    }
}
