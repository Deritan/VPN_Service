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
pub enum ComponentKind { WinpkFilter, Mihomo, ExternalUi, App }
impl ComponentKind {
    fn repository(self) -> &'static str { match self { Self::WinpkFilter => WINPKFILTER_REPOSITORY, Self::Mihomo => MIHOMO_REPOSITORY, Self::ExternalUi => UI_REPOSITORY, Self::App => components::APP_REPOSITORY } }
    fn release_component(self) -> ReleaseComponent { match self { Self::WinpkFilter => ReleaseComponent::WinpkFilter, Self::Mihomo => ReleaseComponent::Mihomo, Self::ExternalUi => ReleaseComponent::ExternalUi, Self::App => ReleaseComponent::App } }
}

fn api_url(repository: &str) -> Option<String> {
    [WINPKFILTER_REPOSITORY, MIHOMO_REPOSITORY, UI_REPOSITORY, components::APP_REPOSITORY].contains(&repository).then(|| format!("https://api.github.com/repos/{repository}/releases/latest"))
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
        None if matches!(kind, ComponentKind::Mihomo | ComponentKind::App) => {
            let checksum_name = if kind == ComponentKind::App { "SHA256SUMS.txt" } else { "checksums.txt" };
            let url = release.get("assets").and_then(Value::as_array).and_then(|assets| assets.iter().find(|a| a.get("name").and_then(Value::as_str) == Some(checksum_name))).and_then(|a| a.get("browser_download_url")).and_then(Value::as_str).with_context(|| format!("{checksum_name} missing"))?;
            let text = String::from_utf8(download(url).await?).with_context(|| format!("{checksum_name} is not UTF-8"))?;
            components::parse_checksums(&text, &asset.name).with_context(|| format!("SHA-256 for {} missing or invalid in {checksum_name}", asset.name))?
        }
        None => bail!("release asset has no SHA-256 digest"),
    };
    verify_download(&bytes, &digest)?;
    Ok((asset, bytes))
}

fn verify_download(bytes: &[u8], digest: &str) -> Result<()> {
    crate::components_archive::verify_sha256(bytes, digest)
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
    let result = (|| -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING};
        file.write_all(&serde_json::to_vec(result)?)?;
        file.sync_all()?;
        drop(file);
        let source: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe { MoveFileExW(PCWSTR(source.as_ptr()), PCWSTR(target.as_ptr()), MOVEFILE_REPLACE_EXISTING) }?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temp); }
    result.context("publish status-file")
}

fn publish_then_launch(status_path: Option<&Path>, pending: &ComponentActionResult, launch: impl FnOnce() -> Result<()>) -> Result<()> {
    write_status(status_path, pending)?;
    launch()
}

fn require_admin(status_path: Option<&Path>, admin: Result<bool>) -> Result<()> {
    let result = admin.and_then(|admin| {
        ensure!(admin, "Запустите команду с повышением прав администратора (UAC)");
        Ok(())
    });
    if let Err(error) = &result {
        write_status(status_path, &ComponentActionResult { ok: false, message: format!("{error:#}"), reboot_required: false, version: None })?;
    }
    result
}

pub fn run(kind: ComponentKind, config_path: &Path, status_path: Option<&Path>, uninstall: bool) -> Result<()> {
    if let Some(path) = status_path { ensure!(!same_path(path, config_path), "status-file must not overwrite config"); }
    require_admin(status_path, crate::components_runtime::is_admin())?;
    let operation = if uninstall {
        uninstall_component(kind, config_path).map(|reboot| (None, reboot))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        rt.block_on(fetch(kind)).and_then(|(asset, bytes)| {
            if kind == ComponentKind::App {
                let installer = stage_app_installer(&bytes)?;
                let pending = ComponentActionResult { ok: true, message: "Установщик обновления подготовлен к запуску".into(), reboot_required: false, version: Some(asset.tag.clone()) };
                let result = publish_then_launch(status_path, &pending, || spawn_app_installer(&installer));
                if result.is_err() { if let Some(dir) = installer.parent() { let _ = fs::remove_dir_all(dir); } }
                result.map(|()| (Some(asset), false))
            } else {
                install_component(kind, &bytes, config_path, &asset.tag).map(|reboot| (Some(asset), reboot))
            }
        })
    };
    if kind == ComponentKind::App && !uninstall && operation.is_ok() { return Ok(()); }
    let (status, result) = match operation {
        Ok((asset, reboot_required)) => {
            let version = asset.as_ref().map(|a| a.tag.clone());
            (ComponentActionResult { ok: true, message: if uninstall { "WinpkFilter удалён" } else if kind == ComponentKind::App { "Установщик обновления запущен" } else { "Компонент установлен" }.into(), reboot_required, version }, Ok(()))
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
        ComponentKind::WinpkFilter | ComponentKind::App => unreachable!(),
    };
    let restarted = restart.restart();
    operation?;
    restarted.context("component installed, but service restart failed")?;
    Ok(false)
}
fn stage_app_installer(bytes: &[u8]) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;

    let parent = std::env::temp_dir();
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)\0".encode_utf16().collect();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut sd, None) }?;
    let attrs = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: false.into() };
    let dir = parent.join(format!("VpnProxy-update-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let created = unsafe { CreateDirectoryW(PCWSTR(wide.as_ptr()), Some(&attrs)) };
    unsafe { let _ = LocalFree(Some(HLOCAL(sd.0))); }
    created.context("create protected update directory")?;
    let installer = dir.join("VpnProxy-Setup-x64.exe");
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&installer)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_dir_all(&dir); }
    result.map(|()| installer)
}

fn app_installer_args(executable: &Path) -> Result<Vec<std::ffi::OsString>> {
    let dir = executable.parent().filter(|p| !p.as_os_str().is_empty()).context("current executable has no installation directory")?;
    let mut dir_arg = std::ffi::OsString::from("/DIR=");
    dir_arg.push(dir);
    Ok(["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART"].into_iter().map(std::ffi::OsString::from).chain(std::iter::once(dir_arg)).chain(std::iter::once(std::ffi::OsString::from("/RESTARTTRAY"))).collect())
}

fn spawn_app_installer(installer: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let dir = installer.parent().context("installer has no staging directory")?;
    std::process::Command::new(installer)
        .args(app_installer_args(&std::env::current_exe()?)?)
        .env("TEMP", dir)
        .env("TMP", dir)
        .current_dir(dir)
        .creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS)
        .spawn()
        .context("launch application installer")?;
    Ok(())
}

fn uninstall_component(kind: ComponentKind, config_path: &Path) -> Result<bool> {
    let config = proxy_common::config::AppConfig::load(config_path)?;
    if kind != ComponentKind::WinpkFilter {
        let _ = crate::components_runtime::stop_portable_if_present(&config.pipe_name)?;
        let mut restart = crate::components_runtime::stop_service()?;
        restart.wait_stopped()?;
        let result = uninstall_local(kind, config_path, &config);
        let restarted = restart.restart();
        let reboot = result?;
        restarted.context("component removed, but service restart failed")?;
        return Ok(reboot);
    }
    uninstall_local(kind, config_path, &config)
}
fn uninstall_local(kind: ComponentKind, config_path: &Path, config: &proxy_common::config::AppConfig) -> Result<bool> {
    match kind {
        ComponentKind::WinpkFilter => crate::components_archive::uninstall_winpkfilter(),
        ComponentKind::App => bail!("application uninstall is not supported by this command"),
        ComponentKind::Mihomo => {
            let target = components::resolve_paths(&config.mihomo, config_path).0;
            if target.exists() { ensure!(!fs::symlink_metadata(&target)?.file_type().is_symlink(), "Mihomo path is a symlink"); fs::remove_file(target)?; }
            Ok(false)
        }
        ComponentKind::ExternalUi => {
            let target = components::resolve_paths(&config.mihomo, config_path).1.context("external UI path is not configured")?;
            if target.exists() { ensure!(!fs::symlink_metadata(&target)?.file_type().is_symlink(), "UI path is a symlink"); fs::remove_dir_all(target)?; }
            Ok(false)
        }
    }
}

pub fn is_service_mode(args: &[String]) -> bool { args.iter().any(|arg| matches!(arg.as_str(), "--console" | "-c" | "--install-service" | "--uninstall-service" | "--start-service" | "--stop-service")) }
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
            "--update-app" => Some((ComponentKind::App, false)),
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
    fn update_app_arguments() {
        let args = vec!["--update-app".into(), "--config".into(), "settings.toml".into(), "--status-file".into(), "status.json".into()];
        let (kind, config, status, uninstall) = parse_component_args(&args).unwrap().unwrap();
        assert_eq!(kind, ComponentKind::App);
        assert_eq!(config, PathBuf::from("settings.toml"));
        assert_eq!(status, Some(PathBuf::from("status.json")));
        assert!(!uninstall);
        assert!(parse_component_args(&["--update-app".into(), "--install-ui".into()]).is_err());
        assert!(is_service_mode(&["-c".into()]));
        assert!(api_url(components::APP_REPOSITORY).is_some());
        let installer_args = app_installer_args(Path::new(r"C:\Program Files\VPN Proxy\proxy-service.exe")).unwrap();
        assert_eq!(installer_args, ["/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART", r"/DIR=C:\Program Files\VPN Proxy", "/RESTARTTRAY"].map(std::ffi::OsString::from));
    }
    #[test]
    fn update_download_requires_matching_sha256() {
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_download(b"abc", digest).is_ok());
        assert!(verify_download(b"altered", digest).is_err());
        assert!(verify_download(b"abc", "invalid").is_err());
    }
    #[test]
    fn admin_failure_publishes_status() {
        let path = std::env::temp_dir().join(format!("component-admin-status-{}-{}.json", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        assert!(require_admin(Some(&path), Ok(false)).is_err());
        let status: ComponentActionResult = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(!status.ok);
        assert!(!status.message.is_empty());
        let _ = fs::remove_file(path);
        assert!(require_admin(None, Ok(true)).is_ok());
    }
    #[test]
    fn status_file_round_trip() {
        let root = std::env::temp_dir().join(format!("component-status-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root); fs::create_dir_all(&root).unwrap();
        let path = root.join("status.json");
        let expected = ComponentActionResult { ok: true, message: "ok".into(), reboot_required: false, version: Some("v1".into()) };
        write_status(Some(&path), &expected).unwrap();
        let decoded: ComponentActionResult = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(decoded, expected);
        let failure = ComponentActionResult { ok: false, message: "spawn failed".into(), reboot_required: false, version: None };
        let launch_result = publish_then_launch(Some(&path), &expected, || {
            let published: ComponentActionResult = serde_json::from_slice(&fs::read(&path)?)?;
            assert_eq!(published, expected);
            bail!("spawn failed")
        });
        assert!(launch_result.is_err());
        write_status(Some(&path), &failure).unwrap();
        let decoded: ComponentActionResult = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(decoded, failure);
        let _ = fs::remove_dir_all(root);
    }
}
