use proxy_common::components::{self, ComponentActionResult, ComponentsStatus, ReleaseComponent};
use proxy_common::config::AppConfig;
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

fn config_path() -> Result<PathBuf, String> {
    std::env::current_exe().map(|p| p.with_file_name("config.toml")).map_err(|e| e.to_string())
}

pub fn local_status() -> Result<ComponentsStatus, String> {
    let path = config_path()?;
    let config = AppConfig::load(&path).map_err(|e| format!("{e:#}"))?;
    Ok(components::components_status(&config.mihomo, &path))
}

pub fn check_updates() -> [Result<String, String>; 4] {
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(e) => return std::array::from_fn(|_| Err(e.to_string())),
    };
    runtime.block_on(async {
        let client = match reqwest::Client::builder()
            .user_agent(concat!("VPN_Service/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build() {
                Ok(client) => client,
                Err(e) => return std::array::from_fn(|_| Err(e.to_string())),
            };
        let fetch = |repo: &'static str, kind| {
            let client = &client;
            async move {
                let mut response = client.get(format!("https://api.github.com/repos/{repo}/releases/latest"))
                    .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                    .send().await.map_err(|e| e.to_string())?
                    .error_for_status().map_err(|e| e.to_string())?;
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
                    if body.len() + chunk.len() > 4 * 1024 * 1024 { return Err("GitHub release response too large".into()); }
                    body.extend_from_slice(&chunk);
                }
                let release = serde_json::from_slice(&body).map_err(|e| format!("Invalid release JSON: {e}"))?;
                components::select_release_asset(&release, kind).map(|a| a.tag).ok_or_else(|| "Compatible release asset not found".into())
            }
        };
        let (a, b, c, d) = tokio::join!(fetch("wiresock/ndisapi", ReleaseComponent::WinpkFilter), fetch("MetaCubeX/mihomo", ReleaseComponent::Mihomo), fetch("MetaCubeX/metacubexd", ReleaseComponent::ExternalUi), fetch(components::APP_REPOSITORY, ReleaseComponent::App));
        [a, b, c, d]
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action { InstallWinpkfilter, UninstallWinpkfilter, InstallMihomo, InstallUi, UpdateApp }

impl Action {
    fn flag(self) -> &'static str {
        match self {
            Self::InstallWinpkfilter => "--install-winpkfilter",
            Self::UninstallWinpkfilter => "--uninstall-winpkfilter",
            Self::InstallMihomo => "--install-mihomo",
            Self::InstallUi => "--install-ui",
            Self::UpdateApp => "--update-app",
        }
    }
}

// CommandLineToArgvW-compatible quoting, including backslashes before quotes and the closing quote.
fn quote_arg(arg: &OsStr) -> Result<Vec<u16>, String> {
    let mut out = vec![b'"' as u16];
    let mut slashes = 0;
    for c in arg.encode_wide() {
        if c == 0 { return Err("Argument contains NUL".into()); }
        if c == b'\\' as u16 { slashes += 1; continue; }
        let count = if c == b'"' as u16 { slashes * 2 + 1 } else { slashes };
        out.extend(std::iter::repeat_n(b'\\' as u16, count));
        out.push(c);
        slashes = 0;
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    out.push(b'"' as u16);
    Ok(out)
}
fn wide(s: &OsStr) -> Result<Vec<u16>, String> {
    let mut result: Vec<_> = s.encode_wide().collect();
    if result.contains(&0) { return Err("Path contains NUL".into()); }
    result.push(0);
    Ok(result)
}

#[repr(C)]
struct ShellExecuteInfo {
    size: u32, mask: u32, hwnd: *mut c_void, verb: *const u16, file: *const u16,
    parameters: *const u16, directory: *const u16, show: i32, instance: *mut c_void,
    id_list: *mut c_void, class: *const u16, class_key: *mut c_void, hotkey: u32,
    icon_or_monitor: *mut c_void, process: *mut c_void,
}
#[link(name = "shell32")]
unsafe extern "system" { fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32; }
#[link(name = "kernel32")]
unsafe extern "system" {
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(handle: *mut c_void, code: *mut u32) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}
struct Process(*mut c_void);
impl Drop for Process { fn drop(&mut self) { unsafe { CloseHandle(self.0); } } }

fn command_args(action: Action, config: &std::path::Path, status: &std::path::Path) -> Result<Vec<u16>, String> {
    let mut args = Vec::new();
    for arg in [OsStr::new(action.flag()), OsStr::new("--config"), config.as_os_str(), OsStr::new("--status-file"), status.as_os_str()] {
        if !args.is_empty() { args.push(b' ' as u16); }
        args.extend(quote_arg(arg)?);
    }
    args.push(0);
    Ok(args)
}

fn launch_error(error: std::io::Error) -> String {
    if error.raw_os_error() == Some(1223) { "Операция отменена пользователем".into() }
    else { format!("Cannot start elevated operation: {error}") }
}

pub fn run_action(action: Action) -> Result<ComponentActionResult, String> {
    let config = config_path()?;
    let service = config.with_file_name("proxy-service.exe");
    let temp = tempfile::Builder::new().prefix("vpn-component-").tempdir().map_err(|e| e.to_string())?;
    let status = temp.path().join("status.json");
    let args = command_args(action, &config, &status)?;
    let file = wide(service.as_os_str())?;
    let verb = wide(OsStr::new("runas"))?;
    let mut info: ShellExecuteInfo = unsafe { std::mem::zeroed() };
    info.size = std::mem::size_of::<ShellExecuteInfo>() as u32;
    info.mask = 0x00000040; // SEE_MASK_NOCLOSEPROCESS
    info.verb = verb.as_ptr();
    info.file = file.as_ptr();
    info.parameters = args.as_ptr();
    info.show = 0;
    if unsafe { ShellExecuteExW(&mut info) } == 0 { return Err(launch_error(std::io::Error::last_os_error())); }
    if info.process.is_null() { return Err("Elevated process handle unavailable".into()); }
    let process = Process(info.process);
    if unsafe { WaitForSingleObject(process.0, u32::MAX) } != 0 { return Err(format!("Waiting for elevated operation failed: {}", std::io::Error::last_os_error())); }
    let mut code = 0;
    if unsafe { GetExitCodeProcess(process.0, &mut code) } == 0 { return Err(std::io::Error::last_os_error().to_string()); }
    let bytes = std::fs::read(&status).map_err(|e| format!("Operation exited with code {code}; status unavailable: {e}"))?;
    let result: ComponentActionResult = serde_json::from_slice(&bytes).map_err(|e| format!("Invalid operation status: {e}"))?;
    if code != 0 && result.ok { return Err(format!("Operation reported success but exited with code {code}")); }
    Ok(result)
}

pub fn update_available(local: Option<&str>, remote: &str) -> bool {
    fn parse(s: &str) -> Option<semver::Version> { semver::Version::parse(s.trim().strip_prefix('v').unwrap_or(s.trim())).ok() }
    match (local.and_then(parse), parse(remote)) {
        (Some(local), Some(remote)) => remote.cmp_precedence(&local).is_gt(),
        _ => false,
    }
}

pub fn format_result(result: &ComponentActionResult) -> String {
    let mut text = result.message.clone();
    if let Some(version) = &result.version { text.push_str(&format!(" ({version})")); }
    if result.reboot_required { text.push_str("\nТребуется перезагрузка."); }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arguments() {
        assert_eq!(Action::InstallWinpkfilter.flag(), "--install-winpkfilter");
        assert_eq!(Action::UninstallWinpkfilter.flag(), "--uninstall-winpkfilter");
        assert_eq!(Action::InstallMihomo.flag(), "--install-mihomo");
        assert_eq!(Action::InstallUi.flag(), "--install-ui");
        assert_eq!(Action::UpdateApp.flag(), "--update-app");
        let quoted = quote_arg(OsStr::new("a b\\\"c\\")).unwrap();
        assert_eq!(String::from_utf16(&quoted).unwrap(), "\"a b\\\\\\\"c\\\\\"");
        let args = command_args(Action::InstallUi, std::path::Path::new(r"C:\Program Files\config.toml"), std::path::Path::new(r"C:\Temp\status.json")).unwrap();
        assert_eq!(String::from_utf16(&args).unwrap(), "\"--install-ui\" \"--config\" \"C:\\Program Files\\config.toml\" \"--status-file\" \"C:\\Temp\\status.json\"\0");
        assert_eq!(launch_error(std::io::Error::from_raw_os_error(1223)), "Операция отменена пользователем");
    }
    #[test]
    fn versions() {
        assert!(update_available(Some("v1.2.3"), "v1.10.0"));
        assert!(!update_available(Some("1.2.3"), "1.2.2"));
        assert!(!update_available(Some("v1.2.3"), "1.2.3"));
        assert!(!update_available(Some("1.2.3"), "v1.2.3"));
        assert!(!update_available(None, "v1.2.3"));
        assert!(!update_available(Some("unknown"), "v1.2.3"));
        assert!(!update_available(Some("1.2.3"), "invalid"));
        assert!(update_available(Some("1.2.3-rc.1"), "v1.2.3"));
        assert!(!update_available(Some("1.2.3"), "v1.2.3-rc.1"));
        assert!(!update_available(Some("1.2.3+one"), "1.2.3+two"));
    }
    #[test]
    fn result_formatting() {
        let result = ComponentActionResult { ok: true, message: "Done".into(), reboot_required: true, version: Some("v1.2.3".into()) };
        assert_eq!(format_result(&result), "Done (v1.2.3)\nТребуется перезагрузка.");
        let error = ComponentActionResult { ok: false, message: "Ошибка установки".into(), reboot_required: false, version: None };
        assert_eq!(format_result(&error), "Ошибка установки");
    }
}
