use crate::config::MihomoConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentState {
    pub installed: bool,
    pub version: Option<String>,
    pub details: Option<String>,
    pub path: Option<PathBuf>,
    pub product_code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentsStatus {
    pub winpkfilter: ComponentState,
    pub mihomo: ComponentState,
    pub external_ui: ComponentState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentActionResult {
    pub ok: bool,
    pub message: String,
    pub reboot_required: bool,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub tag: String,
    pub name: String,
    pub download_url: String,
    pub sha256: Option<String>,
}

pub fn valid_download_url(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
            )
        )
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn valid_guid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 38
        && bytes[0] == b'{'
        && bytes[37] == b'}'
        && (1..37).all(|i| {
            if matches!(i, 9 | 14 | 19 | 24) {
                bytes[i] == b'-'
            } else {
                bytes[i].is_ascii_hexdigit()
            }
        })
}

pub fn valid_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

pub fn parse_mihomo_version(output: &str) -> Option<String> {
    let mut words = output.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("mihomo") {
        return None;
    }
    let version = words.next()?;
    valid_version(version).then(|| version.to_owned())
}

pub fn parse_checksums(text: &str, filename: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for line in text.lines() {
        let Some((hash, name)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let name = name
            .trim_start()
            .strip_prefix('*')
            .unwrap_or(name.trim_start());
        if name != filename {
            continue;
        }
        if !valid_sha256(hash) {
            return None;
        }
        let hash = hash.to_ascii_lowercase();
        if found.as_ref().is_some_and(|old| old != &hash) {
            return None;
        }
        found = Some(hash);
    }
    found
}

pub const APP_REPOSITORY: &str = "Deritan/VPN_Service";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseComponent {
    App,
    WinpkFilter,
    Mihomo,
    ExternalUi,
}

pub fn select_release_asset(release: &Value, component: ReleaseComponent) -> Option<ReleaseAsset> {
    if release
        .get("draft")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || release
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return None;
    }
    let tag = release.get("tag_name")?.as_str()?;
    if !valid_version(tag) {
        return None;
    }
    let assets = release.get("assets")?.as_array()?;
    let find = |fallback: bool| {
        assets.iter().find_map(|asset| {
            let name = asset.get("name")?.as_str()?;
            let matches = match component {
                ReleaseComponent::App if fallback => name.starts_with("VpnProxy-Setup-") && name.ends_with(".exe"),
                ReleaseComponent::App => name == "VpnProxy-Setup-x64.exe",
                ReleaseComponent::WinpkFilter => {
                    (name.contains("Windows.Packet.Filter")
                        || name.contains("Windows Packet Filter"))
                        && name.ends_with(".x64.msi")
                }
                ReleaseComponent::Mihomo if fallback => {
                    name.starts_with("mihomo-windows-amd64-compatible-v") && name.ends_with(".zip")
                }
                ReleaseComponent::Mihomo => {
                    name.starts_with("mihomo-windows-amd64-v")
                        && name.ends_with(".zip")
                        && !name.contains("-go")
                        && !name.contains("-compatible")
                }
                ReleaseComponent::ExternalUi => name == "compressed-dist.tgz",
            };
            if !matches {
                return None;
            }
            let download_url = asset.get("browser_download_url")?.as_str()?;
            if !valid_download_url(download_url) {
                return None;
            }
            let sha256 = match asset.get("digest") {
                None | Some(Value::Null) => None,
                Some(value) => {
                    let hash = value.as_str()?.strip_prefix("sha256:")?;
                    if !valid_sha256(hash) {
                        return None;
                    }
                    Some(hash.to_ascii_lowercase())
                }
            };
            Some(ReleaseAsset {
                tag: tag.to_owned(),
                name: name.to_owned(),
                download_url: download_url.to_owned(),
                sha256,
            })
        })
    };
    find(false).or_else(|| {
        matches!(component, ReleaseComponent::Mihomo | ReleaseComponent::App)
            .then(|| find(true))
            .flatten()
    })
}

pub fn resolve_paths(cfg: &MihomoConfig, app_config_path: &Path) -> (PathBuf, Option<PathBuf>) {
    let base = app_config_path.parent().unwrap_or_else(|| Path::new("."));
    let resolve = |p: &Path| {
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base.join(p)
        }
    };
    let exe = resolve(&cfg.exe_path);
    let config = resolve(&cfg.config_path);
    let home = cfg
        .working_dir
        .as_deref()
        .map(resolve)
        .or_else(|| config.parent().map(Path::to_path_buf));
    let ui = if cfg.external_ui.is_empty() {
        None
    } else {
        let path = Path::new(&cfg.external_ui);
        if path.is_absolute() {
            Some(path.to_path_buf())
        } else {
            home.map(|home| home.join(path))
        }
    };
    (exe, ui)
}

pub fn components_status(cfg: &MihomoConfig, app_config_path: &Path) -> ComponentsStatus {
    let (exe, ui) = resolve_paths(cfg, app_config_path);
    let installed = exe.is_file();
    let (version, details) = if installed {
        match mihomo_version(&exe) {
            Ok(version) => (Some(version), None),
            Err(error) => (None, Some(error)),
        }
    } else {
        (None, None)
    };
    let external_ui = match ui {
        Some(path) => {
            let installed = path.join("index.html").is_file();
            let version = if installed {
                std::fs::read_to_string(path.join(".version"))
                    .ok()
                    .and_then(|v| {
                        let v = v.trim();
                        valid_version(v).then(|| v.to_owned())
                    })
            } else {
                None
            };
            ComponentState {
                installed,
                version,
                path: Some(path),
                ..Default::default()
            }
        }
        None => ComponentState::default(),
    };
    ComponentsStatus {
        winpkfilter: winpkfilter_status(),
        mihomo: ComponentState {
            installed,
            version,
            details,
            path: Some(exe),
            ..Default::default()
        },
        external_ui,
    }
}

fn mihomo_version(path: &Path) -> Result<String, String> {
    let mut command = Command::new(path);
    command
        .arg("-v")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000);
    }
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    // Drain stdout concurrently so a misbehaving process cannot block on a full pipe.
    let stdout = child.stdout.take().ok_or("missing stdout")?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        use std::io::Read;
        let mut output = Vec::new();
        let _ = stdout.take(8192).read_to_end(&mut output);
        let _ = sender.send(output);
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(format!("mihomo -v exited with {status}"));
                }
                let output = receiver
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|_| "mihomo -v output timed out".to_owned())?;
                return parse_mihomo_version(&String::from_utf8_lossy(&output))
                    .ok_or_else(|| "unrecognized mihomo version".into());
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match result {
                    Err(e) => e.to_string(),
                    _ => "mihomo -v timed out".into(),
                });
            }
        }
    }
}

#[cfg(not(windows))]
fn winpkfilter_status() -> ComponentState {
    ComponentState::default()
}

#[cfg(windows)]
fn winpkfilter_status() -> ComponentState {
    use winreg::{RegKey, enums::*};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let service = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Services\NDISRD")
        .is_ok();
    let mut state = ComponentState {
        installed: service,
        ..Default::default()
    };
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let Ok(root) = hklm.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | view,
        ) else {
            continue;
        };
        for key in root.enum_keys().flatten() {
            let Ok(entry) = root.open_subkey(&key) else {
                continue;
            };
            let name: String = entry.get_value("DisplayName").unwrap_or_default();
            let lower = name.to_ascii_lowercase();
            if !lower.contains("windows packet filter") && !lower.contains("winpkfilter") {
                continue;
            }
            state.installed = true;
            state.details = Some(name);
            state.version = entry
                .get_value::<String, _>("DisplayVersion")
                .ok()
                .filter(|v| valid_version(v));
            state.product_code = valid_guid(&key).then_some(key);
            return state;
        }
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn release(assets: Value) -> Value {
        json!({"tag_name":"v1.2.3", "assets":assets})
    }
    fn asset(name: &str) -> Value {
        json!({"name":name,"browser_download_url":format!("https://github.com/a/b/releases/download/v1/{name}")})
    }
    #[test]
    fn validates_inputs() {
        assert!(valid_guid("{01234567-89AB-CDEF-0123-456789ABCDEF}"));
        assert!(!valid_guid("01234567-89AB-CDEF-0123-456789ABCDEF"));
        assert!(!valid_guid("{01234567-89AB-CDEG-0123-456789ABCDEF}"));
        assert!(valid_version("v1.2.3-alpha+build"));
        assert!(!valid_version("../evil"));
        assert_eq!(
            parse_mihomo_version("Mihomo v1.19.0 windows amd64"),
            Some("v1.19.0".into())
        );
        assert_eq!(parse_mihomo_version("other v1"), None);
        assert!(valid_download_url(
            "https://release-assets.githubusercontent.com/a"
        ));
        for url in [
            "http://github.com/a",
            "https://github.com.evil.test/a",
            "https://user@github.com/a",
            "https://github.com:444/a",
        ] {
            assert!(!valid_download_url(url));
        }
    }
    #[test]
    fn checksums_are_exact_and_unambiguous() {
        let hash = "a".repeat(64);
        assert_eq!(
            parse_checksums(&format!("{hash}  a.zip\n{hash} *b.zip"), "b.zip"),
            Some(hash.clone())
        );
        assert_eq!(
            parse_checksums(
                &format!("{hash}  a.zip\n{}  a.zip", "b".repeat(64)),
                "a.zip"
            ),
            None
        );
        assert_eq!(parse_checksums("bad  a.zip", "a.zip"), None);
    }
    #[test]
    fn selects_expected_assets() {
        let assets = json!([
            asset("mihomo-windows-amd64-compatible-v1.zip"),
            asset("mihomo-windows-amd64-v1-go.zip"),
            asset("mihomo-windows-amd64-v1.zip"),
            asset("Windows.Packet.Filter.3.x64.msi"),
            asset("compressed-dist.tgz")
        ]);
        let r = release(assets);
        assert_eq!(
            select_release_asset(&r, ReleaseComponent::Mihomo)
                .unwrap()
                .name,
            "mihomo-windows-amd64-v1.zip"
        );
        assert!(select_release_asset(&r, ReleaseComponent::WinpkFilter).is_some());
        assert!(select_release_asset(
            &release(json!([asset("prefix.Windows.Packet.Filter.3.x64.msi")])),
            ReleaseComponent::WinpkFilter
        ).is_some());
        assert!(select_release_asset(&r, ReleaseComponent::ExternalUi).is_some());
        assert!(
            select_release_asset(
                &release(json!([asset("Windows Packet Filter 3.x64.msi")])),
                ReleaseComponent::WinpkFilter
            )
            .is_some()
        );
        assert!(
            select_release_asset(
                &release(json!([asset("mihomo-windows-amd64-compatible-v1.zip")])),
                ReleaseComponent::Mihomo
            )
            .is_some()
        );
        let mut a = asset("compressed-dist.tgz");
        a["digest"] = json!(format!("sha256:{}", "A".repeat(64)));
        assert_eq!(
            select_release_asset(&release(json!([a.clone()])), ReleaseComponent::ExternalUi)
                .unwrap()
                .sha256,
            Some("a".repeat(64))
        );
        a["digest"] = json!("sha256:bad");
        assert!(select_release_asset(&release(json!([a])), ReleaseComponent::ExternalUi).is_none());
    }
    #[test]
    fn selects_app_installer_and_checksums() {
        let mut installer = asset("VpnProxy-Setup-x64.exe");
        installer["digest"] = json!(format!("sha256:{}", "A".repeat(64)));
        let selected = select_release_asset(&release(json!([asset("VpnProxy-Setup-other.exe"), installer])), ReleaseComponent::App).unwrap();
        assert_eq!(selected.name, "VpnProxy-Setup-x64.exe");
        assert_eq!(selected.sha256, Some("a".repeat(64)));
        let selected = select_release_asset(&release(json!([asset("VpnProxy-Setup-x64.exe")])), ReleaseComponent::App).unwrap();
        assert_eq!(selected.sha256, None);
        assert_eq!(parse_checksums(&format!("{}  {}\n", "b".repeat(64), selected.name), &selected.name), Some("b".repeat(64)));
    }
    #[test]
    fn resolves_relative_paths() {
        let cfg = MihomoConfig {
            exe_path: "bin/mihomo.exe".into(),
            config_path: "mihomo/config.yaml".into(),
            working_dir: None,
            external_ui: "ui".into(),
            ..Default::default()
        };
        let (exe, ui) = resolve_paths(&cfg, Path::new("root/app.toml"));
        assert_eq!(exe, PathBuf::from("root/bin/mihomo.exe"));
        assert_eq!(ui, Some(PathBuf::from("root/mihomo/ui")));
    }
}
