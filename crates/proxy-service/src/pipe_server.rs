use anyhow::{Context, Result};
use proxy_common::config::{AppConfig, RulesConfig};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use windows::Win32::Storage::FileSystem::{CreateFileW, MoveFileExW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
use windows::Win32::Foundation::GENERIC_WRITE;
use proxy_common::ipc::{ControllerInfo, IpcRequest, IpcResponse};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use proxy_common::logging::{LogCategory, LogLevel};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::core::PCWSTR;

use crate::AppState;

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.0)));
            }
        }
    }
}

fn create_acl_pipe_server(pipe_name: &str, first_instance: bool) -> Result<NamedPipeServer> {
    // D:(A;;GA;;;SY) = Full Control для SYSTEM
    // (A;;GA;;;BA)   = Full Control для Builtin Administrators
    // (A;;GRGW;;;AU) = Read/Write для Authenticated Users (пользовательская сессия proxy-tray)
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)\0"
        .encode_utf16()
        .collect();

    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .context("ConvertStringSecurityDescriptorToSecurityDescriptorW failed")?;
    }
    let _guard = SecurityDescriptorGuard(sd);

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);

    let server = unsafe {
        opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut _)?
    };
    Ok(server)
}

pub async fn run_pipe_server(state: Arc<AppState>) -> Result<()> {
    let pipe_name = state.config.load().pipe_name.clone();
    let mut server = create_acl_pipe_server(&pipe_name, true)?;

    state.log(
        LogLevel::Info,
        LogCategory::Ipc,
        None,
        None,
        None,
        format!("Named Pipe сервер слушает {pipe_name}"),
    );

    loop {
        server.connect().await?;
        let client = server;
        server = create_acl_pipe_server(&pipe_name, false)?;

        let client_state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(e) = handle_client(client, client_state).await {
                tracing::debug!("IPC клиент отключился: {e:#}");
            }
        });
    }
}

async fn handle_client(pipe: NamedPipeServer, state: Arc<AppState>) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(pipe);
    let mut lines = BufReader::new(reader).lines();

    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }

        let mut stop_portable = false;
        let response = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(IpcRequest::StopPortable) => {
                let response = process_request(IpcRequest::StopPortable, &state);
                stop_portable = matches!(response, IpcResponse::Ok);
                response
            }
            Ok(IpcRequest::RefreshSubscription) => match crate::subscription::refresh_subscription(&state).await {
                Ok(()) => IpcResponse::Ok,
                Err(error) => IpcResponse::Error(format!("Subscription refresh failed: {error:#}")),
            },
            Ok(req) => process_request(req, &state),
            Err(e) => IpcResponse::Error(format!("Некорректный JSON запрос: {e}")),
        };

        let mut payload = serde_json::to_string(&response)?;
        payload.push('\n');
        let write_result = async {
            writer.write_all(payload.as_bytes()).await?;
            writer.flush().await
        }.await;
        if stop_portable {
            state.shutdown.notify_one();
            return write_result.context("Failed to send portable shutdown response");
        }
        write_result?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_common::config::{RuleAction, RuleEntry, RuleKind};

    #[test]
    fn stop_portable_respects_runtime_mode() {
        let portable = AppState::with_mode("config.toml".into(), AppConfig::default(), true);
        let service = AppState::new("config.toml".into(), AppConfig::default());
        assert!(matches!(process_request(IpcRequest::StopPortable, &portable), IpcResponse::Ok));
        assert!(matches!(process_request(IpcRequest::StopPortable, &service), IpcResponse::Error(message) if message.contains("управление службой")));
        assert!(portable.status().portable);
        assert!(!service.status().portable);
    }

    #[test]
    fn list_socks_listeners_reads_runtime_configuration() {
        let dir = std::env::temp_dir().join(format!("vpn-listeners-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = AppConfig::default();
        config.mihomo.config_path = "config.yaml".into();
        let state = AppState::new(dir.join("app.toml"), config);
        assert!(matches!(process_request(IpcRequest::ListSocksListeners, &state), IpcResponse::Error(_)));
        std::fs::write(dir.join("runtime.config.yaml"), "socks-port: 1080\nlisteners:\n  - {name: node, type: socks, listen: 127.0.0.1, port: 1081}\n").unwrap();
        match process_request(IpcRequest::ListSocksListeners, &state) {
            IpcResponse::SocksListeners(listeners) => {
                assert_eq!(listeners.len(), 2);
                assert_eq!(listeners[1].name, "node");
                assert_eq!(listeners[1].port, 1081);
            }
            response => panic!("unexpected response: {response:?}"),
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn update_rules_normalizes_and_rejects_invalid_entries() {
        let dir = std::env::temp_dir().join(format!("vpn-rule-normalization-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let state = AppState::new(path, AppConfig::default());
        let mut entry = RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy, socks_port: Some(1765), domains: vec!["Example.COM".into(), "example.com".into()] };
        assert!(matches!(process_request(IpcRequest::UpdateRules { entries: vec![entry.clone()], inherit_children: true }, &state), IpcResponse::Ok));
        assert_eq!(state.config.load().rules.entries[0].domains, vec!["example.com"]);
        entry.socks_port = Some(0);
        assert!(matches!(process_request(IpcRequest::UpdateRules { entries: vec![entry], inherit_children: true }, &state), IpcResponse::Error(_)));
        assert_eq!(state.config.load().rules.entries[0].socks_port, Some(1765));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn controller_ui_installation_requires_index_file() {
        let dir = std::env::temp_dir().join(format!("vpn-controller-ui-{}", std::process::id()));
        let ui = dir.join("mihomo").join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        let mut config = AppConfig::default();
        config.mihomo.working_dir = Some("mihomo".into());
        config.mihomo.external_ui = "ui".into();
        config.mihomo.external_controller = "127.0.0.1:9090".into();
        let path = dir.join("config.toml");
        let info = controller_info(&config, &path).unwrap();
        assert!(!info.ui_installed);
        assert_eq!(info.ui_dir, ui.to_string_lossy());
        std::fs::write(ui.join("index.html"), "").unwrap();
        assert!(controller_info(&config, &path).unwrap().ui_installed);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn controller_secret_is_persisted_and_reused() {
        let dir = std::env::temp_dir().join(format!("vpn-controller-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut config = AppConfig::default();
        config.mihomo.external_controller = "127.0.0.1:9090".into();
        let state = AppState::new(path.clone(), config);
        initialize_controller_secret(&state).unwrap();
        let secret = state.config.load().mihomo.controller_secret.clone();
        assert_eq!(secret.len(), 32);
        assert!(secret.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(AppConfig::load(&path).unwrap().mihomo.controller_secret, secret);
        initialize_controller_secret(&state).unwrap();
        assert_eq!(state.config.load().mihomo.controller_secret, secret);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn update_and_reload_preserve_protected_fields() {
        let dir = std::env::temp_dir().join(format!("vpn-ipc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let original = AppConfig::default();
        original.save(&path).unwrap();
        let state = AppState::new(path.clone(), original.clone());
        assert!(matches!(process_request(IpcRequest::SetEnabled { enabled: false }, &state), IpcResponse::Ok));
        let entries = vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy, socks_port: None, domains: vec![] }];
        assert!(matches!(process_request(IpcRequest::UpdateRules { entries: entries.clone(), inherit_children: false }, &state), IpcResponse::Ok));
        let live = state.config.load_full();
        let persisted = AppConfig::load(&path).unwrap();
        for config in [&*live, &persisted] {
            assert_eq!(config.rules.entries, entries);
            assert!(!config.rules.inherit_children);
            assert_eq!(config.mihomo.exe_path, original.mihomo.exe_path);
            assert_eq!(config.mihomo.config_path, original.mihomo.config_path);
            assert_eq!(config.pipe_name, original.pipe_name);
            assert!(!config.enabled);
            assert_eq!(config.dns.proxy_upstream, original.dns.proxy_upstream);
        }
        let mut changed = persisted;
        changed.rules.entries = entries;
        changed.enabled = true;
        changed.mihomo.exe_path = "C:\\untrusted.exe".into();
        changed.pipe_name = r"\\.\pipe\untrusted".into();
        changed.save(&path).unwrap();
        assert!(matches!(process_request(IpcRequest::ReloadConfig, &state), IpcResponse::Ok));
        assert_eq!(state.config.load().mihomo.exe_path, original.mihomo.exe_path);
        assert_eq!(state.config.load().pipe_name, original.pipe_name);
        assert!(state.enabled.load(Ordering::Relaxed));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn subscription_settings_preserve_relative_paths_and_other_sections() {
        let dir = std::env::temp_dir().join(format!("vpn-subscription-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut original = AppConfig::default();
        original.mihomo.exe_path = r"mihomo\mihomo.exe".into();
        original.mihomo.config_path = r"mihomo\config.yaml".into();
        original.mihomo.working_dir = Some("mihomo".into());
        original.save(&path).unwrap();
        let state = AppState::new(path.clone(), original.clone());
        let response = process_request(IpcRequest::UpdateSubscriptionSettings { url: "https://example.com/sub".into(), auto_update_hours: 12 }, &state);
        assert!(matches!(response, IpcResponse::Ok), "{response:?}");
        let disk = AppConfig::load(&path).unwrap();
        assert_eq!(disk.subscription.url, "https://example.com/sub");
        assert_eq!(disk.subscription.auto_update_hours, 12);
        assert_eq!(disk.mihomo.exe_path, original.mihomo.exe_path);
        assert_eq!(disk.mihomo.config_path, original.mihomo.config_path);
        assert_eq!(disk.mihomo.working_dir, original.mihomo.working_dir);
        assert_eq!(disk.pipe_name, original.pipe_name);
        assert_eq!(disk.dns.proxy_upstream, original.dns.proxy_upstream);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn update_adapters_preserves_other_settings() {
        let dir = std::env::temp_dir().join(format!("vpn-adapters-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut original = AppConfig::default();
        original.mihomo.exe_path = r"mihomo\mihomo.exe".into();
        original.mihomo.config_path = r"mihomo\config.yaml".into();
        original.mihomo.working_dir = Some("mihomo".into());
        original.save(&path).unwrap();
        let state = AppState::new(path.clone(), original.clone());
        let adapters = vec![r"\DEVICE\{123}".to_owned()];
        let response = process_request(IpcRequest::UpdateAdapters { adapters: adapters.clone() }, &state);
        assert!(matches!(response, IpcResponse::Ok), "{response:?}");
        let disk = AppConfig::load(&path).unwrap();
        assert_eq!(disk.adapters, adapters);
        assert_eq!(state.config.load().adapters, adapters);
        assert_eq!(disk.mihomo.exe_path, original.mihomo.exe_path);
        assert_eq!(disk.mihomo.config_path, original.mihomo.config_path);
        assert_eq!(disk.mihomo.working_dir, original.mihomo.working_dir);
        assert_eq!(disk.pipe_name, original.pipe_name);
        assert_eq!(disk.enabled, original.enabled);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_directory_junction() {
        let dir = std::env::temp_dir().join(format!("vpn-reparse-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        let link = dir.join("config.toml");
        std::fs::create_dir(&target).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output().unwrap();
        assert!(status.status.success(), "{}", String::from_utf8_lossy(&status.stderr));
        assert!(reject_reparse_point(&link).is_err());
        let state = AppState::new(link.clone(), AppConfig::default());
        let response = process_request(IpcRequest::UpdateRules { entries: vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy, socks_port: None, domains: vec![] }], inherit_children: false }, &state);
        assert!(matches!(response, IpcResponse::Error(ref message) if message.contains("check_reparse target")));
        assert!(state.config.load().rules.entries.is_empty());
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn relative_path_replaces_existing_file() {
        let name = format!("vpn-relative-{}-config.toml", std::process::id());
        let path = std::path::PathBuf::from(".").join(name);
        let original = AppConfig::default();
        original.save(&path).unwrap();
        let state = AppState::new(path.clone(), original);
        let entries = vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy, socks_port: None, domains: vec![] }];
        let response = process_request(IpcRequest::UpdateRules { entries: entries.clone(), inherit_children: false }, &state);
        assert!(matches!(response, IpcResponse::Ok), "{response:?}");
        assert_eq!(AppConfig::load(&path).unwrap().rules.entries, entries);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_destination_is_created() {
        let path = std::env::temp_dir().join(format!("vpn-missing-{}-config.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = AppState::new(path.clone(), AppConfig::default());
        let response = process_request(IpcRequest::UpdateRules { entries: vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy, socks_port: None, domains: vec![] }], inherit_children: false }, &state);
        assert!(matches!(response, IpcResponse::Ok));
        assert_eq!(state.config.load().rules.entries.len(), 1);
        assert_eq!(AppConfig::load(&path).unwrap().rules.entries.len(), 1);
        std::fs::remove_file(path).unwrap();
    }
}

pub(crate) fn reject_reparse_point(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || metadata.file_attributes() & 0x0400 != 0 => {
            anyhow::bail!("refusing reparse point: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("checking {}", path.display())),
    }
}

pub(crate) fn persist_config(path: &Path, config: &AppConfig) -> Result<()> {
    let path = std::path::absolute(path).context("resolve_path")?;
    reject_reparse_point(&path).context("check_reparse target")?;
    config.validate().context("validate_config")?;
    let content = toml::to_string_pretty(config).context("serialize_config")?;
    let parent = path.parent().context("resolve_parent")?;
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..128 {
        let temp = parent.join(format!(".vpn-service-{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let wide: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        let handle = match unsafe { CreateFileW(PCWSTR(wide.as_ptr()), GENERIC_WRITE.0, FILE_SHARE_NONE, None, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, None) } {
            Ok(handle) => handle,
            Err(e) if e.code().0 as u32 == 0x80070050 => continue,
            Err(e) => return Err(e).context("create_temp"),
        };
        let result = (|| -> Result<()> {
            {
                let mut file = unsafe { std::fs::File::from_raw_handle(handle.0) };
                file.write_all(content.as_bytes()).context("write_temp")?;
                file.sync_all().context("sync_temp")?;
            }
            reject_reparse_point(&temp).context("check_reparse temp")?;
            reject_reparse_point(&path).context("check_reparse target")?;
            let target: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            unsafe {
                MoveFileExW(PCWSTR(wide.as_ptr()), PCWSTR(target.as_ptr()), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
            }.context("move_file")?;
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        return result;
    }
    anyhow::bail!("create_temp: unable to create unique temporary config file")
}

pub(crate) fn initialize_controller_secret(state: &AppState) -> Result<()> {
    let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut config = (**state.config.load()).clone();
    if config.mihomo.external_controller.is_empty() || !config.mihomo.controller_secret.is_empty() {
        return Ok(());
    }
    let mut bytes = [0u8; 16];
    unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) }
        .ok().context("generate controller secret")?;
    let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    config.mihomo.controller_secret = secret;
    persist_config(&state.config_path, &config).context("persist controller secret")?;
    state.config.store(Arc::new(config));
    Ok(())
}

fn controller_info(config: &AppConfig, config_path: &Path) -> Result<ControllerInfo> {
    let cfg = &config.mihomo;
    let (_, port) = cfg.external_controller.rsplit_once(':').context("invalid controller address")?;
    let port: u16 = port.parse().context("invalid controller port")?;
    let controller_url = format!("http://127.0.0.1:{port}");
    let app_path = std::path::absolute(config_path).context("resolve app config path")?;
    let base = app_path.parent().context("app config has no parent")?;
    let resolve = |path: &Path| if path.is_absolute() { path.to_path_buf() } else { base.join(path) };
    let working_dir = cfg.working_dir.as_deref().map(resolve).unwrap_or_else(|| {
        resolve(&cfg.config_path).parent().unwrap_or(base).to_path_buf()
    });
    let ui_path = Path::new(&cfg.external_ui);
    let ui_dir = if ui_path.is_absolute() { ui_path.to_path_buf() } else { working_dir.join(ui_path) };
    let ui_installed = !cfg.external_ui.is_empty() && ui_dir.join("index.html").is_file();
    let ui_url = format!("{controller_url}/ui/");
    Ok(ControllerInfo {
        controller_url,
        ui_url,
        secret: cfg.controller_secret.clone(),
        ui_installed,
        ui_dir: if cfg.external_ui.is_empty() { String::new() } else { ui_dir.to_string_lossy().into_owned() },
    })
}

fn process_request(req: IpcRequest, state: &AppState) -> IpcResponse {
    match req {
        IpcRequest::StopPortable => {
            if state.portable { IpcResponse::Ok } else {
                IpcResponse::Error("Остановка службы Windows выполняется через управление службой".into())
            }
        }
        IpcRequest::GetControllerInfo => match controller_info(&state.config.load(), &state.config_path) {
            Ok(info) => IpcResponse::ControllerInfo(info),
            Err(error) => IpcResponse::Error(format!("Controller info unavailable: {error:#}")),
        },
        IpcRequest::ListSocksListeners => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            let result = (|| -> Result<_> {
                let cfg = crate::mihomo::resolve_mihomo_paths(&state.config.load().mihomo, &state.config_path)?;
                let runtime = cfg.config_path.parent().context("Mihomo config has no parent directory")?.join("runtime.config.yaml");
                let raw = std::fs::read_to_string(runtime).context("read runtime Mihomo configuration")?;
                crate::mihomo::socks_listeners_from_yaml(&raw)
            })();
            match result {
                Ok(listeners) => IpcResponse::SocksListeners(listeners),
                Err(error) => IpcResponse::Error(format!("SOCKS listeners unavailable: {error:#}")),
            }
        }
        IpcRequest::GetStatus => IpcResponse::Status(state.status()),
        IpcRequest::GetSubscription => IpcResponse::SubscriptionStatus(state.subscription.status(&state.config.load().subscription)),
        IpcRequest::UpdateSubscriptionSettings { url, auto_update_hours } => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut config = (**state.config.load()).clone();
            if config.subscription.url != url {
                config.subscription.last_updated_unix = 0;
            }
            config.subscription.url = url;
            config.subscription.auto_update_hours = auto_update_hours;
            match persist_config(&state.config_path, &config) {
                Ok(()) => { state.config.store(Arc::new(config)); IpcResponse::Ok }
                Err(e) => IpcResponse::Error(format!("Ошибка сохранения подписки: {e:#}")),
            }
        }
        IpcRequest::RefreshSubscription => IpcResponse::Error("Subscription refresh requires asynchronous handling".into()),
        IpcRequest::SetEnabled { enabled } => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut config = (**state.config.load()).clone();
            config.enabled = enabled;
            state.config.store(Arc::new(config));
            state.enabled.store(enabled, Ordering::Relaxed);
            state.log(
                LogLevel::Info,
                LogCategory::Service,
                None,
                None,
                None,
                if enabled {
                    "Прокси-маршрутизация ВКЛЮЧЕНА"
                } else {
                    "Прокси-маршрутизация ВЫКЛЮЧЕНА (Pass-Through)"
                },
            );
            if let Some(ctrl) = state.interceptor.get() {
                ctrl.set_enabled(enabled);
            }
            IpcResponse::Ok
        }
        IpcRequest::GetRules => IpcResponse::Rules(state.config.load().rules.clone()),
        IpcRequest::ListAdapters => {
            match crate::adapters::list_adapters(&state.config.load().adapters) {
                Ok(adapters) => IpcResponse::Adapters(adapters),
                Err(e) => IpcResponse::Error(format!("Ошибка получения адаптеров: {e:#}")),
            }
        }
        IpcRequest::UpdateAdapters { adapters } => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            if adapters.iter().any(|name| name.trim().is_empty() || name.contains('\0')) {
                return IpcResponse::Error("Adapter names must not be empty or contain NUL".into());
            }
            let mut config = (**state.config.load()).clone();
            config.adapters = adapters;
            match persist_config(&state.config_path, &config) {
                Ok(()) => {
                    if let Some(ctrl) = state.interceptor.get() { ctrl.set_adapters(config.adapters.clone()); }
                    state.config.store(Arc::new(config));
                    IpcResponse::Ok
                }
                Err(e) => IpcResponse::Error(format!("Ошибка сохранения конфига: {e:#}")),
            }
        }
        IpcRequest::ListRunningProcesses => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            IpcResponse::RunningProcesses(state.process_table.list_running_processes(&state.config.load(), state.mihomo.snapshot().pid))
        }
        IpcRequest::UpdateRules { entries, inherit_children } => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut config = (**state.config.load()).clone();
            config.rules = RulesConfig { entries, inherit_children };
            if let Err(error) = config.rules.normalize_and_validate() {
                return IpcResponse::Error(format!("Invalid rules: {error}"));
            }
            match persist_config(&state.config_path, &config) {
                Ok(()) => { state.config.store(Arc::new(config)); state.process_table.invalidate_rules_cache(); IpcResponse::Ok }
                Err(e) => IpcResponse::Error(format!("Ошибка сохранения конфига: {e:#}")),
            }
        }
        IpcRequest::ReloadConfig => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            match AppConfig::load(&state.config_path) {
                Ok(disk) => {
                    let mut config = (**state.config.load()).clone();
                    config.rules = disk.rules;
                    config.enabled = disk.enabled;
                    let enabled = disk.enabled;
                    state.config.store(Arc::new(config));
                    state.process_table.invalidate_rules_cache();
                    state.enabled.store(enabled, Ordering::Relaxed);
                    if let Some(ctrl) = state.interceptor.get() { ctrl.set_enabled(enabled); }
                    IpcResponse::Ok
                }
                Err(e) => IpcResponse::Error(format!("Ошибка загрузки конфига: {e}")),
            }
        }
        IpcRequest::RestartMihomo => {
            state.mihomo.request_restart();
            IpcResponse::Ok
        }
        IpcRequest::PollLogs { since_seq, limit } => {
            let entries = state.logs.poll_since(since_seq, limit.min(500));
            IpcResponse::Logs(entries)
        }
    }
}
