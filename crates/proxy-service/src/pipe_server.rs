use anyhow::{Context, Result};
use proxy_common::config::{AppConfig, RulesConfig};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use windows::Win32::Storage::FileSystem::{CreateFileW, SetFileInformationByHandle, FileRenameInfo, FILE_RENAME_INFO, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE};
use windows::Win32::Foundation::{GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::DELETE;
use proxy_common::ipc::{IpcRequest, IpcResponse};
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

        let response = match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => process_request(req, &state),
            Err(e) => IpcResponse::Error(format!("Некорректный JSON запрос: {e}")),
        };

        let mut payload = serde_json::to_string(&response)?;
        payload.push('\n');
        writer.write_all(payload.as_bytes()).await?;
        writer.flush().await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxy_common::config::{RuleAction, RuleEntry, RuleKind};

    #[test]
    fn update_and_reload_preserve_protected_fields() {
        let dir = std::env::temp_dir().join(format!("vpn-ipc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let original = AppConfig::default();
        original.save(&path).unwrap();
        let state = AppState::new(path.clone(), original.clone());
        assert!(matches!(process_request(IpcRequest::SetEnabled { enabled: false }, &state), IpcResponse::Ok));
        let entries = vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy }];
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
        let response = process_request(IpcRequest::UpdateRules { entries: vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy }], inherit_children: false }, &state);
        assert!(matches!(response, IpcResponse::Error(_)));
        assert!(state.config.load().rules.entries.is_empty());
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_destination_is_created() {
        let path = std::env::temp_dir().join(format!("vpn-missing-{}-config.toml", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = AppState::new(path.clone(), AppConfig::default());
        let response = process_request(IpcRequest::UpdateRules { entries: vec![RuleEntry { kind: RuleKind::ExeName, pattern: "test.exe".into(), action: RuleAction::Proxy }], inherit_children: false }, &state);
        assert!(matches!(response, IpcResponse::Ok));
        assert_eq!(state.config.load().rules.entries.len(), 1);
        assert_eq!(AppConfig::load(&path).unwrap().rules.entries.len(), 1);
        std::fs::remove_file(path).unwrap();
    }
}

fn reject_reparse_point(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || metadata.file_attributes() & 0x0400 != 0 => {
            anyhow::bail!("refusing reparse point: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("checking {}", path.display())),
    }
}

fn persist_config(path: &Path, config: &AppConfig) -> Result<()> {
    reject_reparse_point(path)?;
    config.validate()?;
    let content = toml::to_string_pretty(config)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    static NEXT: AtomicU64 = AtomicU64::new(0);
    for _ in 0..128 {
        let temp = parent.join(format!(".vpn-service-{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let wide: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        let handle = match unsafe { CreateFileW(PCWSTR(wide.as_ptr()), GENERIC_WRITE.0 | DELETE.0, FILE_SHARE_NONE, None, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, None) } {
            Ok(handle) => handle,
            Err(e) if e.code().0 as u32 == 0x80070050 => continue,
            Err(e) => return Err(e.into()),
        };
        let result = (|| -> Result<()> {
            let mut file = unsafe { std::fs::File::from_raw_handle(handle.0) };
            reject_reparse_point(&temp)?;
            file.write_all(content.as_bytes())?;
            file.sync_all()?;
            reject_reparse_point(path)?;
            let target = std::path::absolute(path)?;
            let target: Vec<u16> = target.as_os_str().encode_wide().collect();
            let offset = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
            let bytes = offset + target.len() * 2;
            let mut storage = vec![0usize; bytes.div_ceil(std::mem::size_of::<usize>())];
            let info = storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
            unsafe {
                (*info).Anonymous.ReplaceIfExists = true.into();
                (*info).FileNameLength = (target.len() * 2).try_into()?;
                std::ptr::copy_nonoverlapping(target.as_ptr(), std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(), target.len());
                SetFileInformationByHandle(HANDLE(file.as_raw_handle()), FileRenameInfo, info.cast(), bytes.try_into()?)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        return result;
    }
    anyhow::bail!("unable to create unique temporary config file")
}

fn process_request(req: IpcRequest, state: &AppState) -> IpcResponse {
    match req {
        IpcRequest::GetStatus => IpcResponse::Status(state.status()),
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
        IpcRequest::ListRunningProcesses => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            IpcResponse::RunningProcesses(state.process_table.list_running_processes(&state.config.load(), state.mihomo.snapshot().pid))
        }
        IpcRequest::UpdateRules { entries, inherit_children } => {
            let _guard = state.config_update_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut config = (**state.config.load()).clone();
            if entries.iter().any(|entry| entry.pattern.trim().is_empty() || entry.pattern.contains('\0')) {
                return IpcResponse::Error("Rule patterns must not be empty or contain NUL".into());
            }
            config.rules = RulesConfig { entries, inherit_children };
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
