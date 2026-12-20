use anyhow::{Context, Result};
use proxy_common::config::AppConfig;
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

fn process_request(req: IpcRequest, state: &AppState) -> IpcResponse {
    match req {
        IpcRequest::GetStatus => IpcResponse::Status(state.status()),
        IpcRequest::SetEnabled { enabled } => {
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
        IpcRequest::ReloadConfig => {
            if !state.config_path.exists() {
                return IpcResponse::Error(format!(
                    "Файл {} не найден",
                    state.config_path.display()
                ));
            }
            match AppConfig::load(&state.config_path) {
                Ok(new_cfg) => {
                    let enabled = new_cfg.enabled;
                    state.config.store(Arc::new(new_cfg));
                    state.enabled.store(enabled, Ordering::Relaxed);
                    if let Some(ctrl) = state.interceptor.get() {
                        ctrl.set_enabled(enabled);
                    }
                    state.refresh_auto_doh_warning();
                    state.log(
                        LogLevel::Info,
                        LogCategory::Service,
                        None,
                        None,
                        None,
                        "Конфигурация перезагружена (hot-reload)",
                    );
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
