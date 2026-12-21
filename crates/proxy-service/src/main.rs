use anyhow::{Context, Result};
use proxy_common::config::AppConfig;
use proxy_service::{AppState, run_core, service};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use tracing_subscriber::EnvFilter;
use windows::Win32::System::Console::SetConsoleCtrlHandler;
use windows::core::BOOL;

mod service_management;
mod components_cli;
mod components_archive;
mod components_runtime;

static CONSOLE_SHUTDOWN_STATE: OnceLock<Arc<AppState>> = OnceLock::new();

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    if let Some(state) = CONSOLE_SHUTDOWN_STATE.get() {
        state.shutdown.notify_one();
    }
    BOOL::from(true)
}

fn parse_args() -> Result<(bool, PathBuf, Option<&'static str>)> {
    let mut console = false;
    let mut command = None;
    let mut config_path = std::env::current_exe()
        .context("Не удалось определить путь к proxy-service.exe")?
        .with_file_name("config.toml");

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--console" | "-c" => console = true,
            "--install-service" | "--uninstall-service" | "--start-service" | "--stop-service" => {
                anyhow::ensure!(command.is_none(), "Only one service command may be specified");
                command = Some(match arg.as_str() {
                    "--install-service" => "install",
                    "--uninstall-service" => "uninstall",
                    "--start-service" => "start",
                    _ => "stop",
                });
            }
            "--config" => {
                config_path = PathBuf::from(args.next().context("--config requires a path")?);
            }
            _ => {}
        }
    }

    Ok((console, config_path, command))
}

fn load_or_default_config(path: &PathBuf) -> Result<AppConfig> {
    if path.exists() {
        AppConfig::load(path).with_context(|| format!("Не удалось загрузить {}", path.display()))
    } else {
        tracing::warn!(
            "Файл {} не найден, используются настройки по умолчанию",
            path.display()
        );
        Ok(AppConfig::default())
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some((kind, config_path, status_path, uninstall)) = components_cli::parse_component_args(&raw_args)? {
        anyhow::ensure!(!components_cli::is_service_mode(&raw_args), "Component action cannot be combined with service mode");
        return components_cli::run(kind, &config_path, status_path.as_deref(), uninstall);
    }

    let (console, config_path, command) = parse_args()?;
    if let Some(command) = command {
        anyhow::ensure!(!console, "Service commands cannot be combined with --console");
        return service_management::manage(command, &config_path);
    }

    if console {
        let config = load_or_default_config(&config_path)?;
        let state = AppState::with_mode(config_path, config, true);
        let _ = CONSOLE_SHUTDOWN_STATE.set(Arc::clone(&state));
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), true);
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        rt.block_on(async move {
            let shutdown_state = state.clone();
            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    shutdown_state.shutdown.notify_one();
                }
            });
            run_core(state).await
        })?;
        Ok(())
    } else {
        service::run_windows_service(config_path)
    }
}
