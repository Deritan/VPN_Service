use anyhow::Result;
use arc_swap::ArcSwap;
use proxy_common::config::AppConfig;
use proxy_common::ipc::ServiceStatus;
use proxy_common::logging::{LogCategory, LogLevel, RingLogBuffer};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

pub mod dns;
pub mod interceptor;
pub mod mihomo;
pub mod pipe_server;
pub mod process_table;
pub mod service;

pub struct AppState {
    pub config_path: PathBuf,
    pub config: ArcSwap<AppConfig>,
    pub enabled: AtomicBool,
    pub logs: RingLogBuffer,
    pub mihomo: Arc<mihomo::MihomoManager>,
    pub process_table: Arc<process_table::ProcessTable>,
    pub interceptor: std::sync::OnceLock<Arc<interceptor::InterceptorController>>,
    pub shutdown: Notify,
}

impl AppState {
    pub fn new(config_path: PathBuf, config: AppConfig) -> Arc<Self> {
        let enabled = AtomicBool::new(config.enabled);
        let logs = RingLogBuffer::new(2000);
        let mihomo = Arc::new(mihomo::MihomoManager::new());
        let process_table = Arc::new(process_table::ProcessTable::new());
        Arc::new(Self {
            config_path,
            config: ArcSwap::from_pointee(config),
            enabled,
            logs,
            mihomo,
            process_table,
            interceptor: std::sync::OnceLock::new(),
            shutdown: Notify::new(),
        })
    }

    pub fn log(
        &self,
        level: LogLevel,
        category: LogCategory,
        pid: Option<u32>,
        process: Option<String>,
        action: Option<String>,
        message: impl Into<String>,
    ) {
        let msg = message.into();
        match level {
            LogLevel::Trace => tracing::trace!(?category, ?pid, "{msg}"),
            LogLevel::Debug => tracing::debug!(?category, ?pid, "{msg}"),
            LogLevel::Info => tracing::info!(?category, ?pid, "{msg}"),
            LogLevel::Warn => tracing::warn!(?category, ?pid, "{msg}"),
            LogLevel::Error => tracing::error!(?category, ?pid, "{msg}"),
        }
        self.logs.push(level, category, pid, process, action, msg);
    }

    pub fn status(&self) -> ServiceStatus {
        let m = self.mihomo.snapshot();
        ServiceStatus {
            enabled: self.enabled.load(Ordering::Relaxed),
            mihomo_running: m.running,
            mihomo_pid: m.pid,
            mihomo_socks_port: m.socks_port,
            mihomo_restarts: m.restarts,
            last_error: m.last_error,
            auto_doh_warning: None,
        }
    }
}

pub async fn run_core(state: Arc<AppState>) -> Result<()> {
    state.log(
        LogLevel::Info,
        LogCategory::Service,
        None,
        None,
        None,
        format!(
            "Запуск proxy-service (конфиг: {})",
            state.config_path.display()
        ),
    );

    let mihomo_state = Arc::clone(&state);
    let mihomo_task = tokio::spawn(async move {
        mihomo::run_supervisor(mihomo_state).await;
    });

    let pipe_state = Arc::clone(&state);
    let pipe_task = tokio::spawn(async move {
        if let Err(e) = pipe_server::run_pipe_server(pipe_state.clone()).await {
            pipe_state.log(
                LogLevel::Error,
                LogCategory::Ipc,
                None,
                None,
                None,
                format!("Ошибка Named Pipe сервера: {e:#}"),
            );
        }
    });

    match interceptor::InterceptorController::start(Arc::clone(&state)) {
        Ok(ctrl) => {
            let _ = state.interceptor.set(ctrl);
        }
        Err(e) => {
            state.log(
                LogLevel::Error,
                LogCategory::Interceptor,
                None,
                None,
                None,
                format!("Перехватчик NDISAPI не запущен: {e:#}"),
            );
        }
    }

    state.shutdown.notified().await;
    state.log(
        LogLevel::Info,
        LogCategory::Service,
        None,
        None,
        None,
        "Получен сигнал остановки службы...",
    );

    if let Some(ctrl) = state.interceptor.get() {
        ctrl.stop();
    }
    state.mihomo.stop();
    mihomo_task.abort();
    pipe_task.abort();

    Ok(())
}
