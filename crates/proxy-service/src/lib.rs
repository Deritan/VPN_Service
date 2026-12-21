use anyhow::Result;
use arc_swap::ArcSwap;
use proxy_common::config::AppConfig;
use proxy_common::ipc::ServiceStatus;
use proxy_common::logging::{LogCategory, LogLevel, RingLogBuffer};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;


pub mod adapters;
pub mod dns;
pub mod dns_etw;
pub mod interceptor;
pub mod mihomo;
pub mod pipe_server;
pub mod process_table;
pub mod service;
pub mod stack;
pub mod subscription;
pub mod udp;

pub struct AppState {
    pub config_path: PathBuf,
    pub portable: bool,
    pub config: ArcSwap<AppConfig>,
    pub config_update_lock: std::sync::Mutex<()>,
    pub enabled: AtomicBool,
    pub logs: RingLogBuffer,
    pub mihomo: Arc<mihomo::MihomoManager>,
    pub subscription: subscription::SubscriptionManager,
    pub process_table: Arc<process_table::ProcessTable>,
    pub auto_doh_warning: std::sync::Mutex<Option<String>>,
    pub dns_correlator: Arc<dns_etw::EtwDnsCorrelator>,
    pub domain_ip_cache: dns::DomainIpCache,
    pub interceptor: std::sync::OnceLock<Arc<interceptor::InterceptorController>>,
    pub shutdown: Notify,
}

impl AppState {
    pub fn new(config_path: PathBuf, config: AppConfig) -> Arc<Self> {
        Self::with_mode(config_path, config, false)
    }

    pub fn with_mode(config_path: PathBuf, config: AppConfig, portable: bool) -> Arc<Self> {
        let domain_ip_cache = dns::DomainIpCache::new(config.dns.cache_max_entries);
        let enabled = AtomicBool::new(config.enabled);
        let logs = RingLogBuffer::new(2000);
        let mihomo = Arc::new(mihomo::MihomoManager::new());
        let process_table = Arc::new(process_table::ProcessTable::new());
        Arc::new(Self {
            config_path,
            portable,
            config: ArcSwap::from_pointee(config),
            config_update_lock: std::sync::Mutex::new(()),
            enabled,
            logs,
            mihomo,
            subscription: subscription::SubscriptionManager::default(),
            process_table,
            auto_doh_warning: std::sync::Mutex::new(None),
            dns_correlator: Arc::new(dns_etw::EtwDnsCorrelator::new()),
            domain_ip_cache,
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

    pub fn refresh_auto_doh_warning(&self) {
        let warning = dns::detect_auto_doh_warning();
        if let Ok(mut current) = self.auto_doh_warning.lock() {
            if *current != warning {
                if let Some(message) = &warning {
                    self.log(
                        LogLevel::Warn,
                        LogCategory::Dns,
                        None,
                        None,
                        None,
                        message.clone(),
                    );
                }
                *current = warning;
            }
        }
    }

    pub fn status(&self) -> ServiceStatus {
        let m = self.mihomo.snapshot();
        ServiceStatus {
            portable: self.portable,
            enabled: self.enabled.load(Ordering::Relaxed),
            mihomo_running: m.running,
            mihomo_pid: m.pid,
            mihomo_socks_port: m.socks_port,
            mihomo_restarts: m.restarts,
            last_error: m.last_error,
            auto_doh_warning: self
                .auto_doh_warning
                .lock()
                .ok()
                .and_then(|warning| warning.clone()),
        }
    }
}

pub async fn run_core(state: Arc<AppState>) -> Result<()> {
    pipe_server::initialize_controller_secret(&state)?;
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

    let doh_state = Arc::clone(&state);
    let doh_task = tokio::spawn(async move {
        loop {
            let state = Arc::clone(&doh_state);
            let _ = tokio::task::spawn_blocking(move || state.refresh_auto_doh_warning()).await;
            tokio::time::sleep(std::time::Duration::from_secs(15)).await;
        }
    });

    let mihomo_state = Arc::clone(&state);
    let mihomo_task = tokio::spawn(async move {
        mihomo::run_supervisor(mihomo_state).await;
    });

    let subscription_state = Arc::clone(&state);
    let subscription_task = tokio::spawn(async move {
        subscription::run_auto_update(subscription_state).await;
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

    let dns_etw = match dns_etw::DnsEtwController::start(Arc::clone(&state.dns_correlator)) {
        Ok(controller) => Some(controller),
        Err(error) => {
            state.log(
                LogLevel::Error,
                LogCategory::Dns,
                None,
                None,
                None,
                format!("DNS ETW недоступен; запросы Dnscache будут DIRECT: {error:#}"),
            );
            None
        }
    };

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
    if let Some(controller) = dns_etw {
        controller.stop();
    }
    state.mihomo.stop();
    doh_task.abort();
    subscription_task.abort();
    mihomo_task.abort();
    pipe_task.abort();

    Ok(())
}
