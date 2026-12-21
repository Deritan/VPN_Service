use crate::components::{self, Action as ComponentAction};
use crate::windows_settings::{self, ServiceStatus as WindowsServiceStatus};
use proxy_common::components::{ComponentActionResult, ComponentsStatus};
use anyhow::Result;
use eframe::egui;
use proxy_common::config::{RuleAction, RuleEntry, RuleKind, RulesConfig};
use proxy_common::ipc::{AdapterInfo, ControllerInfo, IpcRequest, IpcResponse, RunningProcess, ServiceStatus, SocksListenerInfo, SubscriptionStatus, SubscriptionUserInfo};
use proxy_common::logging::{LogCategory, LogEntry};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use crate::pipe_client::PipeClient;

pub fn run_ui_window(pipe_name: String) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([600.0, 400.0])
            .with_title("VPN Proxy Router"),
        ..Default::default()
    };
    eframe::run_native(
        "VPN Proxy Router",
        options,
        Box::new(move |_| Ok(Box::new(ProxyUiApp::new(pipe_name)))),
    )
    .map_err(|e| anyhow::anyhow!("Ошибка eframe: {e}"))
}

enum Command {
    Refresh { seq: u64, logs: bool },
    Status,
    Rules,
    Processes,
    Update(RulesConfig),
    Enabled(bool),
    Restart,
    StopPortable,
    Adapters,
    SocksListeners,
    UpdateAdapters(Vec<String>),
    SystemSettings,
    ControllerInfo,
    Subscription,
    SaveSubscription(SubscriptionForm),
    ServiceAction(&'static str),
    Autostart(bool),
}
enum Reply {
    Status(Result<ServiceStatus, String>),
    Logs(Result<Vec<LogEntry>, String>),
    Rules(Result<RulesConfig, String>),
    Processes(Result<Vec<RunningProcess>, String>),
    Updated(Result<(), String>),
    Action(Result<(), String>),
    Adapters(Result<Vec<AdapterInfo>, String>),
    SocksListeners(Result<Vec<SocksListenerInfo>, String>),
    AdaptersUpdated(Result<(), String>),
    SystemSettings(Result<WindowsServiceStatus, String>, Result<bool, String>),
    SystemAction(Result<(), String>),
    ControllerInfo(Result<ControllerInfo, String>),
    Subscription(Result<SubscriptionStatus, String>),
    SubscriptionSaved(SubscriptionForm, Result<(), String>),
    SubscriptionRefreshed(Option<SubscriptionForm>, Result<(), String>),
    ComponentsStatus(Result<ComponentsStatus, String>),
    ComponentUpdates([Result<String, String>; 4]),
    ComponentAction(Result<ComponentActionResult, String>),
}

fn request(client: &PipeClient, request: IpcRequest) -> Result<IpcResponse, String> {
    match client.send(&request).map_err(|e| format!("{e:#}"))? {
        IpcResponse::Error(error) => Err(error),
        response => Ok(response),
    }
}
fn expect_ok(client: &PipeClient, command: IpcRequest) -> Result<(), String> {
    match request(client, command)? {
        IpcResponse::Ok => Ok(()),
        _ => Err("Неожиданный ответ службы".into()),
    }
}
fn worker(pipe_name: String, commands: Receiver<Command>, replies: Sender<Reply>) {
    let client = PipeClient::new(pipe_name);
    while let Ok(command) = commands.recv() {
        let reply = match command {
            Command::Refresh { seq, logs } => {
                let _ = replies.send(Reply::Status(
                    client.get_status().map_err(|e| format!("{e:#}")),
                ));
                if logs {
                    Reply::Logs(client.poll_logs(seq, 200).map_err(|e| format!("{e:#}")))
                } else {
                    Reply::Logs(Ok(Vec::new()))
                }
            }
            Command::Status => Reply::Status(client.get_status().map_err(|e| format!("{e:#}"))),
            Command::Rules => {
                Reply::Rules(request(&client, IpcRequest::GetRules).and_then(|response| {
                    match response {
                        IpcResponse::Rules(rules) => Ok(rules),
                        _ => Err("Неожиданный ответ службы".into()),
                    }
                }))
            }
            Command::Processes => {
                Reply::Processes(request(&client, IpcRequest::ListRunningProcesses).and_then(
                    |response| match response {
                        IpcResponse::RunningProcesses(processes) => Ok(processes),
                        _ => Err("Неожиданный ответ службы".into()),
                    },
                ))
            }
            Command::Update(rules) => Reply::Updated(expect_ok(
                &client,
                IpcRequest::UpdateRules {
                    entries: rules.entries,
                    inherit_children: rules.inherit_children,
                },
            )),
            Command::Enabled(enabled) => {
                Reply::Action(client.set_enabled(enabled).map_err(|e| format!("{e:#}")))
            }
            Command::Restart => {
                Reply::Action(client.restart_mihomo().map_err(|e| format!("{e:#}")))
            }
            Command::StopPortable => Reply::Action(expect_ok(&client, IpcRequest::StopPortable)),
            Command::Adapters => Reply::Adapters(
                request(&client, IpcRequest::ListAdapters).and_then(|response| match response {
                    IpcResponse::Adapters(adapters) => Ok(adapters),
                    _ => Err("Неожиданный ответ службы".into()),
                }),
            ),
            Command::SocksListeners => Reply::SocksListeners(
                request(&client, IpcRequest::ListSocksListeners).and_then(|response| match response {
                    IpcResponse::SocksListeners(listeners) => Ok(listeners),
                    _ => Err("Неожиданный ответ службы".into()),
                }),
            ),
            Command::UpdateAdapters(adapters) => {
                Reply::AdaptersUpdated(expect_ok(&client, adapter_update_request(adapters)))
            }
            Command::ControllerInfo => Reply::ControllerInfo(client.get_controller_info().map_err(|e| format!("{e:#}"))),
            Command::Subscription => Reply::Subscription(request(&client, IpcRequest::GetSubscription).and_then(|response| match response {
                IpcResponse::SubscriptionStatus(status) => Ok(status),
                _ => Err("Неожиданный ответ службы".into()),
            })),
            Command::SaveSubscription(form) => {
                let result = expect_ok(&client, form.request());
                Reply::SubscriptionSaved(form, result)
            }
            Command::SystemSettings => Reply::SystemSettings(
                windows_settings::service_status().map_err(|e| format!("{e:#}")),
                windows_settings::autostart_enabled().map_err(|e| format!("{e:#}")),
            ),
            Command::ServiceAction(args) => Reply::SystemAction(
                windows_settings::launch_elevated(args).map_err(|e| format!("{e:#}")),
            ),
            Command::Autostart(enabled) => Reply::SystemAction(
                windows_settings::set_autostart(enabled).map_err(|e| format!("{e:#}")),
            ),
        };
        if replies.send(reply).is_err() {
            break;
        }
    }
}

fn adapter_update_request(adapters: Vec<String>) -> IpcRequest {
    IpcRequest::UpdateAdapters { adapters }
}

#[derive(PartialEq)]
enum Tab {
    Applications,
    Settings,
    Logs,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum CategoryFilter {
    All,
    Dns,
    Tcp,
    Udp,
    Service,
}

impl CategoryFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Dns => "DNS",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Service => "Service",
        }
    }

    fn matches(self, entry: &LogEntry) -> bool {
        match self {
            Self::All => true,
            Self::Dns => entry.category == LogCategory::Dns,
            Self::Tcp => {
                entry.category == LogCategory::Interceptor && entry.message.contains("[TCP]")
            }
            Self::Udp => {
                entry.category == LogCategory::Interceptor && entry.message.contains("[UDP]")
            }
            Self::Service => entry.category == LogCategory::Service,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActionFilter {
    All,
    Proxy,
    Direct,
}

impl ActionFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Proxy => "PROXY",
            Self::Direct => "DIRECT",
        }
    }

    fn matches(self, entry: &LogEntry) -> bool {
        self == Self::All
            || entry
                .action
                .as_deref()
                .is_some_and(|action| action.eq_ignore_ascii_case(self.label()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SubscriptionForm {
    url: String,
    auto_update_hours: u32,
}

impl SubscriptionForm {
    fn request(&self) -> IpcRequest {
        IpcRequest::UpdateSubscriptionSettings { url: self.url.clone(), auto_update_hours: self.auto_update_hours }
    }
}

impl From<&SubscriptionStatus> for SubscriptionForm {
    fn from(status: &SubscriptionStatus) -> Self {
        Self { url: status.url.clone(), auto_update_hours: status.auto_update_hours }
    }
}

fn subscription_dirty(form: &SubscriptionForm, baseline: Option<&SubscriptionForm>) -> bool {
    baseline.is_some_and(|baseline| form != baseline)
}

struct ProxyUiApp {
    commands: Sender<Command>,
    reply_sender: Sender<Reply>,
    replies: Receiver<Reply>,
    pipe_name: String,
    subscription: Option<SubscriptionStatus>,
    subscription_form: SubscriptionForm,
    subscription_baseline: Option<SubscriptionForm>,
    subscription_error: Option<String>,
    subscription_loading: bool,
    subscription_saving: bool,
    subscription_refreshing: bool,
    subscription_last_poll: Instant,
    tab: Tab,
    status: Option<ServiceStatus>,
    connection_error: Option<String>,
    rules_error: Option<String>,
    processes_error: Option<String>,
    adapters_error: Option<String>,
    listeners_error: Option<String>,
    logs_error: Option<String>,
    error: Option<String>,
    rules: Option<RulesConfig>,
    rules_baseline: Option<RulesConfig>,
    rules_submitted: Option<RulesConfig>,
    listeners: Vec<SocksListenerInfo>,
    domain_editor: Option<usize>,
    domain_input: String,
    processes: Vec<RunningProcess>,
    process_filter: String,
    logs: Vec<LogEntry>,
    log_filter: String,
    log_category: CategoryFilter,
    log_action: ActionFilter,
    paused: bool,
    last_seq: u64,
    last_poll: Instant,
    polling: bool,
    applying: bool,
    adapters: Option<Vec<AdapterInfo>>,
    adapters_dirty: bool,
    show_hidden_adapters: bool,
    adapters_loading: bool,
    adapters_applying: bool,
    system_status: Option<WindowsServiceStatus>,
    autostart: Option<bool>,
    system_busy: bool,
    system_refresh_at: Option<Instant>,
    adapter_message: Option<String>,
    system_status_error: Option<String>,
    autostart_error: Option<String>,
    confirm_install: bool,
    install_acknowledged: bool,
    system_message: Option<String>,
    controller_info: Option<ControllerInfo>,
    controller_error: Option<String>,
    key_copied_at: Option<Instant>,
    components_status: Option<ComponentsStatus>,
    components_error: Option<String>,
    components_loading: bool,
    components_refresh_pending: bool,
    component_updates: Option<[Result<String, String>; 4]>,
    updates_loading: bool,
    component_busy: Option<&'static str>,
    component_result: Option<Result<ComponentActionResult, String>>,
}
impl ProxyUiApp {
    fn new(pipe_name: String) -> Self {
        let (commands, rx) = mpsc::channel();
        let (tx, replies) = mpsc::channel();
        let worker_pipe = pipe_name.clone();
        let reply_sender = tx.clone();
        std::thread::spawn(move || worker(worker_pipe, rx, tx));
        let _ = commands.send(Command::SystemSettings);
        Self {
            commands,
            reply_sender,
            replies,
            pipe_name,
            subscription: None,
            subscription_form: SubscriptionForm::default(),
            subscription_baseline: None,
            subscription_error: None,
            subscription_loading: false,
            subscription_saving: false,
            subscription_refreshing: false,
            subscription_last_poll: Instant::now(),
            tab: Tab::Applications,
            status: None,
            connection_error: None,
            rules_error: None,
            processes_error: None,
            adapters_error: None,
            listeners_error: None,
            logs_error: None,
            error: None,
            rules: None,
            rules_baseline: None,
            rules_submitted: None,
            listeners: Vec::new(),
            domain_editor: None,
            domain_input: String::new(),
            processes: Vec::new(),
            process_filter: String::new(),
            logs: Vec::new(),
            log_filter: String::new(),
            log_category: CategoryFilter::All,
            log_action: ActionFilter::All,
            paused: false,
            last_seq: 0,
            last_poll: Instant::now() - Duration::from_secs(10),
            polling: false,
            applying: false,
            adapters: None,
            adapters_dirty: false,
            show_hidden_adapters: false,
            adapters_loading: false,
            adapters_applying: false,
            system_status: None,
            autostart: None,
            system_busy: true,
            system_refresh_at: None,
            adapter_message: None,
            system_status_error: None,
            autostart_error: None,
            confirm_install: false,
            install_acknowledged: false,
            system_message: None,
            controller_info: None,
            controller_error: None,
            key_copied_at: None,
            components_status: None,
            components_error: None,
            components_loading: false,
            components_refresh_pending: false,
            component_updates: None,
            updates_loading: false,
            component_busy: None,
            component_result: None,
        }
    }
    fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }
    fn load_subscription(&mut self) {
        if self.status.is_some() && !self.subscription_loading {
            self.subscription_loading = true;
            self.subscription_last_poll = Instant::now();
            self.send(Command::Subscription);
        }
    }
    fn refresh_subscription(&mut self, ctx: egui::Context) {
        let form = subscription_dirty(&self.subscription_form, self.subscription_baseline.as_ref()).then(|| self.subscription_form.clone());
        let pipe_name = self.pipe_name.clone();
        let replies = self.reply_sender.clone();
        self.subscription_refreshing = true;
        self.subscription_error = None;
        std::thread::spawn(move || {
            let client = PipeClient::new(pipe_name);
            let mut saved = None;
            let result = (|| {
                if let Some(form) = form {
                    expect_ok(&client, form.request())?;
                    saved = Some(form);
                }
                expect_ok(&client, IpcRequest::RefreshSubscription)
            })();
            let _ = replies.send(Reply::SubscriptionRefreshed(saved, result));
            ctx.request_repaint();
        });
    }
    fn refresh_components(&mut self, ctx: egui::Context) {
        if self.components_loading { return; }
        self.components_loading = true;
        let replies = self.reply_sender.clone();
        std::thread::spawn(move || {
            let _ = replies.send(Reply::ComponentsStatus(components::local_status()));
            ctx.request_repaint();
        });
    }
    fn check_component_updates(&mut self, ctx: egui::Context) {
        self.updates_loading = true;
        let replies = self.reply_sender.clone();
        std::thread::spawn(move || {
            let _ = replies.send(Reply::ComponentUpdates(components::check_updates()));
            ctx.request_repaint();
        });
    }
    fn component_action(&mut self, action: ComponentAction, label: &'static str, ctx: egui::Context) {
        self.component_busy = Some(label);
        self.component_result = None;
        let replies = self.reply_sender.clone();
        std::thread::spawn(move || {
            let _ = replies.send(Reply::ComponentAction(components::run_action(action)));
            ctx.request_repaint();
        });
    }
    fn show_components(&mut self, ui: &mut egui::Ui) {
        ui.heading("Компоненты");
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!self.components_loading, egui::Button::new("Обновить статусы")).clicked() {
                self.refresh_components(ui.ctx().clone());
            }
            if ui.add_enabled(!self.updates_loading, egui::Button::new("Проверить обновления")).clicked() {
                self.check_component_updates(ui.ctx().clone());
            }
            if self.components_loading || self.updates_loading { ui.spinner(); }
        });
        if let Some(error) = &self.components_error { notice(ui, format!("Ошибка чтения статусов: {error}"), false); }
        ui.horizontal_wrapped(|ui| {
            ui.strong("VPN Service (приложение)");
            ui.label(format!("Текущая: {}", env!("CARGO_PKG_VERSION")));
            if let Some(updates) = &self.component_updates {
                match &updates[3] {
                    Ok(remote) => {
                        let text = format!("Доступна: {remote}");
                        if components::update_available(Some(env!("CARGO_PKG_VERSION")), remote) {
                            ui.colored_label(egui::Color32::from_rgb(30, 150, 80), text);
                        } else { ui.label(text); }
                    }
                    Err(error) => { ui.add(egui::Label::new(format!("Ошибка проверки: {error}")).wrap()); }
                }
            }
            let update_available = self.component_updates.as_ref().and_then(|updates| updates[3].as_ref().ok())
                .is_some_and(|remote| components::update_available(Some(env!("CARGO_PKG_VERSION")), remote));
            let mut button = egui::Button::new("Обновить приложение");
            if update_available { button = button.fill(egui::Color32::from_rgb(30, 150, 80)); }
            if ui.add_enabled(self.component_busy.is_none(), button).clicked() {
                self.component_action(ComponentAction::UpdateApp, "Обновление приложения...", ui.ctx().clone());
            }
        });
        if let Some(status) = self.components_status.clone() {
            let states = [&status.winpkfilter, &status.mihomo, &status.external_ui];
            for (i, state) in states.into_iter().enumerate() {
                let name = ["WinpkFilter (ndisrd.sys)", "Mihomo (mihomo.exe)", "Веб-панель (metacubexd)"][i];
                ui.horizontal_wrapped(|ui| {
                    ui.strong(name);
                    ui.label(if state.installed { "Установлен" } else { "Не установлен" });
                    let version = state.version.as_deref().unwrap_or(if i == 2 && state.installed { "установлена вручную" } else { "неизвестна" });
                    ui.label(format!("Текущая: {version}"));
                    if let Some(updates) = &self.component_updates {
                        match &updates[i] {
                            Ok(remote) => {
                                let text = format!("Доступна: {remote}");
                                if state.installed && components::update_available(state.version.as_deref(), remote) {
                                    ui.colored_label(egui::Color32::from_rgb(30, 150, 80), text);
                                } else { ui.label(text); }
                            }
                            Err(error) => { ui.add(egui::Label::new(format!("Ошибка проверки: {error}")).wrap()); }
                        }
                    }
                    let label = if state.installed { "Обновить" } else if i == 0 { "Установить" } else { "Скачать" };
                    if ui.add_enabled(self.component_busy.is_none(), egui::Button::new(label)).clicked() {
                        let (action, progress) = match (i, state.installed) {
                            (0, true) => (ComponentAction::InstallWinpkfilter, "Обновление WinpkFilter..."),
                            (0, false) => (ComponentAction::InstallWinpkfilter, "Установка WinpkFilter..."),
                            (1, true) => (ComponentAction::InstallMihomo, "Обновление Mihomo..."),
                            (1, false) => (ComponentAction::InstallMihomo, "Установка Mihomo..."),
                            (2, true) => (ComponentAction::InstallUi, "Обновление веб-панели..."),
                            _ => (ComponentAction::InstallUi, "Установка веб-панели..."),
                        };
                        self.component_action(action, progress, ui.ctx().clone());
                    }
                    if i == 0 && ui.add_enabled(state.installed && self.component_busy.is_none(), egui::Button::new("Удалить")).clicked() {
                        self.component_action(ComponentAction::UninstallWinpkfilter, "Удаление WinpkFilter...", ui.ctx().clone());
                    }
                });
                if let Some(details) = &state.details { ui.add(egui::Label::new(details).wrap()); }
            }
        }
        if self.components_status.is_none() {
            if let Some(updates) = &self.component_updates {
                for (name, result) in ["WinpkFilter", "Mihomo", "metacubexd"].into_iter().zip(updates) {
                    match result {
                        Ok(version) => { ui.label(format!("{name}: {version}")); }
                        Err(error) => { ui.add(egui::Label::new(format!("{name}: ошибка проверки: {error}")).wrap()); }
                    }
                }
            }
        }
        if let Some(progress) = self.component_busy { ui.horizontal(|ui| { ui.spinner(); ui.label(progress); }); }
        if let Some(result) = &self.component_result {
            match result {
                Ok(result) => {
                    if result.ok {
                        let color = if ui.visuals().dark_mode { egui::Color32::from_rgb(30, 75, 45) } else { egui::Color32::from_rgb(225, 245, 230) };
                        egui::Frame::default().fill(color).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.add(egui::Label::new(components::format_result(result)).wrap());
                        });
                    } else { notice(ui, components::format_result(result), false); }
                    if result.reboot_required { notice(ui, "Для завершения установки или удаления драйвера необходимо перезагрузить Windows.", true); }
                }
                Err(error) if error == "Операция отменена пользователем" => { ui.add(egui::Label::new(error).wrap()); }
                Err(error) => notice(ui, error.clone(), false),
            }
        }
    }
    fn open_settings(&mut self, ctx: egui::Context) {
        self.tab = Tab::Settings;
        self.refresh_components(ctx);
        if self.status.is_some() { self.send(Command::ControllerInfo); self.load_subscription(); }
        if !self.adapters_dirty && !self.adapters_loading && !self.adapters_applying {
            self.adapters_loading = true;
            self.send(Command::Adapters);
        }
        if !self.system_busy {
            self.system_busy = true;
            self.send(Command::SystemSettings);
        }
    }
    fn receive(&mut self) {
        while let Ok(reply) = self.replies.try_recv() {
            match reply {
                Reply::Status(Ok(status)) => {
                    let reconnected = self.status.is_none();
                    self.status = Some(status);
                    self.connection_error = None;
                    if reconnected {
                        self.rules_error = None;
                        self.processes_error = None;
                        self.adapters_error = None;
                        self.listeners_error = None;
                        self.logs_error = None;
                        self.send(Command::Rules);
                        self.send(Command::Processes);
                        self.adapters_loading = true;
                        self.send(Command::Adapters);
                        self.send(Command::SocksListeners);
                        self.send(Command::ControllerInfo);
                        self.load_subscription();
                    }
                }
                Reply::Status(Err(e)) => {
                    self.status = None;
                    self.controller_info = None;
                    self.controller_error = None;
                    self.connection_error = Some(e);
                }
                Reply::Logs(result) => {
                    self.polling = false;
                    match result {
                        Ok(entries) => {
                            self.logs_error = None;
                            if let Some(last) = entries.last() {
                                self.last_seq = last.seq;
                            }
                            self.logs.extend(entries);
                            if self.logs.len() > 1000 {
                                self.logs.drain(..self.logs.len() - 1000);
                            }
                        }
                        Err(e) => self.logs_error = Some(e),
                    }
                }
                Reply::Rules(Ok(rules)) => {
                    self.rules_error = None;
                    if !rules_dirty(self.rules.as_ref(), self.rules_baseline.as_ref()) && !self.applying {
                        self.rules = Some(rules.clone());
                        self.rules_baseline = Some(rules);
                        self.domain_editor = None;
                        self.domain_input.clear();
                    }
                }
                Reply::Processes(Ok(processes)) => {
                    self.processes_error = None;
                    self.processes = processes;
                }
                Reply::Updated(result) => {
                    self.applying = false;
                    match result {
                        Ok(()) => {
                            self.error = None;
                            self.rules_baseline = self.rules_submitted.take();
                            self.send(Command::Processes);
                        }
                        Err(e) => {
                            self.rules_submitted = None;
                            self.error = Some(e);
                        }
                    }
                }
                Reply::Adapters(result) => {
                    self.adapters_loading = false;
                    match result {
                        Ok(mut adapters) => {
                            self.adapters_error = None;
                            if !self.adapters_dirty && !self.adapters_applying {
                                sort_adapters(&mut adapters);
                                self.adapters = Some(adapters);
                            }
                        }
                        Err(e) => self.adapters_error = Some(e),
                    }
                }
                Reply::SocksListeners(result) => match result {
                    Ok(listeners) => { self.listeners = listeners; self.listeners_error = None; }
                    Err(e) => self.listeners_error = Some(e),
                },
                Reply::AdaptersUpdated(result) => {
                    self.adapters_applying = false;
                    match result {
                        Ok(()) => {
                            self.adapters_dirty = false;
                            self.adapters_loading = true;
                            self.send(Command::Adapters);
                            self.adapter_message = Some("Настройки адаптеров сохранены".into());
                        }
                        Err(e) => {
                            self.adapter_message = Some(format!("Ошибка сохранения адаптеров: {e}"))
                        }
                    }
                }
                Reply::SystemSettings(status, autostart) => {
                    self.system_busy = false;
                    match status {
                        Ok(status) => {
                            self.system_status = Some(status);
                            self.system_status_error = None;
                        }
                        Err(e) => {
                            self.system_status = None;
                            self.system_status_error = Some(e);
                        }
                    }
                    match autostart {
                        Ok(enabled) => {
                            self.autostart = Some(enabled);
                            self.autostart_error = None;
                        }
                        Err(e) => {
                            self.autostart = None;
                            self.autostart_error = Some(e);
                        }
                    }
                }
                Reply::SystemAction(result) => {
                    match result {
                        Ok(()) => {
                            self.error = None;
                            self.system_message = Some("Команда отправлена; результат будет уточнён при обновлении состояния".into());
                        }
                        Err(e) => {
                            self.error = Some(e);
                            self.system_message = None;
                        }
                    }
                    self.system_refresh_at = Some(Instant::now() + Duration::from_secs(2));
                }
                Reply::ControllerInfo(result) => match result {
                    Ok(info) if self.status.is_some() => { self.controller_info = Some(info); self.controller_error = None; }
                    Ok(_) => {}
                    Err(e) if self.status.is_some() => { self.controller_info = None; self.controller_error = Some(e); }
                    Err(_) => {}
                },
                Reply::Subscription(result) => {
                    self.subscription_loading = false;
                    match result {
                        Ok(status) if self.status.is_some() => {
                            let baseline = SubscriptionForm::from(&status);
                            if !subscription_dirty(&self.subscription_form, self.subscription_baseline.as_ref()) && !self.subscription_saving && !self.subscription_refreshing {
                                self.subscription_form = baseline.clone();
                            }
                            self.subscription_baseline = Some(baseline);
                            self.subscription = Some(status);
                        }
                        Err(e) if self.status.is_some() => self.subscription_error = Some(e),
                        _ => {}
                    }
                }
                Reply::SubscriptionSaved(form, result) => {
                    self.subscription_saving = false;
                    match result {
                        Ok(()) => { self.subscription_baseline = Some(form); self.subscription_error = None; }
                        Err(e) => self.subscription_error = Some(format!("Ошибка сохранения подписки: {e}")),
                    }
                    self.load_subscription();
                }
                Reply::SubscriptionRefreshed(saved, result) => {
                    self.subscription_refreshing = false;
                    if let Some(form) = saved { self.subscription_baseline = Some(form); }
                    if result.is_ok() { self.send(Command::SocksListeners); }
                    self.subscription_error = result.err().map(|e| format!("Ошибка обновления подписки: {e}"));
                    self.load_subscription();
                    self.send(Command::Status);
                }
                Reply::ComponentsStatus(result) => {
                    self.components_loading = false;
                    match result {
                        Ok(status) => { self.components_status = Some(status); self.components_error = None; }
                        Err(error) => { self.components_status = None; self.components_error = Some(error); }
                    }
                }
                Reply::ComponentUpdates(result) => { self.updates_loading = false; self.component_updates = Some(result); }
                Reply::ComponentAction(result) => {
                    self.component_busy = None;
                    self.component_result = Some(result);
                    self.components_refresh_pending = true;
                    if self.status.is_some() { self.send(Command::ControllerInfo); self.send(Command::Status); }
                }
                Reply::Action(Ok(())) => self.error = None,
                Reply::Rules(Err(e)) => self.rules_error = Some(e),
                Reply::Processes(Err(e)) => self.processes_error = Some(e),
                Reply::Action(Err(e)) => self.error = Some(e),
            }
        }
    }
}

fn unique_errors<const N: usize>(errors: [&Option<String>; N]) -> Vec<&str> {
    let mut unique = Vec::new();
    for error in errors.into_iter().flatten() {
        if !unique.contains(&error.as_str()) {
            unique.push(error.as_str());
        }
    }
    unique
}

fn rules_dirty(current: Option<&RulesConfig>, baseline: Option<&RulesConfig>) -> bool {
    match (current, baseline) {
        (Some(current), Some(baseline)) => current.inherit_children != baseline.inherit_children || current.entries != baseline.entries,
        (None, _) => false,
        (Some(_), None) => true,
    }
}

fn add_domains(domains: &mut Vec<String>, input: &str) {
    for part in input.split(|c: char| c == ',' || c.is_whitespace()) {
        if let Some(domain) = proxy_common::rules::normalize_domain_pattern(part) {
            if !domains.contains(&domain) {
                domains.push(domain);
            }
        }
    }
}

fn socks_port_label(port: Option<u16>, listeners: &[SocksListenerInfo], status_port: Option<u16>) -> String {
    match port {
        None => {
            let default = listeners.iter().find(|listener| listener.is_default).map(|listener| listener.port).or(status_port);
            default.map(|port| format!("По умолчанию ({port})")).unwrap_or_else(|| "По умолчанию".into())
        }
        Some(port) => listeners.iter().find(|listener| listener.port == port)
            .map(|listener| format!("{} ({port})", listener.name))
            .unwrap_or_else(|| format!("Порт {port} (не найден)")),
    }
}

fn format_local_time(timestamp: u64) -> Option<String> {
    use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ticks = timestamp.checked_add(11_644_473_600)?.checked_mul(10_000_000)?;
    let filetime = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    unsafe {
        FileTimeToSystemTime(&filetime, &mut utc).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
    }
    Some(format!("{:02}.{:02}.{:04} {:02}:{:02}", local.wDay, local.wMonth, local.wYear, local.wHour, local.wMinute))
}

fn format_last_updated(timestamp: u64) -> String {
    if timestamp == 0 { "Ещё не обновлялась".into() }
    else { format_local_time(timestamp).unwrap_or_else(|| "Дата недоступна".into()) }
}

fn format_traffic(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    if bytes >= GIB as u64 { format!("{:.2} ГиБ", bytes as f64 / GIB) }
    else { format!("{:.2} МиБ", bytes as f64 / MIB) }
}

fn format_user_info(info: &SubscriptionUserInfo) -> String {
    let used = match (info.upload, info.download) {
        (Some(upload), Some(download)) => format_traffic(upload.saturating_add(download)),
        _ => "неизвестно".into(),
    };
    let total = info.total.map(format_traffic).unwrap_or_else(|| "неизвестно".into());
    let expiry = info.expire.filter(|&value| value != 0).and_then(format_local_time).unwrap_or_else(|| "не указан".into());
    format!("Трафик: {used} / {total} · Истекает: {expiry}")
}

fn subscription_interval(hours: u32) -> String {
    if hours == 0 { "Выключено".into() } else { format!("Каждые {hours} ч") }
}

fn adapter_visible(adapter: &AdapterInfo) -> bool {
    !adapter.friendly_name.trim().is_empty() || !adapter.description.trim().is_empty() || adapter.is_selected
}

fn sort_adapters(adapters: &mut [AdapterInfo]) {
    adapters.sort_by_cached_key(|adapter| (!adapter.is_up, adapter.friendly_name.to_lowercase(), adapter.description.to_lowercase(), adapter.device_name.to_lowercase()));
}

fn notice(ui: &mut egui::Ui, text: impl Into<String>, warning: bool) {
    let (background, border, foreground) = match (warning, ui.visuals().dark_mode) {
        (true, false) => ((255, 248, 220), (214, 162, 30), (122, 74, 0)),
        (true, true) => ((66, 52, 18), (180, 138, 30), (255, 224, 130)),
        (false, false) => ((255, 235, 238), (190, 55, 65), (130, 20, 30)),
        (false, true) => ((67, 28, 34), (190, 80, 90), (255, 205, 210)),
    };
    let color = |(r, g, b)| egui::Color32::from_rgb(r, g, b);
    let foreground = color(foreground);
    egui::Frame::default().fill(color(background)).stroke(egui::Stroke::new(1.0, color(border))).inner_margin(egui::Margin::same(8)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(egui::Label::new(egui::RichText::new(text.into()).color(foreground)).wrap());
    });
}

fn process_rule(process: &RunningProcess) -> (RuleKind, String) {
    match &process.exe_path {
        Some(path) if !path.is_empty() => (RuleKind::ExePath, path.clone()),
        _ => (RuleKind::ExeName, process.exe_name.clone()),
    }
}
fn matching_rule<'a>(rules: &'a RulesConfig, process: &RunningProcess) -> Option<&'a RuleEntry> {
    let path = process.exe_path.as_deref().map(str::to_lowercase);
    let name = process.exe_name.to_lowercase();
    rules.entries.iter().find(|rule| {
        let pattern = rule.pattern.trim().to_lowercase();
        if pattern.is_empty() {
            return false;
        }
        match rule.kind {
            RuleKind::ExeName => name == pattern,
            RuleKind::ExePath => path.as_deref() == Some(pattern.as_str()),
            RuleKind::Folder => path.as_deref().is_some_and(|p| {
                let prefix = pattern.trim_end_matches('\\');
                p.starts_with(prefix) && p.as_bytes().get(prefix.len()) == Some(&b'\\')
            }),
        }
    })
}
fn set_process_rule(rules: &mut RulesConfig, process: &RunningProcess, selected: bool) {
    let (kind, pattern) = process_rule(process);
    rules
        .entries
        .retain(|entry| !(entry.kind == kind && entry.pattern.eq_ignore_ascii_case(&pattern)));
    rules.entries.insert(
        0,
        RuleEntry {
            kind,
            pattern,
            action: if selected {
                RuleAction::Proxy
            } else {
                RuleAction::Direct
            },
            socks_port: None,
            domains: Vec::new(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_input_normalizes_and_deduplicates() {
        let mut domains = vec!["existing.example".into()];
        add_domains(&mut domains, " EXAMPLE.COM., example.com\nOther.Net.  EXISTING.EXAMPLE, . ");
        assert_eq!(domains, ["existing.example", "example.com", "other.net"]);
    }

    #[test]
    fn socks_labels_cover_default_known_and_missing_ports() {
        let listeners = vec![
            SocksListenerInfo { name: "Default".into(), port: 7891, is_default: true },
            SocksListenerInfo { name: "discord".into(), port: 7892, is_default: false },
        ];
        assert_eq!(socks_port_label(None, &listeners, None), "По умолчанию (7891)");
        assert_eq!(socks_port_label(Some(7892), &listeners, None), "discord (7892)");
        assert_eq!(socks_port_label(Some(9999), &listeners, None), "Порт 9999 (не найден)");
        assert_eq!(socks_port_label(None, &[], Some(1080)), "По умолчанию (1080)");
    }

    #[test]
    fn subscription_traffic_and_expiry_formatting() {
        assert_eq!(format_traffic(1_048_576), "1.00 МиБ");
        assert_eq!(format_traffic(1_610_612_736), "1.50 ГиБ");
        let info = SubscriptionUserInfo { upload: Some(1_048_576), download: Some(2_097_152), total: Some(1_073_741_824), expire: Some(0) };
        assert_eq!(format_user_info(&info), "Трафик: 3.00 МиБ / 1.00 ГиБ · Истекает: не указан");
        let partial = SubscriptionUserInfo { download: Some(1), ..Default::default() };
        assert!(format_user_info(&partial).contains("неизвестно / неизвестно"));
    }

    #[test]
    fn subscription_time_and_interval_formatting() {
        assert_eq!(format_last_updated(0), "Ещё не обновлялась");
        assert!(format_local_time(1_700_000_000).is_some());
        assert_eq!(format_last_updated(u64::MAX), "Дата недоступна");
        assert_eq!(subscription_interval(0), "Выключено");
        assert_eq!(subscription_interval(37), "Каждые 37 ч");
    }

    #[test]
    fn subscription_form_dirty_ignores_status_metadata() {
        let status = SubscriptionStatus { url: "https://example.com".into(), auto_update_hours: 12, last_updated_unix: 123, ..Default::default() };
        let baseline = SubscriptionForm::from(&status);
        let mut form = baseline.clone();
        assert!(!subscription_dirty(&form, None));
        assert!(!subscription_dirty(&form, Some(&baseline)));
        form.url.clear();
        assert!(subscription_dirty(&form, Some(&baseline)));
        form = baseline.clone();
        form.auto_update_hours = 6;
        assert!(subscription_dirty(&form, Some(&baseline)));
    }

    #[test]
    fn subscription_reloads_preserve_dirty_form_and_refresh_completion_reloads() {
        let mut app = ProxyUiApp::new("unused-test-pipe".into());
        let (commands, rx) = mpsc::channel();
        let (tx, replies) = mpsc::channel();
        app.commands = commands;
        app.replies = replies;
        app.status = Some(ServiceStatus::default());
        let status = SubscriptionStatus { url: "https://old.example".into(), auto_update_hours: 12, ..Default::default() };
        tx.send(Reply::Subscription(Ok(status.clone()))).unwrap();
        app.receive();
        app.subscription_form.url = "https://edited.example".into();
        tx.send(Reply::Subscription(Ok(status))).unwrap();
        app.receive();
        assert_eq!(app.subscription_form.url, "https://edited.example");
        app.subscription_refreshing = true;
        tx.send(Reply::SubscriptionRefreshed(None, Err("failure".into()))).unwrap();
        app.receive();
        assert!(!app.subscription_refreshing);
        assert!(app.subscription_error.as_deref().unwrap().contains("failure"));
        assert!(matches!(rx.try_recv(), Ok(Command::Subscription)));
        assert!(matches!(rx.try_recv(), Ok(Command::Status)));
        tx.send(Reply::Subscription(Ok(SubscriptionStatus::default()))).unwrap();
        app.receive();
        tx.send(Reply::SubscriptionRefreshed(None, Ok(()))).unwrap();
        app.receive();
        assert!(matches!(rx.try_recv(), Ok(Command::SocksListeners)));
        assert!(matches!(rx.try_recv(), Ok(Command::Subscription)));
        assert!(matches!(rx.try_recv(), Ok(Command::Status)));
    }

    #[test]
    fn adapter_order_and_visibility_keep_selected_unnamed() {
        let adapter = |name: &str, description: &str, up, selected| AdapterInfo {
            device_name: name.into(), friendly_name: name.into(), description: description.into(), is_up: up, is_selected: selected,
        };
        let mut adapters = vec![adapter("z", "", false, false), adapter("b", "", true, false), adapter("a", "", true, false), adapter("", "", false, true), adapter("", "described", false, false), adapter("", "", false, false)];
        sort_adapters(&mut adapters);
        assert_eq!(adapters[0].friendly_name, "a");
        assert_eq!(adapters[1].friendly_name, "b");
        assert!(adapter_visible(&adapters.iter().find(|a| a.is_selected).unwrap()));
        assert!(adapters.iter().any(|a| a.description == "described" && adapter_visible(a)));
        assert!(adapters.iter().any(|a| a.friendly_name.is_empty() && a.description.is_empty() && !adapter_visible(a)));
    }

    #[test]
    fn reconnect_refreshes_without_overwriting_edits() {
        let mut app = ProxyUiApp::new("unused-test-pipe".into());
        let (commands, rx) = mpsc::channel();
        let (tx, replies) = mpsc::channel();
        app.commands = commands;
        app.replies = replies;
        app.rules_baseline = Some(RulesConfig::default());
        let mut edited = RulesConfig::default();
        edited.inherit_children = false;
        app.rules = Some(edited);
        app.adapters_dirty = true;
        tx.send(Reply::Status(Err("offline".into()))).unwrap();
        tx.send(Reply::Rules(Err("offline".into()))).unwrap();
        tx.send(Reply::Adapters(Err("offline".into()))).unwrap();
        app.receive();
        assert_eq!(unique_errors([&app.connection_error, &app.rules_error, &app.adapters_error]), vec!["offline"]);
        tx.send(Reply::Status(Ok(ServiceStatus::default()))).unwrap();
        app.receive();
        assert!(unique_errors([&app.connection_error, &app.rules_error, &app.adapters_error]).is_empty());
        assert!(matches!(rx.try_recv(), Ok(Command::Rules)));
        assert!(matches!(rx.try_recv(), Ok(Command::Processes)));
        assert!(matches!(rx.try_recv(), Ok(Command::Adapters)));
        assert!(matches!(rx.try_recv(), Ok(Command::SocksListeners)));
        assert!(matches!(rx.try_recv(), Ok(Command::ControllerInfo)));
        assert!(matches!(rx.try_recv(), Ok(Command::Subscription)));
        tx.send(Reply::Rules(Ok(RulesConfig::default()))).unwrap();
        app.receive();
        assert!(!app.rules.as_ref().unwrap().inherit_children);
    }

    #[test]
    fn adapter_update_payload_preserves_device_names_and_auto_mode() {
        let devices = vec![r"\Device\NPF_{123}".to_string()];
        match adapter_update_request(devices.clone()) {
            IpcRequest::UpdateAdapters { adapters } => assert_eq!(adapters, devices),
            _ => panic!("wrong request"),
        }
        match adapter_update_request(Vec::new()) {
            IpcRequest::UpdateAdapters { adapters } => assert!(adapters.is_empty()),
            _ => panic!("wrong request"),
        }
    }

    #[test]
    fn log_filters_use_category_protocol_and_action() {
        let mut entry = LogEntry {
            seq: 1,
            timestamp_ms: 0,
            level: proxy_common::logging::LogLevel::Info,
            category: LogCategory::Interceptor,
            pid: None,
            process: None,
            action: Some("PROXY".into()),
            message: "[TCP] connection".into(),
        };
        assert!(CategoryFilter::All.matches(&entry));
        assert!(CategoryFilter::Tcp.matches(&entry));
        assert!(!CategoryFilter::Udp.matches(&entry));
        assert!(ActionFilter::Proxy.matches(&entry));
        assert!(!ActionFilter::Direct.matches(&entry));
        entry.category = LogCategory::Dns;
        assert!(!CategoryFilter::Tcp.matches(&entry));
        assert!(CategoryFilter::Dns.matches(&entry));
        entry.category = LogCategory::Interceptor;
        entry.message = "[UDP] datagram".into();
        entry.action = None;
        assert!(CategoryFilter::Udp.matches(&entry));
        assert!(ActionFilter::All.matches(&entry));
        assert!(!ActionFilter::Proxy.matches(&entry));
        entry.category = LogCategory::Service;
        assert!(CategoryFilter::Service.matches(&entry));
        assert!(!CategoryFilter::Udp.matches(&entry));
    }

    #[test]
    fn checkbox_rule_overrides_folder_and_preserves_other_rules() {
        let process = RunningProcess {
            sample_pid: 42,
            exe_name: "app.exe".into(),
            exe_path: Some(r"C:\Apps\app.exe".into()),
            is_proxied: true,
        };
        let mut rules = RulesConfig {
            inherit_children: true,
            entries: vec![RuleEntry {
                kind: RuleKind::Folder,
                pattern: r"C:\Apps".into(),
                action: RuleAction::Proxy,
                socks_port: None,
                domains: Vec::new(),
            }],
        };
        assert_eq!(
            matching_rule(&rules, &process).unwrap().action,
            RuleAction::Proxy
        );
        set_process_rule(&mut rules, &process, false);
        assert_eq!(
            matching_rule(&rules, &process).unwrap().action,
            RuleAction::Direct
        );
        assert_eq!(rules.entries.len(), 2);
        set_process_rule(&mut rules, &process, true);
        assert_eq!(
            matching_rule(&rules, &process).unwrap().action,
            RuleAction::Proxy
        );
        assert_eq!(rules.entries.len(), 2);
    }
}

impl eframe::App for ProxyUiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.receive();
        if self.components_refresh_pending && !self.components_loading {
            self.components_refresh_pending = false;
            self.refresh_components(ui.ctx().clone());
        }
        if self
            .system_refresh_at
            .is_some_and(|at| Instant::now() >= at)
        {
            self.system_refresh_at = None;
            self.send(Command::SystemSettings);
        }
        if !self.polling && self.last_poll.elapsed() >= Duration::from_secs(1) {
            self.send(Command::Refresh {
                seq: self.last_seq,
                logs: !self.paused,
            });
            self.polling = true;
            self.last_poll = Instant::now();
        }
        if self.tab == Tab::Settings && self.status.is_some() && self.subscription_last_poll.elapsed() >= Duration::from_secs(5) {
            self.load_subscription();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(200));
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(status) = self.status.clone() {
                ui.horizontal_wrapped(|ui| {
                    let mut enabled = status.enabled;
                    if ui.checkbox(&mut enabled, "Прокси включён").changed() {
                        self.send(Command::Enabled(enabled));
                    }
                    ui.label(format!(
                        "Mihomo: {} | PID: {} | SOCKS5: {} | перезапусков: {}",
                        if status.mihomo_running {
                            "работает"
                        } else {
                            "остановлен"
                        },
                        status.mihomo_pid.map(|x| x.to_string()).unwrap_or_default(),
                        status
                            .mihomo_socks_port
                            .map(|x| x.to_string())
                            .unwrap_or_default(),
                        status.mihomo_restarts
                    ));
                    let info = self.controller_info.as_ref();
                    if ui.add_enabled(info.is_some_and(|i| i.ui_installed && !i.ui_url.is_empty()), egui::Button::new("Веб-панель")).clicked() {
                        if let Some(info) = info {
                            if let Err(e) = windows_settings::open_url(&info.ui_url) { self.error = Some(format!("Не удалось открыть веб-панель: {e}")); }
                        }
                    }
                    if ui.add_enabled(info.is_some_and(|i| !i.secret.is_empty()), egui::Button::new("Копировать ключ")).clicked() {
                        if let Some(info) = info {
                            ui.ctx().copy_text(info.secret.clone());
                            self.key_copied_at = Some(Instant::now());
                        }
                    }
                    if self.key_copied_at.is_some_and(|at| at.elapsed() < Duration::from_secs(3)) {
                        ui.label("Ключ скопирован");
                    }
                    if ui.button("Перезапустить Mihomo").clicked() {
                        self.send(Command::Restart);
                    }
                    if ui.button("Настройки").clicked() {
                        self.open_settings(ui.ctx().clone());
                    }
                });
                if let Some(e) = &status.last_error {
                    notice(ui, e.clone(), false);
                }
                if let Some(e) = &status.auto_doh_warning {
                    notice(ui, e.clone(), true);
                }
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Служба не запущена");
                    if ui.button("Настройки").clicked() {
                        self.open_settings(ui.ctx().clone());
                    }
                });
            }
            for error in unique_errors([&self.connection_error, &self.error, &self.rules_error, &self.processes_error, &self.adapters_error, &self.listeners_error, &self.logs_error]) {
                notice(ui, error.to_owned(), false);
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Applications, "Приложения (Whitelist)");
                if ui.selectable_value(&mut self.tab, Tab::Settings, "Настройки").clicked() {
                    self.open_settings(ui.ctx().clone());
                }
                ui.selectable_value(&mut self.tab, Tab::Logs, "Логи");
            });
            ui.separator();
            match self.tab {
                Tab::Applications => {
                    ui.horizontal(|ui| {
                        ui.label("Процессы:");
                        ui.text_edit_singleline(&mut self.process_filter);
                        if ui.button("Обновить").clicked() {
                            self.send(Command::Processes);
                            self.send(Command::Rules);
                            self.send(Command::SocksListeners);
                            if !self.adapters_loading && !self.adapters_applying {
                                self.adapters_loading = true;
                                self.send(Command::Adapters);
                            }
                        }
                    });
                    if let Some(rules) = &mut self.rules {
                        ui.checkbox(
                            &mut rules.inherit_children,
                            "Наследовать дочерним процессам",
                        );
                        let filter = self.process_filter.to_lowercase();
                        egui::ScrollArea::vertical()
                            .id_salt("processes")
                            .max_height(190.0)
                            .show(ui, |ui| {
                                for process in &self.processes {
                                    let label = format!(
                                        "{}  PID {}  {}",
                                        process.exe_name,
                                        process.sample_pid,
                                        process.exe_path.as_deref().unwrap_or("")
                                    );
                                    if !label.to_lowercase().contains(&filter) {
                                        continue;
                                    }
                                    let mut checked = matching_rule(rules, process)
                                        .map(|r| r.action == RuleAction::Proxy)
                                        .unwrap_or(process.is_proxied);
                                    if ui.checkbox(&mut checked, label).changed() {
                                        set_process_rule(rules, process, checked);
                                        self.domain_editor = None;
                                        self.domain_input.clear();
                                    }
                                }
                            });
                        ui.separator();
                        ui.label("Правила");
                        let mut remove = None;
                        egui::ScrollArea::vertical()
                            .id_salt("rules")
                            .max_height(180.0)
                            .show(ui, |ui| {
                                for (i, rule) in rules.entries.iter_mut().enumerate() {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(format!("{:?}", rule.kind));
                                        ui.add(egui::TextEdit::singleline(&mut rule.pattern).desired_width(150.0));
                                        egui::ComboBox::from_id_salt(("action", i))
                                            .selected_text(format!("{:?}", rule.action))
                                            .show_ui(ui, |ui| {
                                                ui.selectable_value(
                                                    &mut rule.action,
                                                    RuleAction::Proxy,
                                                    "Proxy",
                                                );
                                                ui.selectable_value(
                                                    &mut rule.action,
                                                    RuleAction::Direct,
                                                    "Direct",
                                                );
                                            });
                                        if rule.action == RuleAction::Proxy {
                                            let default_port = self.status.as_ref().and_then(|status| status.mihomo_socks_port);
                                            egui::ComboBox::from_id_salt(("socks_port", i))
                                                .selected_text(socks_port_label(rule.socks_port, &self.listeners, default_port))
                                                .show_ui(ui, |ui| {
                                                    ui.selectable_value(&mut rule.socks_port, None, socks_port_label(None, &self.listeners, default_port));
                                                    for listener in self.listeners.iter().filter(|listener| !listener.is_default) {
                                                        ui.selectable_value(&mut rule.socks_port, Some(listener.port), format!("{} ({})", listener.name, listener.port));
                                                    }
                                                });
                                            let label = if rule.domains.is_empty() { "Домены: Все".to_owned() } else { format!("Домены: {}", rule.domains.len()) };
                                            if ui.button(label).clicked() {
                                                self.domain_editor = if self.domain_editor == Some(i) { None } else { Some(i) };
                                                self.domain_input.clear();
                                            }
                                        }
                                        if ui.button("✕").on_hover_text("Удалить").clicked() {
                                            remove = Some(i);
                                        }
                                    });
                                    if rule.action == RuleAction::Proxy && self.domain_editor == Some(i) {
                                        ui.indent(("domains", i), |ui| {
                                            ui.label("Пустой список: весь трафик программы через прокси. Иначе через прокси идут только указанные домены, остальное DIRECT.");
                                            ui.horizontal(|ui| {
                                                let input = ui.add(egui::TextEdit::singleline(&mut self.domain_input).hint_text("gravityshavings.net"));
                                                let enter = input.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
                                                if ui.button("Добавить").clicked() || enter {
                                                    add_domains(&mut rule.domains, &self.domain_input);
                                                    self.domain_input.clear();
                                                }
                                            });
                                            let mut delete = None;
                                            ui.horizontal_wrapped(|ui| {
                                                for (index, domain) in rule.domains.iter().enumerate() {
                                                    ui.label(domain);
                                                    if ui.small_button("×").on_hover_text("Удалить домен").clicked() { delete = Some(index); }
                                                }
                                            });
                                            if let Some(index) = delete { rule.domains.remove(index); }
                                            if ui.button("Очистить (весь трафик)").clicked() { rule.domains.clear(); }
                                        });
                                    }
                                }
                            });
                        if let Some(i) = remove {
                            rules.entries.remove(i);
                            self.domain_editor = self.domain_editor.and_then(|index| {
                                if index == i { None } else if index > i { Some(index - 1) } else { Some(index) }
                            });
                            self.domain_input.clear();
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("Добавить .exe").clicked() {
                                if let Some(path) = rfd::FileDialog::new()
                                    .add_filter("Executable", &["exe"])
                                    .pick_file()
                                {
                                    rules.entries.push(RuleEntry {
                                        kind: RuleKind::ExePath,
                                        pattern: path.to_string_lossy().into_owned(),
                                        action: RuleAction::Proxy,
                                        socks_port: None,
                                        domains: Vec::new(),
                                    });
                                }
                            }
                            if ui.button("Добавить папку").clicked() {
                                if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                    rules.entries.push(RuleEntry {
                                        kind: RuleKind::Folder,
                                        pattern: path.to_string_lossy().into_owned(),
                                        action: RuleAction::Proxy,
                                        socks_port: None,
                                        domains: Vec::new(),
                                    });
                                }
                            }
                        });
                        let save = ui
                            .add_enabled(!self.applying, egui::Button::new("Применить правила"))
                            .clicked();
                        let updated = save.then(|| rules.clone());
                        if let Some(rules) = updated {
                            self.applying = true;
                            self.rules_submitted = Some(rules.clone());
                            self.send(Command::Update(rules));
                        }
                    } else if ui.button("Загрузить правила").clicked() {
                        self.send(Command::Rules);
                    }
                }
                Tab::Settings => {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        self.show_components(ui);
                        ui.separator();
                        ui.heading("Режим работы и служба Windows (VpnProxyRouter)");
                        let status = match &self.system_status {
                            Some(WindowsServiceStatus::NotInstalled) => "Не установлена",
                            Some(WindowsServiceStatus::Stopped) => "Остановлена",
                            Some(WindowsServiceStatus::Running) => "Работает",
                            None => "Неизвестно",
                        };
                        ui.label(format!("Состояние: {status}"));
                        let mode = match (&self.system_status, &self.status) {
                            (_, Some(status)) if status.portable => "Portable (подключено)",
                            (_, Some(_)) => "Служба Windows (подключена)",
                            (Some(WindowsServiceStatus::Running), None) => "Служба Windows (нет связи)",
                            (Some(_), None) => "Не запущено или нет связи",
                            (None, None) => "Неизвестен",
                        };
                        ui.label(format!("Режим: {mode}"));
                        if let Some(message) = &self.system_message { ui.add(egui::Label::new(message).wrap()); }
                        if let Some(error) = &self.system_status_error {
                            notice(ui, format!("Ошибка состояния службы: {error}"), false);
                        }
                        ui.horizontal_wrapped(|ui| {
                            for (label, args, enabled) in [
                                ("Установить как службу", "--install-service", matches!(self.system_status, Some(WindowsServiceStatus::NotInstalled))),
                                ("Удалить службу", "--uninstall-service", matches!(self.system_status, Some(WindowsServiceStatus::Stopped | WindowsServiceStatus::Running))),
                                ("Запустить службу", "--start-service", matches!(self.system_status, Some(WindowsServiceStatus::Stopped))),
                                ("Остановить службу", "--stop-service", matches!(self.system_status, Some(WindowsServiceStatus::Running))),
                                ("Запустить портативно", "--console", self.status.is_none() && matches!(self.system_status, Some(WindowsServiceStatus::NotInstalled))),
                            ] {
                                if ui.add_enabled(enabled && !self.system_busy, egui::Button::new(label)).clicked() {
                                    if args == "--install-service" && self.status.is_some() {
                                        self.confirm_install = true;
                                    } else {
                                        self.system_busy = true;
                                        self.send(Command::ServiceAction(args));
                                    }
                                }
                            }
                            if ui.add_enabled(self.status.as_ref().is_some_and(|status| status.portable), egui::Button::new("Остановить портативно")).clicked() {
                                self.send(Command::StopPortable);
                            }
                            if ui.add_enabled(!self.system_busy, egui::Button::new("Обновить статус")).clicked() {
                                self.system_busy = true;
                                self.send(Command::SystemSettings);
                            }
                        });
                        if self.confirm_install {
                            notice(ui, "Обнаружено подключение к запущенному экземпляру. Закройте окно portable proxy-service перед установкой службы, чтобы избежать конфликта портов Mihomo.", true);
                            ui.checkbox(&mut self.install_acknowledged, "Я закрыл окно portable proxy-service и понимаю риск конфликта портов");
                            ui.horizontal(|ui| {
                                if ui.add_enabled(self.install_acknowledged, egui::Button::new("Подтвердить установку службы")).clicked() {
                                    self.confirm_install = false;
                                    self.install_acknowledged = false;
                                    self.system_busy = true;
                                    self.send(Command::ServiceAction("--install-service"));
                                }
                                if ui.button("Отмена").clicked() { self.confirm_install = false; self.install_acknowledged = false; }
                            });
                        }
                        ui.separator();
                        ui.heading("Подписка Mihomo");
                        let busy = self.subscription_saving || self.subscription_refreshing || self.subscription.as_ref().is_some_and(|status| status.updating);
                        let ready = self.status.is_some() && self.subscription_baseline.is_some() && !busy;
                        ui.label("URL подписки");
                        ui.horizontal(|ui| {
                            ui.add_enabled_ui(ready, |ui| {
                                ui.add(egui::TextEdit::singleline(&mut self.subscription_form.url).hint_text("https://...").desired_width((ui.available_width() - 32.0).max(80.0)));
                                if ui.button("✕").on_hover_text("Очистить URL").clicked() { self.subscription_form.url.clear(); }
                            });
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Автообновление:");
                            ui.add_enabled_ui(ready, |ui| {
                                egui::ComboBox::from_id_salt("subscription_interval")
                                    .selected_text(subscription_interval(self.subscription_form.auto_update_hours))
                                    .show_ui(ui, |ui| {
                                        for hours in [0, 6, 12, 24, 72, 168] {
                                            ui.selectable_value(&mut self.subscription_form.auto_update_hours, hours, subscription_interval(hours));
                                        }
                                    });
                            });
                        });
                        ui.horizontal_wrapped(|ui| {
                            let dirty = subscription_dirty(&self.subscription_form, self.subscription_baseline.as_ref());
                            if ui.add_enabled(ready && dirty, egui::Button::new("Сохранить")).clicked() {
                                self.subscription_saving = true;
                                self.subscription_error = None;
                                self.send(Command::SaveSubscription(self.subscription_form.clone()));
                            }
                            if ui.add_enabled(ready, egui::Button::new("Обновить сейчас")).clicked() {
                                self.refresh_subscription(ui.ctx().clone());
                            }
                            if self.subscription_refreshing || self.subscription.as_ref().is_some_and(|status| status.updating) {
                                ui.spinner();
                                ui.label("Обновление подписки...");
                            }
                        });
                        if let Some(status) = &self.subscription {
                            ui.label(format!("Последнее обновление: {}", format_last_updated(status.last_updated_unix)));
                            if let Some(info) = &status.user_info { ui.add(egui::Label::new(format_user_info(info)).wrap()); }
                            if let Some(error) = &status.last_error { notice(ui, format!("Ошибка подписки: {error}"), false); }
                        }
                        if let Some(error) = &self.subscription_error {
                            if self.connection_error.as_deref() != Some(error.as_str()) { notice(ui, error.clone(), false); }
                        }
                        ui.separator();
                        ui.heading("Веб-панель");
                        if let Some(info) = &self.controller_info {
                            ui.label(format!("Controller: {}", info.controller_url));
                            if !info.ui_installed {
                                notice(ui, format!("Веб-панель не установлена. Распакуйте compressed-dist.tgz от metacubexd в каталог {}, чтобы файл index.html находился непосредственно в этом каталоге.", info.ui_dir), true);
                            }
                        } else if let Some(error) = &self.controller_error {
                            notice(ui, format!("Ошибка контроллера: {error}"), false);
                        } else {
                            ui.label("Информация о контроллере недоступна");
                        }
                        ui.separator();
                        ui.heading("Автозапуск");
                        if let Some(mut enabled) = self.autostart {
                            if ui.add_enabled(!self.system_busy, egui::Checkbox::new(&mut enabled, "Запускать трей вместе с Windows")).changed() {
                                self.system_busy = true;
                                self.send(Command::Autostart(enabled));
                            }
                        }
                        if let Some(error) = &self.autostart_error {
                            notice(ui, format!("Ошибка автозапуска: {error}"), false);
                        }
                        ui.separator();
                        ui.heading("Сетевые адаптеры");
                        notice(ui, "Пустой выбор означает автоматический режим. Если отмечены все адаптеры, текущий режим определить невозможно: это может быть автоматический режим или явный выбор всех. Сохранение заменит список, включая отсутствующие в перечне адаптеры.", true);
                        ui.checkbox(&mut self.show_hidden_adapters, "Показать скрытые/служебные адаптеры");
                        if self.adapters_loading { ui.label("Загрузка адаптеров…"); }
                        if let Some(message) = &self.adapter_message {
                            if message.starts_with("Ошибка") { notice(ui, message.clone(), false); } else { ui.label(message); }
                        }
                        if let Some(adapters) = &mut self.adapters {
                            ui.add_enabled_ui(!self.adapters_loading && !self.adapters_applying, |ui| {
                                for adapter in adapters.iter_mut().filter(|adapter| self.show_hidden_adapters || adapter_visible(adapter)) {
                                    let name = if !adapter.friendly_name.trim().is_empty() { &adapter.friendly_name } else if !adapter.description.trim().is_empty() { &adapter.description } else { &adapter.device_name };
                                    let description = if !adapter.friendly_name.trim().is_empty() && !adapter.description.trim().is_empty() { format!(" — {}", adapter.description) } else { String::new() };
                                    let label = format!("{}{} — {}", name, description, if adapter.is_up { "Подключён" } else { "Отключён" });
                                    if ui.checkbox(&mut adapter.is_selected, label).on_hover_text(&adapter.device_name).changed() {
                                        self.adapters_dirty = true;
                                        self.adapter_message = None;
                                    }
                                }
                            });
                        }
                        ui.horizontal_wrapped(|ui| {
                            let selected: Vec<String> = self.adapters.as_ref().into_iter().flatten()
                                .filter(|adapter| adapter.is_selected).map(|adapter| adapter.device_name.clone()).collect();
                            if ui.add_enabled(self.adapters_dirty && !self.adapters_applying && !self.adapters_loading, egui::Button::new("Применить адаптеры")).clicked() {
                                self.adapters_applying = true;
                                self.adapter_message = None;
                                self.send(Command::UpdateAdapters(selected));
                            }
                            if ui.add_enabled(!self.adapters_applying && !self.adapters_loading, egui::Button::new("Сбросить (Авто)")).clicked() {
                                self.adapters_applying = true;
                                self.adapter_message = None;
                                self.send(Command::UpdateAdapters(Vec::new()));
                            }
                            if ui.add_enabled(!self.adapters_dirty && !self.adapters_loading && !self.adapters_applying, egui::Button::new("Обновить адаптеры")).clicked() {
                                self.adapters_loading = true;
                                self.send(Command::Adapters);
                            }
                        });
                    });
                }
                Tab::Logs => {
                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(&mut self.paused, "Пауза");
                        ui.label("Поиск:");
                        ui.text_edit_singleline(&mut self.log_filter);
                        if ui.button("Очистить").clicked() {
                            self.logs.clear();
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        egui::ComboBox::from_id_salt("category")
                            .selected_text(self.log_category.label())
                            .show_ui(ui, |ui| {
                                for category in [
                                    CategoryFilter::All,
                                    CategoryFilter::Dns,
                                    CategoryFilter::Tcp,
                                    CategoryFilter::Udp,
                                    CategoryFilter::Service,
                                ] {
                                    ui.selectable_value(
                                        &mut self.log_category,
                                        category,
                                        category.label(),
                                    );
                                }
                            });
                        ui.label("Действие:");
                        egui::ComboBox::from_id_salt("log_action")
                            .selected_text(self.log_action.label())
                            .show_ui(ui, |ui| {
                                for action in
                                    [ActionFilter::All, ActionFilter::Proxy, ActionFilter::Direct]
                                {
                                    ui.selectable_value(
                                        &mut self.log_action,
                                        action,
                                        action.label(),
                                    );
                                }
                            });
                    });
                    let filter = self.log_filter.to_lowercase();
                    egui::ScrollArea::vertical()
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for entry in &self.logs {
                                if !self.log_category.matches(entry)
                                    || !self.log_action.matches(entry)
                                {
                                    continue;
                                }
                                let line = format!(
                                    "#{} {} {:?} {:?} {} {} {} {}",
                                    entry.seq,
                                    entry.timestamp_ms,
                                    entry.level,
                                    entry.category,
                                    entry.pid.map(|p| p.to_string()).unwrap_or_default(),
                                    entry.process.as_deref().unwrap_or(""),
                                    entry.action.as_deref().unwrap_or(""),
                                    entry.message
                                );
                                if line.to_lowercase().contains(&filter) {
                                    ui.monospace(line);
                                }
                            }
                        });
                }
            }
        });
    }
}
