use anyhow::Result;
use eframe::egui;
use proxy_common::config::{RuleAction, RuleEntry, RuleKind, RulesConfig};
use proxy_common::ipc::{IpcRequest, IpcResponse, RunningProcess, ServiceStatus};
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
    Rules,
    Processes,
    Update(RulesConfig),
    Enabled(bool),
    Restart,
}
enum Reply {
    Status(Result<ServiceStatus, String>),
    Logs(Result<Vec<LogEntry>, String>),
    Rules(Result<RulesConfig, String>),
    Processes(Result<Vec<RunningProcess>, String>),
    Updated(Result<(), String>),
    Action(Result<(), String>),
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
        response => Err(format!("Неожиданный ответ: {response:?}")),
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
            Command::Rules => {
                Reply::Rules(request(&client, IpcRequest::GetRules).and_then(|response| {
                    match response {
                        IpcResponse::Rules(rules) => Ok(rules),
                        other => Err(format!("Неожиданный ответ: {other:?}")),
                    }
                }))
            }
            Command::Processes => {
                Reply::Processes(request(&client, IpcRequest::ListRunningProcesses).and_then(
                    |response| match response {
                        IpcResponse::RunningProcesses(processes) => Ok(processes),
                        other => Err(format!("Неожиданный ответ: {other:?}")),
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
        };
        if replies.send(reply).is_err() {
            break;
        }
    }
}

#[derive(PartialEq)]
enum Tab {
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

struct ProxyUiApp {
    commands: Sender<Command>,
    replies: Receiver<Reply>,
    tab: Tab,
    status: Option<ServiceStatus>,
    error: Option<String>,
    rules: Option<RulesConfig>,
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
}
impl ProxyUiApp {
    fn new(pipe_name: String) -> Self {
        let (commands, rx) = mpsc::channel();
        let (tx, replies) = mpsc::channel();
        std::thread::spawn(move || worker(pipe_name, rx, tx));
        let _ = commands.send(Command::Rules);
        let _ = commands.send(Command::Processes);
        Self {
            commands,
            replies,
            tab: Tab::Settings,
            status: None,
            error: None,
            rules: None,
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
        }
    }
    fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }
    fn receive(&mut self) {
        while let Ok(reply) = self.replies.try_recv() {
            match reply {
                Reply::Status(Ok(status)) => self.status = Some(status),
                Reply::Status(Err(e)) => {
                    self.status = None;
                    self.error = Some(e);
                }
                Reply::Logs(result) => {
                    self.polling = false;
                    match result {
                        Ok(entries) => {
                            if let Some(last) = entries.last() {
                                self.last_seq = last.seq;
                            }
                            self.logs.extend(entries);
                            if self.logs.len() > 1000 {
                                self.logs.drain(..self.logs.len() - 1000);
                            }
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                Reply::Rules(Ok(rules)) => {
                    if self.rules.is_none() {
                        self.rules = Some(rules);
                    }
                }
                Reply::Processes(Ok(processes)) => self.processes = processes,
                Reply::Updated(result) => {
                    self.applying = false;
                    match result {
                        Ok(()) => {
                            self.error = None;
                            self.send(Command::Processes);
                        }
                        Err(e) => self.error = Some(e),
                    }
                }
                Reply::Action(Ok(())) => self.error = None,
                Reply::Rules(Err(e)) | Reply::Processes(Err(e)) | Reply::Action(Err(e)) => {
                    self.error = Some(e)
                }
            }
        }
    }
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
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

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
        if !self.polling && self.last_poll.elapsed() >= Duration::from_secs(1) {
            self.send(Command::Refresh {
                seq: self.last_seq,
                logs: !self.paused,
            });
            self.polling = true;
            self.last_poll = Instant::now();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(200));
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(status) = &self.status {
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
                    if ui.button("Перезапустить Mihomo").clicked() {
                        self.send(Command::Restart);
                    }
                });
                if let Some(e) = &status.last_error {
                    ui.colored_label(egui::Color32::YELLOW, e);
                }
                if let Some(e) = &status.auto_doh_warning {
                    egui::Frame::default()
                        .fill(egui::Color32::from_rgb(255, 225, 0))
                        .inner_margin(egui::Margin::same(8))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(egui::RichText::new(e).color(egui::Color32::BLACK));
                        });
                }
            } else {
                ui.label("Нет связи со службой");
            }
            if let Some(error) = &self.error {
                ui.colored_label(egui::Color32::LIGHT_RED, error);
            }
            ui.separator();
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Settings, "Приложения (Whitelist)");
                ui.selectable_value(&mut self.tab, Tab::Logs, "Логи");
            });
            ui.separator();
            match self.tab {
                Tab::Settings => {
                    ui.horizontal(|ui| {
                        ui.label("Процессы:");
                        ui.text_edit_singleline(&mut self.process_filter);
                        if ui.button("Обновить").clicked() {
                            self.send(Command::Processes);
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
                                    ui.horizontal(|ui| {
                                        ui.label(format!("{:?}", rule.kind));
                                        ui.text_edit_singleline(&mut rule.pattern);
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
                                        if ui.button("✕").on_hover_text("Удалить").clicked()
                                        {
                                            remove = Some(i);
                                        }
                                    });
                                }
                            });
                        if let Some(i) = remove {
                            rules.entries.remove(i);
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
                                    });
                                }
                            }
                            if ui.button("Добавить папку").clicked() {
                                if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                    rules.entries.push(RuleEntry {
                                        kind: RuleKind::Folder,
                                        pattern: path.to_string_lossy().into_owned(),
                                        action: RuleAction::Proxy,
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
                            self.send(Command::Update(rules));
                        }
                    } else if ui.button("Загрузить правила").clicked() {
                        self.send(Command::Rules);
                    }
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
