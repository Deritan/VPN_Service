use anyhow::Result;
use eframe::egui;
use proxy_common::ipc::ServiceStatus;
use proxy_common::logging::LogEntry;
use std::time::{Duration, Instant};

use crate::pipe_client::PipeClient;

pub fn run_ui_window(pipe_name: String) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([760.0, 520.0])
            .with_title("VPN Proxy Router — Панель управления"),
        ..Default::default()
    };

    eframe::run_native(
        "VPN Proxy Router",
        options,
        Box::new(move |_cc| Ok(Box::new(ProxyUiApp::new(pipe_name)))),
    )
    .map_err(|e| anyhow::anyhow!("Ошибка eframe: {e}"))?;

    Ok(())
}

struct ProxyUiApp {
    client: PipeClient,
    status: Option<ServiceStatus>,
    connection_error: Option<String>,
    logs: Vec<LogEntry>,
    last_seq: u64,
    log_filter: String,
    last_poll: Instant,
}

impl ProxyUiApp {
    fn new(pipe_name: String) -> Self {
        let mut app = Self {
            client: PipeClient::new(pipe_name),
            status: None,
            connection_error: None,
            logs: Vec::new(),
            last_seq: 0,
            log_filter: String::new(),
            last_poll: Instant::now() - Duration::from_secs(10),
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        match self.client.get_status() {
            Ok(st) => {
                self.status = Some(st);
                self.connection_error = None;
            }
            Err(e) => {
                self.status = None;
                self.connection_error = Some(format!("{e:#}"));
            }
        }

        if let Ok(new_logs) = self.client.poll_logs(self.last_seq, 200)
            && !new_logs.is_empty()
        {
            if let Some(last) = new_logs.last() {
                self.last_seq = last.seq;
            }
            self.logs.extend(new_logs);
            if self.logs.len() > 1000 {
                let drain = self.logs.len() - 1000;
                self.logs.drain(0..drain);
            }
        }

        self.last_poll = Instant::now();
    }
}

impl eframe::App for ProxyUiApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        if self.last_poll.elapsed() >= Duration::from_millis(800) {
            self.refresh();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Прозрачный Per-Process Proxy Router (MVP-1)");
            ui.separator();

            if let Some(err) = &self.connection_error {
                ui.colored_label(
                    egui::Color32::LIGHT_RED,
                    format!("Нет связи со службой: {err}"),
                );
            }

            if let Some(st) = self.status.clone() {
                ui.horizontal(|ui| {
                    let mut enabled = st.enabled;
                    if ui
                        .checkbox(&mut enabled, "Прокси-маршрутизация включена")
                        .changed()
                    {
                        if let Err(e) = self.client.set_enabled(enabled) {
                            self.connection_error = Some(format!("{e:#}"));
                        } else {
                            self.refresh();
                        }
                    }

                    if ui.button("Перезагрузить конфиг").clicked()
                        && let Err(e) = self.client.reload_config()
                    {
                        self.connection_error = Some(format!("{e:#}"));
                    }

                    if ui.button("Перезапустить Mihomo").clicked()
                        && let Err(e) = self.client.restart_mihomo()
                    {
                        self.connection_error = Some(format!("{e:#}"));
                    }
                });

                ui.add_space(6.0);
                ui.group(|ui| {
                    ui.label(format!(
                        "Mihomo: {} | PID: {:?} | SOCKS5 порт: {:?} | Рестарты: {}",
                        if st.mihomo_running {
                            "Работает"
                        } else {
                            "Остановлен"
                        },
                        st.mihomo_pid,
                        st.mihomo_socks_port,
                        st.mihomo_restarts
                    ));
                    if let Some(err) = &st.last_error {
                        ui.colored_label(egui::Color32::YELLOW, format!("Последняя ошибка: {err}"));
                    }
                });
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Фильтр логов:");
                ui.text_edit_singleline(&mut self.log_filter);
                if ui.button("Очистить").clicked() {
                    self.logs.clear();
                }
            });

            ui.separator();
            let filter_lower = self.log_filter.to_lowercase();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for entry in &self.logs {
                        let line = format!(
                            "[#{:>4}] [{:?}] [{:?}] {}",
                            entry.seq, entry.level, entry.category, entry.message
                        );
                        if !filter_lower.is_empty() && !line.to_lowercase().contains(&filter_lower)
                        {
                            continue;
                        }
                        ui.monospace(line);
                    }
                });
        });
    }
}
