#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use anyhow::Result;
use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use proxy_common::DEFAULT_PIPE_NAME;
use proxy_common::ipc::IpcRequest;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::sync::mpsc;
use std::time::Duration;
use tray_icon::TrayIconBuilder;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage,
};

use crate::pipe_client::PipeClient;

mod components;
mod icon;
mod pipe_client;
mod theme;
mod traffic;
mod ui;
mod windows_settings;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TrayState {
    proxy_enabled: bool,
    portable: bool,
    light_taskbar: bool,
}

enum TrayCommand {
    ToggleProxy,
    OpenDashboard,
    StopPortable,
}

fn create_tray_icon(enabled: bool, light_taskbar: bool) -> Result<tray_icon::Icon> {
    let rgba = icon::tray_icon_rgba(enabled, light_taskbar);
    Ok(tray_icon::Icon::from_rgba(
        rgba,
        icon::TRAY_ICON_SIZE,
        icon::TRAY_ICON_SIZE,
    )?)
}

fn proxy_toggle_menu_state(enabled: bool) -> (bool, &'static str) {
    if enabled {
        (true, "Отключить прокси")
    } else {
        (false, "Включить прокси")
    }
}

fn query_tray_state(client: &PipeClient) -> TrayState {
    let (proxy_enabled, portable) = match client.get_status() {
        Ok(status) => (status.enabled, status.portable),
        Err(_) => (false, false),
    };
    let light_taskbar = windows_settings::system_uses_light_theme();
    TrayState {
        proxy_enabled,
        portable,
        light_taskbar,
    }
}

fn main() -> Result<()> {
    let mut ui_mode = false;
    let mut pipe_name = DEFAULT_PIPE_NAME.to_string();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ui" => ui_mode = true,
            "--pipe" => {
                if let Some(p) = args.next() {
                    pipe_name = p;
                }
            }
            _ => {}
        }
    }

    if ui_mode {
        return ui::run_ui_window(pipe_name);
    }

    run_tray_loop(pipe_name)
}

fn run_tray_loop(pipe_name: String) -> Result<()> {
    let menu = Menu::new();
    let item_open = MenuItem::new("Открыть приложение", true, None);
    let (initial_checked, initial_toggle_text) = proxy_toggle_menu_state(false);
    let item_toggle = CheckMenuItem::new(initial_toggle_text, true, initial_checked, None);
    let item_dashboard = MenuItem::new("Открыть веб-панель", true, None);
    let item_stop_portable = MenuItem::new("Остановить портативно", false, None);
    let separator = PredefinedMenuItem::separator();
    let item_quit = MenuItem::new("Выход", true, None);

    menu.append(&item_open)?;
    menu.append(&item_toggle)?;
    menu.append(&item_dashboard)?;
    menu.append(&item_stop_portable)?;
    menu.append(&separator)?;
    menu.append(&item_quit)?;

    let mut current_state = TrayState {
        proxy_enabled: false,
        portable: false,
        light_taskbar: windows_settings::system_uses_light_theme(),
    };

    let icon = create_tray_icon(current_state.proxy_enabled, current_state.light_taskbar)?;
    let tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("VPN Proxy Router")
        .with_icon(icon)
        .build()?;

    let (commands, receiver) = mpsc::channel::<TrayCommand>();
    let (state_tx, state_rx) = mpsc::channel::<TrayState>();
    let worker_pipe = pipe_name.clone();
    std::thread::spawn(move || {
        let client = PipeClient::new(worker_pipe);
        let _ = state_tx.send(query_tray_state(&client));

        loop {
            match receiver.recv_timeout(Duration::from_millis(1000)) {
                Ok(TrayCommand::ToggleProxy) => {
                    if let Ok(status) = client.get_status() {
                        let _ = client.set_enabled(!status.enabled);
                    }
                    if state_tx.send(query_tray_state(&client)).is_err() {
                        break;
                    }
                }
                Ok(TrayCommand::OpenDashboard) => {
                    if let Ok(info) = client.get_controller_info()
                        && info.ui_installed
                        && !info.ui_url.is_empty()
                    {
                        let _ = windows_settings::open_url(&info.ui_url);
                    }
                }
                Ok(TrayCommand::StopPortable) => {
                    let _ = client.send(&IpcRequest::StopPortable);
                    if state_tx.send(query_tray_state(&client)).is_err() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if state_tx.send(query_tray_state(&client)).is_err() {
                        break;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    let mut ui_child: Option<Child> = None;

    let open_ui = |child_slot: &mut Option<Child>| {
        if let Some(c) = child_slot.as_mut()
            && matches!(c.try_wait(), Ok(None))
        {
            return;
        }
        if let Ok(exe) = std::env::current_exe()
            && let Ok(child) = Command::new(exe)
                .arg("--ui")
                .arg("--pipe")
                .arg(&pipe_name)
                .creation_flags(0x0800_0000)
                .spawn()
        {
            *child_slot = Some(child);
        }
    };

    let mut msg = MSG::default();
    loop {
        unsafe {
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        while let Ok(next_state) = state_rx.try_recv() {
            if next_state != current_state {
                if next_state.proxy_enabled != current_state.proxy_enabled
                    || next_state.light_taskbar != current_state.light_taskbar
                {
                    if let Ok(new_icon) =
                        create_tray_icon(next_state.proxy_enabled, next_state.light_taskbar)
                    {
                        let _ = tray_icon.set_icon(Some(new_icon));
                    }
                }
                if next_state.proxy_enabled != current_state.proxy_enabled {
                    let (checked, text) = proxy_toggle_menu_state(next_state.proxy_enabled);
                    item_toggle.set_checked(checked);
                    item_toggle.set_text(text);
                }
                if next_state.portable != current_state.portable {
                    item_stop_portable.set_enabled(next_state.portable);
                }
                current_state = next_state;
            }
        }

        if let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == item_open.id() {
                open_ui(&mut ui_child);
            } else if event.id == item_toggle.id() {
                let _ = commands.send(TrayCommand::ToggleProxy);
            } else if event.id == item_dashboard.id() {
                let _ = commands.send(TrayCommand::OpenDashboard);
            } else if event.id == item_stop_portable.id() {
                let _ = commands.send(TrayCommand::StopPortable);
            } else if event.id == item_quit.id() {
                if let Some(mut c) = ui_child.take() {
                    let _ = c.kill();
                }
                break;
            }
        }

        std::thread::sleep(Duration::from_millis(25));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_toggle_menu_label_and_checked_state() {
        assert_eq!(proxy_toggle_menu_state(true), (true, "Отключить прокси"));
        assert_eq!(proxy_toggle_menu_state(false), (false, "Включить прокси"));
    }
}
