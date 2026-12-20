use anyhow::Result;
use muda::{Menu, MenuEvent, MenuItem};
use proxy_common::DEFAULT_PIPE_NAME;
use std::process::{Child, Command};
use tray_icon::TrayIconBuilder;
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MSG, PeekMessageW, PM_REMOVE, TranslateMessage,
};

use crate::pipe_client::PipeClient;

mod pipe_client;
mod ui;

fn create_fallback_icon() -> Result<tray_icon::Icon> {
    let width = 16u32;
    let height = 16u32;
    let mut rgba = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let border = x == 0 || y == 0 || x == width - 1 || y == height - 1;
            if border {
                rgba.extend_from_slice(&[30, 144, 255, 255]);
            } else {
                rgba.extend_from_slice(&[46, 204, 113, 255]);
            }
        }
    }
    Ok(tray_icon::Icon::from_rgba(rgba, width, height)?)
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
    let item_open = MenuItem::new("Открыть панель управления", true, None);
    let item_toggle = MenuItem::new("Переключить Вкл/Выкл", true, None);
    let item_reload = MenuItem::new("Перезагрузить конфиг", true, None);
    let item_restart = MenuItem::new("Перезапустить Mihomo", true, None);
    let item_quit = MenuItem::new("Выход из трея", true, None);

    menu.append(&item_open)?;
    menu.append(&item_toggle)?;
    menu.append(&item_reload)?;
    menu.append(&item_restart)?;
    menu.append(&item_quit)?;

    let icon = create_fallback_icon()?;
    let _tray_icon = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("VPN Proxy Router")
        .with_icon(icon)
        .build()?;

    let client = PipeClient::new(pipe_name.clone());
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

        if let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == item_open.id() {
                open_ui(&mut ui_child);
            } else if event.id == item_toggle.id() {
                if let Ok(st) = client.get_status() {
                    let _ = client.set_enabled(!st.enabled);
                }
            } else if event.id == item_reload.id() {
                let _ = client.reload_config();
            } else if event.id == item_restart.id() {
                let _ = client.restart_mihomo();
            } else if event.id == item_quit.id() {
                if let Some(mut c) = ui_child.take() {
                    let _ = c.kill();
                }
                break;
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    Ok(())
}
