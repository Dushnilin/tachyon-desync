#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use std::sync::Arc;
use tachyon_desync::cli::{CliCommand, parse_cli_args, run_cli_command};
use tachyon_desync::gui::TachyonGuiApp;
use tachyon_desync::runtime::DesyncRuntime;
#[cfg(unix)]
use tachyon_desync::runtime::{resolve_app_data_dir, try_send_control_command};

fn build_app_icon_data() -> egui::IconData {
    let width = 32u32;
    let height = 32u32;
    let mut rgba = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let border = x == 0 || y == 0 || x == width - 1 || y == height - 1;
            let diag = ((7..=24).contains(&x) && (7..=11).contains(&y))
                || ((14..=18).contains(&x) && (11..=25).contains(&y));
            if diag {
                rgba.extend_from_slice(&[56, 189, 248, 255]);
            } else if border {
                rgba.extend_from_slice(&[38, 43, 54, 255]);
            } else {
                rgba.extend_from_slice(&[15, 18, 24, 255]);
            }
        }
    }
    egui::IconData {
        rgba,
        width,
        height,
    }
}

/// Подключить стандартные потоки к родительской консоли на Windows в release-сборке
/// (`windows_subsystem = "windows"`), чтобы CLI-команды выводили текст в PowerShell/CMD.
#[cfg(target_os = "windows")]
fn attach_parent_console_for_cli() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(target_os = "windows"))]
fn attach_parent_console_for_cli() {}

fn should_attach_console(raw_args: &[String]) -> bool {
    if raw_args.len() <= 1 {
        return false;
    }
    !raw_args[1..]
        .iter()
        .all(|a| matches!(a.as_str(), "--minimized" | "--tray" | "--no-autostart"))
}

/// Проверить, не запущен ли уже экземпляр `Tachyon Desync` (например, свёрнутый в системный трей).
/// Если запущен новый интерактивный процесс, отправляем старому команду штатного выхода (`IDM_EXIT`)
/// через окно трея и дожидаемся освобождения мьютекса, чтобы всегда запускалась актуальная сборка.
#[cfg(target_os = "windows")]
fn ensure_single_instance_or_focus(start_minimized: bool) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_COMMAND};

    const IDM_EXIT: usize = 1006;

    let name: Vec<u16> = "Local\\TachyonDesyncSingleInstanceMutex"
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    unsafe {
        let h = CreateMutexW(core::ptr::null(), 0, name.as_ptr());
        if !h.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            if start_minimized {
                tachyon_desync::tray::restore_main_window_from_tray();
                return false;
            }
            CloseHandle(h);
            let tray_cls: Vec<u16> = "TachyonDesyncTrayHiddenWnd"
                .encode_utf16()
                .chain(core::iter::once(0))
                .collect();
            let tray_hwnd = FindWindowW(tray_cls.as_ptr(), tray_cls.as_ptr());
            if !tray_hwnd.is_null() {
                PostMessageW(tray_hwnd, WM_COMMAND, IDM_EXIT, 0);
                for _ in 0..25 {
                    std::thread::sleep(std::time::Duration::from_millis(80));
                    let h2 = CreateMutexW(core::ptr::null(), 0, name.as_ptr());
                    if !h2.is_null() && GetLastError() != ERROR_ALREADY_EXISTS {
                        return true;
                    }
                    if !h2.is_null() {
                        CloseHandle(h2);
                    }
                }
            }
            tachyon_desync::tray::restore_main_window_from_tray();
            return false;
        }
    }
    true
}

#[cfg(unix)]
static INSTANCE_LOCK: std::sync::OnceLock<std::sync::Mutex<Option<std::fs::File>>> =
    std::sync::OnceLock::new();

#[cfg(unix)]
fn ensure_single_instance_or_focus(_start_minimized: bool) -> bool {
    use std::os::unix::io::AsRawFd;

    let data_dir = resolve_app_data_dir();
    let _ = std::fs::create_dir_all(&data_dir);
    let lock_path = data_dir.join(".instance.lock");
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "Предупреждение: не удалось открыть lock-файл {:?}: {e}",
                lock_path
            );
            return true;
        }
    };

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let cell = INSTANCE_LOCK.get_or_init(|| std::sync::Mutex::new(None));
        if let Ok(mut guard) = cell.lock() {
            *guard = Some(file);
        }
        true
    } else {
        let _ = try_send_control_command(&data_dir, "get_state", serde_json::json!({}));
        eprintln!("Tachyon Desync уже запущен");
        false
    }
}

#[cfg(not(any(target_os = "windows", unix)))]
fn ensure_single_instance_or_focus(_start_minimized: bool) -> bool {
    true
}

fn main() -> anyhow::Result<()> {
    tachyon_desync::updater::cleanup_old_update_artifacts();
    let raw_args: Vec<String> = std::env::args().collect();

    if should_attach_console(&raw_args) {
        attach_parent_console_for_cli();
    }

    let arg_refs: Vec<&str> = raw_args.iter().skip(1).map(String::as_str).collect();
    let cmd = match parse_cli_args(&arg_refs) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Ошибка аргументов: {err}");
            eprintln!("Используйте --help для списка доступных команд.");
            std::process::exit(2);
        }
    };

    let (start_minimized, autostart) = match cmd {
        CliCommand::Gui {
            start_minimized,
            autostart,
        } => (start_minimized, autostart),
        other => {
            if let Err(err) = run_cli_command(other, false) {
                eprintln!("Ошибка: {err}");
                std::process::exit(1);
            }
            return Ok(());
        }
    };

    if !ensure_single_instance_or_focus(start_minimized) {
        return Ok(());
    }

    tachyon_desync::proxy::install_crash_guard();

    let tokio_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let desync_rt = tokio_rt.block_on(async {
        let rt = DesyncRuntime::new();
        let _ = rt.start_control_server().await;
        if autostart {
            let _ = rt.start().await;
        }
        rt
    });

    let tokio_handle = tokio_rt.handle().clone();
    tachyon_desync::tray::spawn_system_tray(desync_rt.clone(), tokio_handle.clone());

    let viewport = egui::ViewportBuilder::default()
        .with_title("Tachyon Desync")
        .with_decorations(false)
        .with_inner_size([515.0, 720.0])
        .with_min_inner_size([440.0, 560.0])
        .with_icon(Arc::new(build_app_icon_data()));

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let rt_for_ui = desync_rt.clone();
    let handle_for_ui = tokio_handle.clone();
    let _ = eframe::run_native(
        "Tachyon Desync",
        native_options,
        Box::new(move |_cc| {
            Ok(Box::new(TachyonGuiApp::new(
                rt_for_ui,
                handle_for_ui,
                start_minimized,
            )))
        }),
    );

    tokio_rt.block_on(async {
        desync_rt.stop().await;
    });

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attach_console_policy_matches_gui_vs_cli() {
        assert!(!should_attach_console(&["tachyon-desync".to_string()]));
        assert!(!should_attach_console(&[
            "tachyon-desync".to_string(),
            "--minimized".to_string(),
        ]));
        assert!(should_attach_console(&[
            "tachyon-desync".to_string(),
            "--help".to_string(),
        ]));
        assert!(should_attach_console(&[
            "tachyon-desync".to_string(),
            "run".to_string(),
        ]));
    }
}
