#![windows_subsystem = "windows"]

mod driver;
mod gateway;
mod profiles;
mod store;
mod ui;
mod updater;

use std::ptr::{null, null_mut};
use windows_sys::{
    core::w,
    Win32::{Foundation::*, System::Threading::CreateMutexW, UI::WindowsAndMessaging::*},
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn running_from_archive() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let lower = exe.to_string_lossy().to_ascii_lowercase();
    if lower.contains(".zip\\")
        || lower.contains("\\temp\\rar$")
        || lower.contains("\\temp\\7zo")
        || lower.contains("\\temp\\temp")
    {
        return !exe
            .with_file_name("vendor")
            .join("xray")
            .join("xray.exe")
            .is_file();
    }
    false
}

fn main() -> std::process::ExitCode {
    let mode = std::env::args_os().nth(1).unwrap_or_default();
    let check = mode == "--check-startup";
    let code = match mode.to_str().unwrap_or("") {
        "--check-package" => gateway::package_code(),
        "--check-driver" => {
            if gateway::driver_installed() {
                0
            } else {
                2
            }
        }
        "--setup-driver" => driver::run(false),
        "--verify-driver-download" => driver::run(true),
        _ => unsafe {
            if !check && running_from_archive() {
                MessageBoxW(
                    null_mut(),
                    w!("Сначала распакуйте архив PSVPN целиком в отдельную папку и запустите PSVPN.exe оттуда."),
                    w!("PSVPN"),
                    MB_ICONWARNING,
                );
                return 1.into();
            }
            let wait_for_exit = mode == "--elevated" || mode == "--updated";
            let mut mutex = CreateMutexW(null(), 0, w!("Local\\ConsoleGateway.Single.10-6-0-2"));
            let mut exists = GetLastError() == ERROR_ALREADY_EXISTS;
            if wait_for_exit && exists && !mutex.is_null() {
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while exists && std::time::Instant::now() < deadline {
                    CloseHandle(mutex);
                    std::thread::sleep(std::time::Duration::from_millis(60));
                    mutex = CreateMutexW(null(), 0, w!("Local\\ConsoleGateway.Single.10-6-0-2"));
                    exists = GetLastError() == ERROR_ALREADY_EXISTS;
                }
            }
            if mutex.is_null() || (exists && !check) {
                if !check {
                    MessageBoxW(
                        null_mut(),
                        w!("Не удалось открыть окно. Проверьте, запущен ли уже PSVPN."),
                        w!("PSVPN"),
                        MB_ICONINFORMATION,
                    );
                }
                return if mutex.is_null() { 1.into() } else { 0.into() };
            }
            if !check {
                updater::cleanup_old_files();
            }
            let result = ui::run(check);
            CloseHandle(mutex);
            if result.is_ok() {
                updater::run_pending_launch();
            }
            match result {
                Ok(()) => 0,
                Err(message) => {
                    if !check {
                        MessageBoxW(
                            null_mut(),
                            wide(&message).as_ptr(),
                            w!("PSVPN"),
                            MB_ICONERROR,
                        );
                    }
                    1
                }
            }
        },
    };
    code.into()
}
