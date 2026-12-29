#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod cli;
mod gui;

use std::process::ExitCode;

#[cfg(windows)]
fn attach_parent_console_if_available() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

fn main() -> ExitCode {
    // Double-clicking vaultdrive.exe (no CLI arguments) launches the native GUI with zero console window.
    // Passing CLI arguments (e.g. `vaultdrive.exe info|list|verify|restore|--help`) runs CLI mode.
    if std::env::args_os().len() > 1 {
        #[cfg(windows)]
        attach_parent_console_if_available();
        return cli::run_cli();
    }

    match gui::run_gui() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            #[cfg(windows)]
            attach_parent_console_if_available();
            eprintln!("VaultDrive GUI error: {err}");
            ExitCode::FAILURE
        }
    }
}
