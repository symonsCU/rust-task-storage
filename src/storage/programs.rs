use std::collections::HashSet;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

use super::model::{InstalledProgram, ProgramEvent};

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide_null(name);
    let mut ty = 0u32;
    let mut bytes = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS || bytes == 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }

    let mut buf = vec![0u16; (bytes as usize / 2) + 1];
    let mut actual = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut actual,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = OsString::from_wide(&buf[..len])
        .to_string_lossy()
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide_null(name);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut bytes = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            (&mut val as *mut u32).cast(),
            &mut bytes,
        )
    };
    if rc == ERROR_SUCCESS && ty == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

pub fn load_installed_programs() -> Vec<InstalledProgram> {
    let roots: [(HKEY, &str, &'static str); 3] = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "System (64-bit)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "System (32-bit)",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "Current User",
        ),
    ];

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for (hive, subkey, source) in roots {
        let wsub = to_wide_null(subkey);
        let mut hroot: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(hive, wsub.as_ptr(), 0, KEY_READ, &mut hroot) };
        if rc != ERROR_SUCCESS || hroot.is_null() {
            continue;
        }

        let mut idx = 0u32;
        let mut name_buf = [0u16; 512];
        loop {
            let mut name_len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    hroot,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            idx += 1;
            if rc != ERROR_SUCCESS {
                break;
            }

            let mut happ: HKEY = std::ptr::null_mut();
            let rc_open =
                unsafe { RegOpenKeyExW(hroot, name_buf.as_ptr(), 0, KEY_READ, &mut happ) };
            if rc_open != ERROR_SUCCESS || happ.is_null() {
                continue;
            }

            let display_name = read_reg_string(happ, "DisplayName");
            let uninstall_cmd = read_reg_string(happ, "UninstallString").unwrap_or_default();
            let quiet_uninstall_cmd =
                read_reg_string(happ, "QuietUninstallString").unwrap_or_default();

            if let Some(name) = display_name {
                if !uninstall_cmd.is_empty() || !quiet_uninstall_cmd.is_empty() {
                    let version = read_reg_string(happ, "DisplayVersion").unwrap_or_default();
                    let dedup_key = (name.to_ascii_lowercase(), version.to_ascii_lowercase());
                    if seen.insert(dedup_key) {
                        let publisher = read_reg_string(happ, "Publisher").unwrap_or_default();
                        let install_date = read_reg_string(happ, "InstallDate").unwrap_or_default();
                        let estimated_size_kb =
                            read_reg_dword(happ, "EstimatedSize").unwrap_or(0) as u64;
                        let install_location =
                            read_reg_string(happ, "InstallLocation").unwrap_or_default();
                        let is_system_component =
                            read_reg_dword(happ, "SystemComponent").unwrap_or(0) == 1;

                        out.push(InstalledProgram {
                            id: out.len(),
                            name,
                            publisher,
                            version,
                            install_date,
                            estimated_size_kb,
                            install_location,
                            uninstall_cmd,
                            quiet_uninstall_cmd,
                            source,
                            is_system_component,
                        });
                    }
                }
            }

            unsafe {
                RegCloseKey(happ);
            }
        }

        unsafe {
            RegCloseKey(hroot);
        }
    }

    out.sort_by(|a, b| {
        b.estimated_size_kb
            .cmp(&a.estimated_size_kb)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    for (i, p) in out.iter_mut().enumerate() {
        p.id = i;
    }
    out
}

pub fn spawn_load_programs(tx: Sender<ProgramEvent>, repaint: Option<Arc<dyn Fn() + Send + Sync>>) {
    std::thread::Builder::new()
        .name("load-programs".into())
        .spawn(move || {
            let list = load_installed_programs();
            let _ = tx.send(ProgramEvent::Loaded(list));
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}

pub fn spawn_uninstall(
    name: String,
    cmd_line: String,
    tx: Sender<ProgramEvent>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("run-uninstall".into())
        .spawn(move || {
            let res = std::process::Command::new("cmd.exe")
                .args(["/C", &cmd_line])
                .status()
                .map_err(|e| format!("Failed to launch uninstaller: {e}"))
                .and_then(|status| {
                    if status.success() {
                        Ok(())
                    } else {
                        Err(format!(
                            "Uninstaller exited with status {}",
                            status.code().unwrap_or(-1)
                        ))
                    }
                });
            let _ = tx.send(ProgramEvent::UninstallFinished { name, result: res });
            let list = load_installed_programs();
            let _ = tx.send(ProgramEvent::Loaded(list));
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}
