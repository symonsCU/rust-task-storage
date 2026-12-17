use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};

use crate::platform::win_util::{to_wide_null, wide_slice_to_string};

use super::model::{FileLockOwner, StorageWorkerEvent};

const MAX_DIR_LOCK_FILES: usize = 64;

struct RmSession(u32);

impl Drop for RmSession {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid Restart Manager session handle owned by `RmSession`.
        unsafe {
            let _ = RmEndSession(self.0);
        }
    }
}

fn collect_target_files(path: &Path, max_files: usize) -> Result<Vec<PathBuf>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?;
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut queue = VecDeque::from([path.to_path_buf()]);
    while let Some(dir) = queue.pop_front() {
        if out.len() >= max_files {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= max_files {
                break;
            }
            let p = entry.path();
            let Ok(m) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                out.push(p);
            } else if m.is_dir() {
                queue.push_back(p);
            }
        }
    }
    Ok(out)
}

fn rm_app_type_label(app_type: i32) -> &'static str {
    match app_type {
        1 => "Main Window",
        2 => "Background Window",
        3 => "Windows Service",
        4 => "Windows Explorer",
        5 => "Console App",
        1000 => "Critical Process",
        _ => "Application",
    }
}

pub fn query_file_locks(path: &Path) -> Result<Vec<FileLockOwner>, String> {
    let targets = collect_target_files(path, MAX_DIR_LOCK_FILES)?;
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let wide_paths: Vec<Vec<u16>> = targets
        .iter()
        .map(|p| to_wide_null(p.to_string_lossy().as_ref()))
        .collect();
    let mut ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    // SAFETY: `session_handle` and `session_key` are valid writable buffers of the required size.
    let rc_start = unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if rc_start != ERROR_SUCCESS {
        return Err(format!("RmStartSession failed (error {rc_start})"));
    }
    let session = RmSession(session_handle);

    // SAFETY: `session.0` is an open RM session and `ptrs` points to NUL-terminated UTF-16 strings alive for this call.
    let rc_reg = unsafe {
        RmRegisterResources(
            session.0,
            ptrs.len() as u32,
            ptrs.as_mut_ptr(),
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    if rc_reg != ERROR_SUCCESS {
        return Err(format!("RmRegisterResources failed (error {rc_reg})"));
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reboot_reasons: u32 = 0;
    let mut buf: Vec<RM_PROCESS_INFO> = Vec::new();

    loop {
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr()
        };
        // SAFETY: `needed`, `count`, and `reboot_reasons` are valid; `ptr` is null when `buf` is empty or points to `count` elements.
        let rc = unsafe { RmGetList(session.0, &mut needed, &mut count, ptr, &mut reboot_reasons) };
        if rc == ERROR_MORE_DATA {
            count = needed.max(1);
            // SAFETY: `RM_PROCESS_INFO` is a plain C struct where all-zeroes is a valid initial state.
            buf.resize_with(count as usize, || unsafe { std::mem::zeroed() });
            continue;
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("RmGetList failed (error {rc})"));
        }
        break;
    }

    let target_label = path.to_string_lossy().into_owned();
    let mut seen_pids = HashSet::new();
    let mut owners = Vec::new();
    for info in buf.into_iter().take(count as usize) {
        let pid = info.Process.dwProcessId;
        if pid == 0 || !seen_pids.insert(pid) {
            continue;
        }
        let app_name = wide_slice_to_string(&info.strAppName);
        let service_short_name = wide_slice_to_string(&info.strServiceShortName);
        let display_app = if app_name.is_empty() {
            if service_short_name.is_empty() {
                format!("PID {pid}")
            } else {
                service_short_name.clone()
            }
        } else {
            app_name
        };
        owners.push(FileLockOwner {
            pid,
            app_name: display_app,
            service_short_name,
            process_type: rm_app_type_label(info.ApplicationType).to_string(),
            restartable: info.bRestartable != 0,
            locked_path: target_label.clone(),
        });
    }

    Ok(owners)
}

pub fn spawn_check_locks(
    path: PathBuf,
    tx: Sender<StorageWorkerEvent>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("storage-lock-check".into())
        .spawn(move || {
            let target = path.to_string_lossy().into_owned();
            let result = query_file_locks(&path);
            let _ = tx.send(StorageWorkerEvent::LocksChecked { target, result });
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_file_locks_handles_nonexistent_and_exclusive_file() {
        let missing = std::env::temp_dir().join("rust_task_storage_missing_lock_probe_12345.tmp");
        assert!(query_file_locks(&missing).is_err());

        let probe = std::env::temp_dir().join(format!(
            "rust_task_storage_lock_probe_{}.dat",
            std::process::id()
        ));
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&probe)
                .expect("create probe file");
            f.write_all(b"locked").unwrap();
            let res = query_file_locks(&probe).expect("query ok on existing file");
            assert!(res.iter().all(|o| o.pid != 0));
        }
        let _ = std::fs::remove_file(&probe);
    }
}
