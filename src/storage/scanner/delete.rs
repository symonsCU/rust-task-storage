use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use windows_sys::Win32::UI::Shell::{
    SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
    SHFILEOPSTRUCTW,
};

use crate::platform::win_util::open_in_explorer as win_open_in_explorer;

use super::super::model::StorageWorkerEvent;

pub fn move_to_recycle_bin(path: &Path) -> Result<(), String> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide.push(0); // double-null terminated

    let mut op = SHFILEOPSTRUCTW {
        hwnd: std::ptr::null_mut(),
        wFunc: FO_DELETE,
        pFrom: wide.as_ptr(),
        pTo: std::ptr::null(),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI) as u16,
        fAnyOperationsAborted: 0,
        hNameMappings: std::ptr::null_mut(),
        lpszProgressTitle: std::ptr::null(),
    };

    // SAFETY: `op` is a valid `SHFILEOPSTRUCTW` whose `pFrom` double-NUL-terminated buffer outlives this call.
    let rc = unsafe { SHFileOperationW(&mut op) };
    if rc == 0 && op.fAnyOperationsAborted == 0 {
        Ok(())
    } else {
        Err(format!(
            "Failed to move {} to Recycle Bin (error code {rc})",
            path.display()
        ))
    }
}

pub fn delete_permanently(path: &Path, is_dir: bool) -> Result<(), String> {
    let res = if is_dir {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
    res.map_err(|e| format!("Failed to delete {}: {e}", path.display()))
}

pub fn spawn_delete_or_recycle(
    path: PathBuf,
    is_dir: bool,
    permanent: bool,
    tree_gen: u64,
    node_id: usize,
    tx: Sender<StorageWorkerEvent>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let tx_fallback = tx.clone();
    let repaint_fallback = repaint.clone();
    let spawn_res = std::thread::Builder::new()
        .name("storage-delete".into())
        .spawn(move || {
            let result = if permanent {
                delete_permanently(&path, is_dir)
                    .map(|()| format!("Permanently deleted {}.", path.display()))
            } else {
                move_to_recycle_bin(&path)
                    .map(|()| format!("Moved {} to Recycle Bin.", path.display()))
            };
            let _ = tx.send(StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            });
            if let Some(r) = repaint {
                r();
            }
        });
    if let Err(e) = spawn_res {
        let _ = tx_fallback.send(StorageWorkerEvent::DeleteCompleted {
            tree_gen,
            node_id,
            permanent,
            result: Err(format!("Failed to spawn delete worker: {e}")),
        });
        if let Some(r) = repaint_fallback {
            r();
        }
    }
}

pub fn open_in_explorer(path: &Path, is_dir: bool) -> Result<(), String> {
    win_open_in_explorer(path.to_string_lossy().as_ref(), !is_dir)
}
