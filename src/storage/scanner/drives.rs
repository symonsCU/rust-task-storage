use std::sync::mpsc::Sender;
use std::sync::Arc;

use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};

use crate::platform::win_util::{to_wide_null, wide_slice_to_string};

use super::super::model::{DriveInfo, StorageWorkerEvent};

pub fn enumerate_drives() -> Vec<DriveInfo> {
    // SAFETY: `GetLogicalDrives` takes no pointers and returns a bitmask of available drive letters.
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let wroot = to_wide_null(&root);

        // SAFETY: `wroot` is NUL-terminated UTF-16.
        let dtype = unsafe { GetDriveTypeW(wroot.as_ptr()) };
        // 2 = REMOVABLE, 3 = FIXED, 4 = REMOTE
        let type_str = match dtype {
            2 => "Removable",
            3 => "Local Disk",
            4 => "Network",
            _ => continue,
        };

        let mut free_avail = 0u64;
        let mut total = 0u64;
        let mut free_total = 0u64;
        // SAFETY: `wroot` is NUL-terminated UTF-16 and `free_avail`/`total`/`free_total` are valid out-pointers.
        let ok = unsafe {
            GetDiskFreeSpaceExW(wroot.as_ptr(), &mut free_avail, &mut total, &mut free_total)
        };
        if ok == 0 || total == 0 {
            continue;
        }

        let mut label_buf = [0u16; 128];
        // SAFETY: `wroot` is NUL-terminated UTF-16 and `label_buf` is a 128-element writable `u16` buffer.
        let vol_ok = unsafe {
            GetVolumeInformationW(
                wroot.as_ptr(),
                label_buf.as_mut_ptr(),
                label_buf.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            )
        };
        let label = if vol_ok != 0 {
            wide_slice_to_string(&label_buf)
        } else {
            String::new()
        };

        drives.push(DriveInfo {
            root,
            label,
            drive_type: type_str.to_string(),
            total_bytes: total,
            free_bytes: free_avail,
        });
    }
    drives
}

pub fn spawn_enumerate_drives(
    tx: Sender<StorageWorkerEvent>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let tx_fallback = tx.clone();
    let repaint_fallback = repaint.clone();
    let spawn_res = std::thread::Builder::new()
        .name("storage-enum-drives".into())
        .spawn(move || {
            let drives = enumerate_drives();
            let _ = tx.send(StorageWorkerEvent::DrivesLoaded(drives));
            if let Some(r) = repaint {
                r();
            }
        });
    if spawn_res.is_err() {
        let drives = enumerate_drives();
        let _ = tx_fallback.send(StorageWorkerEvent::DrivesLoaded(drives));
        if let Some(r) = repaint_fallback {
            r();
        }
    }
}
