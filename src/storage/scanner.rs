use std::collections::VecDeque;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::UI::Shell::{
    SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
    SHFILEOPSTRUCTW,
};

use crate::platform::win_util::{
    filetime_to_u64, open_in_explorer as win_open_in_explorer, to_wide_null, wide_slice_to_string,
};

use super::model::{DriveInfo, ScanEvent, ScanProgress, StorageNode, StorageTree};

const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

fn filetime_to_unix_secs(ft: FILETIME) -> i64 {
    let ticks = filetime_to_u64(ft);
    (ticks / 10_000_000) as i64 - WINDOWS_TO_UNIX_EPOCH_SECS
}

pub fn enumerate_drives() -> Vec<DriveInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let wroot = to_wide_null(&root);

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
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wroot.as_ptr(),
                &mut free_avail,
                &mut total,
                &mut free_total,
            )
        };
        if ok == 0 || total == 0 {
            continue;
        }

        let mut label_buf = [0u16; 128];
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

struct WorkQueue {
    queue: Mutex<VecDeque<(usize, PathBuf)>>,
    cv: Condvar,
    pending: AtomicUsize,
}

pub fn spawn_scan(
    root_path: String,
    tx: Sender<ScanEvent>,
    cancel: Arc<AtomicBool>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("storage-scan-coord".into())
        .spawn(move || {
            let started = Instant::now();
            let clean_root = root_path.trim().trim_end_matches('\\').to_string();
            let display_root = if clean_root.len() == 2 && clean_root.ends_with(':') {
                format!("{clean_root}\\")
            } else {
                clean_root
            };

            if !Path::new(&display_root).exists() {
                let _ = tx.send(ScanEvent::Error(format!(
                    "Path does not exist: {display_root}"
                )));
                if let Some(r) = &repaint {
                    r();
                }
                return;
            }

            let nodes = Arc::new(Mutex::new(vec![StorageNode {
                id: 0,
                parent: None,
                name: display_root.clone(),
                is_dir: true,
                size: 0,
                items: 0,
                files: 0,
                folders: 0,
                modified_unix_secs: 0,
                ext: String::new(),
                children: Vec::new(),
                removed: false,
            }]));

            let wq = Arc::new(WorkQueue {
                queue: Mutex::new(VecDeque::from([(0usize, PathBuf::from(&display_root))])),
                cv: Condvar::new(),
                pending: AtomicUsize::new(1),
            });

            let files_scanned = Arc::new(AtomicU64::new(0));
            let folders_scanned = Arc::new(AtomicU64::new(0));
            let bytes_scanned = Arc::new(AtomicU64::new(0));

            let workers = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 8))
                .unwrap_or(4);

            let mut handles = Vec::with_capacity(workers);
            for idx in 0..workers {
                let wq = Arc::clone(&wq);
                let nodes = Arc::clone(&nodes);
                let cancel = Arc::clone(&cancel);
                let files_scanned = Arc::clone(&files_scanned);
                let folders_scanned = Arc::clone(&folders_scanned);
                let bytes_scanned = Arc::clone(&bytes_scanned);

                let h = std::thread::Builder::new()
                    .name(format!("storage-scan-{idx}"))
                    .spawn(move || {
                        scan_worker(
                            &wq,
                            &nodes,
                            &cancel,
                            &files_scanned,
                            &folders_scanned,
                            &bytes_scanned,
                        );
                    });
                if let Ok(h) = h {
                    handles.push(h);
                }
            }

            // Progress reporter loop while workers are active
            loop {
                if cancel.load(Ordering::Relaxed) {
                    wq.cv.notify_all();
                    break;
                }
                if wq.pending.load(Ordering::Acquire) == 0 {
                    wq.cv.notify_all();
                    break;
                }
                let _ = tx.send(ScanEvent::Progress(ScanProgress {
                    files_scanned: files_scanned.load(Ordering::Relaxed),
                    folders_scanned: folders_scanned.load(Ordering::Relaxed),
                    bytes_scanned: bytes_scanned.load(Ordering::Relaxed),
                    elapsed: started.elapsed(),
                }));
                if let Some(r) = &repaint {
                    r();
                }
                std::thread::sleep(Duration::from_millis(120));
            }

            for h in handles {
                let _ = h.join();
            }

            if cancel.load(Ordering::Relaxed) {
                let _ = tx.send(ScanEvent::Cancelled);
                if let Some(r) = &repaint {
                    r();
                }
                return;
            }

            let raw_nodes = match Arc::try_unwrap(nodes) {
                Ok(m) => m.into_inner().unwrap_or_default(),
                Err(arc) => arc.lock().map(|g| g.clone()).unwrap_or_default(),
            };

            let mut tree = StorageTree {
                root_path: display_root,
                nodes: raw_nodes,
                ext_stats: Vec::new(),
                top_files: Vec::new(),
                scan_duration: Duration::ZERO,
            };
            tree.finalize();
            tree.scan_duration = started.elapsed();

            let _ = tx.send(ScanEvent::Completed(tree));
            if let Some(r) = &repaint {
                r();
            }
        })
        .ok();
}

fn scan_worker(
    wq: &WorkQueue,
    nodes: &Mutex<Vec<StorageNode>>,
    cancel: &AtomicBool,
    files_scanned: &AtomicU64,
    folders_scanned: &AtomicU64,
    bytes_scanned: &AtomicU64,
) {
    loop {
        if cancel.load(Ordering::Relaxed) {
            return;
        }

        let item = {
            let mut guard = match wq.queue.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(it) = guard.pop_front() {
                    break it;
                }
                if wq.pending.load(Ordering::Acquire) == 0 {
                    return;
                }
                guard = match wq.cv.wait_timeout(guard, Duration::from_millis(50)) {
                    Ok((g, _)) => g,
                    Err(_) => return,
                };
            }
        };

        let (dir_id, dir_path) = item;
        let (local_children, subdirs, file_cnt, folder_cnt, byte_sum) = scan_single_dir(&dir_path);

        files_scanned.fetch_add(file_cnt, Ordering::Relaxed);
        folders_scanned.fetch_add(folder_cnt, Ordering::Relaxed);
        bytes_scanned.fetch_add(byte_sum, Ordering::Relaxed);

        if !local_children.is_empty() {
            let mut new_subdirs = Vec::with_capacity(subdirs.len());
            if let Ok(mut tree_nodes) = nodes.lock() {
                let mut child_ids = Vec::with_capacity(local_children.len());
                for (idx, mut node) in local_children.into_iter().enumerate() {
                    let id = tree_nodes.len();
                    node.id = id;
                    node.parent = Some(dir_id);
                    if node.is_dir {
                        if let Some(sub_path) = subdirs.get(idx).and_then(|o| o.as_ref()) {
                            new_subdirs.push((id, sub_path.clone()));
                        }
                    }
                    tree_nodes.push(node);
                    child_ids.push(id);
                }
                if let Some(parent) = tree_nodes.get_mut(dir_id) {
                    parent.children = child_ids;
                }
            }

            if !new_subdirs.is_empty() {
                let added = new_subdirs.len();
                wq.pending.fetch_add(added, Ordering::AcqRel);
                if let Ok(mut q) = wq.queue.lock() {
                    for sub in new_subdirs {
                        q.push_back(sub);
                    }
                }
                wq.cv.notify_all();
            }
        }

        if wq.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            wq.cv.notify_all();
        }
    }
}

fn scan_single_dir(
    dir_path: &Path,
) -> (Vec<StorageNode>, Vec<Option<PathBuf>>, u64, u64, u64) {
    let mut pattern = dir_path.as_os_str().to_os_string();
    if !dir_path.to_string_lossy().ends_with('\\') {
        pattern.push("\\");
    }
    pattern.push("*");
    let mut wide_pattern: Vec<u16> = pattern.encode_wide().collect();
    wide_pattern.push(0);

    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle: HANDLE = unsafe {
        FindFirstFileExW(
            wide_pattern.as_ptr(),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return (Vec::new(), Vec::new(), 0, 0, 0);
    }

    let mut children = Vec::new();
    let mut subdirs = Vec::new();
    let mut file_cnt = 0u64;
    let mut folder_cnt = 0u64;
    let mut byte_sum = 0u64;

    loop {
        let name = wide_slice_to_string(&data.cFileName);
        if name != "." && name != ".." {
            let attrs = data.dwFileAttributes;
            let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

            if !is_reparse {
                let modified = filetime_to_unix_secs(data.ftLastWriteTime);

                if is_dir {
                    folder_cnt += 1;
                    let sub_path = dir_path.join(&name);
                    children.push(StorageNode {
                        id: 0,
                        parent: None,
                        name,
                        is_dir: true,
                        size: 0,
                        items: 0,
                        files: 0,
                        folders: 0,
                        modified_unix_secs: modified,
                        ext: String::new(),
                        children: Vec::new(),
                        removed: false,
                    });
                    subdirs.push(Some(sub_path));
                } else {
                    let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                    file_cnt += 1;
                    byte_sum = byte_sum.saturating_add(size);
                    let ext = Path::new(&name)
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| format!(".{}", e.to_ascii_lowercase()))
                        .unwrap_or_default();
                    children.push(StorageNode {
                        id: 0,
                        parent: None,
                        name,
                        is_dir: false,
                        size,
                        items: 0,
                        files: 0,
                        folders: 0,
                        modified_unix_secs: modified,
                        ext,
                        children: Vec::new(),
                        removed: false,
                    });
                    subdirs.push(None);
                }
            }
        }

        let has_next = unsafe { FindNextFileW(handle, &mut data) };
        if has_next == 0 {
            break;
        }
    }

    unsafe {
        FindClose(handle);
    }

    (children, subdirs, file_cnt, folder_cnt, byte_sum)
}

pub fn is_critical_windows_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('\\');
    if trimmed.len() <= 2 && trimmed.ends_with(':') {
        return true;
    }
    trimmed == r"c:\windows"
        || trimmed.starts_with(r"c:\windows\")
        || trimmed == r"c:\program files"
        || trimmed == r"c:\program files (x86)"
        || trimmed == r"c:\programdata"
        || trimmed == r"c:\users"
}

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

pub fn open_in_explorer(path: &Path, is_dir: bool) -> Result<(), String> {
    win_open_in_explorer(path.to_string_lossy().as_ref(), !is_dir)
}

// Keep CloseHandle imported without unused warning if needed later
#[allow(dead_code)]
fn _unused_close(h: HANDLE) {
    unsafe {
        let _ = CloseHandle(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_to_unix_secs_converts_epoch_and_known_timestamp() {
        // 1970-01-01T00:00:00Z = 11_644_473_600s * 10_000_000 ticks/s = 116_444_736_000_000_000
        let epoch_ticks: u64 = 116_444_736_000_000_000;
        let epoch_ft = FILETIME {
            dwLowDateTime: (epoch_ticks & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (epoch_ticks >> 32) as u32,
        };
        assert_eq!(filetime_to_unix_secs(epoch_ft), 0);

        // 2024-01-01T00:00:00Z = 1_704_067_200 unix secs
        let unix_2024: u64 = 1_704_067_200;
        let ticks_2024: u64 = (unix_2024 + WINDOWS_TO_UNIX_EPOCH_SECS as u64) * 10_000_000;
        let ft_2024 = FILETIME {
            dwLowDateTime: (ticks_2024 & 0xFFFF_FFFF) as u32,
            dwHighDateTime: (ticks_2024 >> 32) as u32,
        };
        assert_eq!(filetime_to_unix_secs(ft_2024), unix_2024 as i64);
    }
}
