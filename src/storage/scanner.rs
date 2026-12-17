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

use super::model::{
    DriveInfo, ScanEvent, ScanProgress, ScanSource, StorageNode, StorageTree, StorageWorkerEvent,
};

const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

fn filetime_to_unix_secs(ft: FILETIME) -> i64 {
    let ticks = filetime_to_u64(ft);
    (ticks / 10_000_000) as i64 - WINDOWS_TO_UNIX_EPOCH_SECS
}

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

#[derive(Clone, Copy)]
struct NodeRef {
    worker: u16,
    local_idx: u32,
}

const ROOT_REF: NodeRef = NodeRef {
    worker: u16::MAX,
    local_idx: 0,
};

struct WorkerResult {
    nodes: Vec<StorageNode>,
    parents: Vec<NodeRef>,
}

struct WorkQueue {
    queue: Mutex<VecDeque<(NodeRef, PathBuf)>>,
    queue_len: AtomicUsize,
    cv: Condvar,
    pending: AtomicUsize,
    idle_workers: AtomicUsize,
    done_mu: Mutex<()>,
    done_cv: Condvar,
}

fn to_win32_long_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path.to_path_buf();
    }

    let normalized = if raw.contains('/') {
        raw.replace('/', "\\")
    } else {
        raw.into_owned()
    };

    // UNC path: \\server\share\... -> \\?\UNC\server\share\...
    if let Some(unc_rest) = normalized.strip_prefix(r"\\") {
        let mut raw_parts = unc_rest.split('\\').filter(|s| !s.is_empty());
        let Some(server) = raw_parts.next() else {
            return path.to_path_buf();
        };
        let Some(share) = raw_parts.next() else {
            return path.to_path_buf();
        };
        let mut tail_parts: Vec<&str> = Vec::new();
        for seg in raw_parts {
            if seg == "." {
                continue;
            }
            if seg == ".." {
                tail_parts.pop();
            } else {
                tail_parts.push(seg);
            }
        }
        let mut out = String::with_capacity(8 + normalized.len());
        out.push_str(r"\\?\UNC\");
        out.push_str(server);
        out.push('\\');
        out.push_str(share);
        for seg in tail_parts {
            out.push('\\');
            out.push_str(seg);
        }
        return PathBuf::from(out);
    }

    // Absolute DOS path: X:\... -> \\?\X:\...
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        let mut parts: Vec<&str> = Vec::new();
        for seg in normalized[3..].split('\\') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop();
            } else {
                parts.push(seg);
            }
        }
        let mut out = String::with_capacity(4 + normalized.len());
        out.push_str(r"\\?\");
        out.push_str(&normalized[..3]);
        for (i, seg) in parts.iter().enumerate() {
            if i > 0 {
                out.push('\\');
            }
            out.push_str(seg);
        }
        return PathBuf::from(out);
    }

    path.to_path_buf()
}

fn join_base_for_long_path(base: &Path, rel: &Path) -> PathBuf {
    let base_str = base.to_string_lossy();
    if let Some(rest) = base_str.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}")).join(rel)
    } else if let Some(rest) = base_str.strip_prefix(r"\\?\") {
        let b = rest.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            PathBuf::from(rest).join(rel)
        } else {
            base.join(rel)
        }
    } else {
        base.join(rel)
    }
}

fn resolve_scan_root_metadata(
    root_p: &Path,
    cwd: Option<&Path>,
) -> std::io::Result<std::fs::Metadata> {
    std::fs::metadata(root_p).or_else(|e| {
        let long = if root_p.is_relative() {
            match cwd {
                Some(base) => to_win32_long_path(&join_base_for_long_path(base, root_p)),
                None => return Err(e),
            }
        } else {
            to_win32_long_path(root_p)
        };
        if long != root_p {
            std::fs::metadata(&long)
        } else {
            Err(e)
        }
    })
}

pub fn spawn_scan(
    root_path: String,
    tx: Sender<ScanEvent>,
    cancel: Arc<AtomicBool>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    spawn_scan_impl(root_path, None, tx, cancel, repaint);
}

fn spawn_scan_impl(
    root_path: String,
    cwd_override: Option<PathBuf>,
    tx: Sender<ScanEvent>,
    cancel: Arc<AtomicBool>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    let clean_root = root_path.trim().trim_end_matches(['\\', '/']).to_string();
    let display_root = if (clean_root.len() == 2 && clean_root.ends_with(':'))
        || (clean_root.len() == 6
            && (clean_root.starts_with(r"\\?\") || clean_root.starts_with(r"\\.\"))
            && clean_root.ends_with(':'))
    {
        format!("{clean_root}\\")
    } else {
        clean_root
    };
    let cwd = cwd_override.or_else(|| {
        if Path::new(&display_root).is_relative() {
            std::env::current_dir().ok()
        } else {
            None
        }
    });

    std::thread::Builder::new()
        .name("storage-scan-coord".into())
        .spawn(move || {
            let started = Instant::now();
            let root_p = Path::new(&display_root);
            let meta_res = resolve_scan_root_metadata(root_p, cwd.as_deref());
            match meta_res {
                Err(_) => {
                    let _ = tx.send(ScanEvent::Error(format!(
                        "Path does not exist: {display_root}"
                    )));
                    if let Some(r) = &repaint {
                        r();
                    }
                    return;
                }
                Ok(meta) if !meta.is_dir() => {
                    let _ = tx.send(ScanEvent::Error(format!(
                        "Path is not a directory: {display_root}"
                    )));
                    if let Some(r) = &repaint {
                        r();
                    }
                    return;
                }
                Ok(_) => {}
            }

            if let Ok(tree) = super::mft::try_scan_ntfs_mft(&display_root, &cancel, &tx, started) {
                let _ = tx.send(ScanEvent::Completed(tree));
                if let Some(r) = &repaint {
                    r();
                }
                return;
            }
            if cancel.load(Ordering::Relaxed) {
                let _ = tx.send(ScanEvent::Cancelled);
                if let Some(r) = &repaint {
                    r();
                }
                return;
            }

            let wq = Arc::new(WorkQueue {
                queue: Mutex::new(VecDeque::from([(ROOT_REF, PathBuf::from(&display_root))])),
                queue_len: AtomicUsize::new(1),
                cv: Condvar::new(),
                pending: AtomicUsize::new(1),
                idle_workers: AtomicUsize::new(0),
                done_mu: Mutex::new(()),
                done_cv: Condvar::new(),
            });

            let files_scanned = Arc::new(AtomicU64::new(0));
            let folders_scanned = Arc::new(AtomicU64::new(0));
            let bytes_scanned = Arc::new(AtomicU64::new(0));

            let workers = std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 8))
                .unwrap_or(4);

            let mut handles = Vec::with_capacity(workers);
            for idx in 0..workers {
                let worker_id = idx as u16;
                let wq = Arc::clone(&wq);
                let cancel = Arc::clone(&cancel);
                let files_scanned = Arc::clone(&files_scanned);
                let folders_scanned = Arc::clone(&folders_scanned);
                let bytes_scanned = Arc::clone(&bytes_scanned);
                let worker_cwd = cwd.clone();

                let h = std::thread::Builder::new()
                    .name(format!("storage-scan-{idx}"))
                    .spawn(move || {
                        scan_worker(
                            worker_id,
                            workers,
                            worker_cwd.as_deref(),
                            &wq,
                            &cancel,
                            &files_scanned,
                            &folders_scanned,
                            &bytes_scanned,
                        )
                    });
                if let Ok(h) = h {
                    handles.push((worker_id, h));
                }
            }

            let mut worker_results: Vec<Option<WorkerResult>> =
                (0..workers).map(|_| None).collect();

            if handles.is_empty() {
                // Fallback inline execution if thread spawning failed so pending never hangs
                worker_results[0] = Some(scan_worker(
                    0,
                    1,
                    cwd.as_deref(),
                    &wq,
                    &cancel,
                    &files_scanned,
                    &folders_scanned,
                    &bytes_scanned,
                ));
            } else {
                // Progress reporter loop while workers are active
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        let _g = wq.queue.lock();
                        wq.cv.notify_all();
                        break;
                    }
                    if wq.pending.load(Ordering::Acquire) == 0 {
                        let _g = wq.queue.lock();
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
                    if let Ok(dg) = wq.done_mu.lock() {
                        if wq.pending.load(Ordering::Acquire) == 0 || cancel.load(Ordering::Relaxed)
                        {
                            continue;
                        }
                        let _ = wq.done_cv.wait_timeout(dg, Duration::from_millis(120));
                    } else {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                }

                for (worker_id, h) in handles {
                    if let Ok(res) = h.join() {
                        worker_results[worker_id as usize] = Some(res);
                    }
                }
            }

            if cancel.load(Ordering::Relaxed) {
                let _ = tx.send(ScanEvent::Cancelled);
                if let Some(r) = &repaint {
                    r();
                }
                return;
            }

            let total_children: usize =
                worker_results.iter().flatten().map(|r| r.nodes.len()).sum();
            let mut raw_nodes = Vec::with_capacity(1 + total_children);
            raw_nodes.push(StorageNode {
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
            });

            let mut offsets = vec![0usize; workers];
            let mut cur_offset = 1usize;
            for (w, res_opt) in worker_results.iter().enumerate() {
                offsets[w] = cur_offset;
                if let Some(res) = res_opt {
                    cur_offset += res.nodes.len();
                }
            }

            for (w, res_opt) in worker_results.into_iter().enumerate() {
                let Some(res) = res_opt else { continue };
                let base = offsets[w];
                for (local_i, (mut node, parent_ref)) in
                    res.nodes.into_iter().zip(res.parents).enumerate()
                {
                    let global_id = base + local_i;
                    let parent_id = if parent_ref.worker == ROOT_REF.worker {
                        0usize
                    } else {
                        offsets[parent_ref.worker as usize] + parent_ref.local_idx as usize
                    };
                    node.id = global_id;
                    node.parent = Some(parent_id);
                    raw_nodes.push(node);
                }
            }

            for id in 1..raw_nodes.len() {
                if let Some(pid) = raw_nodes[id].parent {
                    raw_nodes[pid].children.push(id);
                }
            }

            let mut tree = StorageTree {
                root_path: display_root,
                nodes: raw_nodes,
                ext_stats: Vec::new(),
                top_files: Vec::new(),
                scan_duration: Duration::ZERO,
                scan_source: ScanSource::DirectoryWalk,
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

#[allow(clippy::too_many_arguments)]
fn scan_worker(
    worker_id: u16,
    workers_count: usize,
    cwd: Option<&Path>,
    wq: &WorkQueue,
    cancel: &AtomicBool,
    files_scanned: &AtomicU64,
    folders_scanned: &AtomicU64,
    bytes_scanned: &AtomicU64,
) -> WorkerResult {
    let mut local_nodes = Vec::new();
    let mut local_parents = Vec::new();
    let mut local_stack: Vec<(NodeRef, PathBuf)> = Vec::new();
    let mut subdirs: Vec<(NodeRef, PathBuf)> = Vec::new();
    let mut pattern_wide: Vec<u16> = Vec::with_capacity(260);
    let cwd_wide_len = cwd.map_or(0, |p| p.as_os_str().encode_wide().count());

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let item = if let Some(it) = local_stack.pop() {
            it
        } else {
            let mut guard = match wq.queue.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            let mut marked_idle = false;
            let found = loop {
                if cancel.load(Ordering::Relaxed) {
                    if marked_idle {
                        wq.idle_workers.fetch_sub(1, Ordering::Relaxed);
                    }
                    break None;
                }
                if let Some(it) = guard.pop_front() {
                    wq.queue_len.fetch_sub(1, Ordering::Relaxed);
                    if marked_idle {
                        wq.idle_workers.fetch_sub(1, Ordering::Relaxed);
                    }
                    break Some(it);
                }
                if wq.pending.load(Ordering::Acquire) == 0 {
                    if marked_idle {
                        wq.idle_workers.fetch_sub(1, Ordering::Relaxed);
                    }
                    break None;
                }
                if !marked_idle {
                    wq.idle_workers.fetch_add(1, Ordering::Relaxed);
                    marked_idle = true;
                }
                guard = match wq.cv.wait_timeout(guard, Duration::from_millis(50)) {
                    Ok((g, _)) => g,
                    Err(_) => {
                        if marked_idle {
                            wq.idle_workers.fetch_sub(1, Ordering::Relaxed);
                        }
                        break None;
                    }
                };
            };
            match found {
                Some(it) => it,
                None => break,
            }
        };

        let (dir_ref, dir_path) = item;
        subdirs.clear();
        let (file_cnt, folder_cnt, byte_sum) = scan_single_dir(
            worker_id,
            dir_ref,
            &dir_path,
            cwd,
            cwd_wide_len,
            cancel,
            &mut pattern_wide,
            &mut local_nodes,
            &mut local_parents,
            &mut subdirs,
        );

        if file_cnt > 0 {
            files_scanned.fetch_add(file_cnt, Ordering::Relaxed);
        }
        if folder_cnt > 0 {
            folders_scanned.fetch_add(folder_cnt, Ordering::Relaxed);
        }
        if byte_sum > 0 {
            bytes_scanned.fetch_add(byte_sum, Ordering::Relaxed);
        }

        if !subdirs.is_empty() {
            // Increment pending BEFORE exposing any new subdir to shared or local queues.
            wq.pending.fetch_add(subdirs.len(), Ordering::AcqRel);

            let should_donate = workers_count > 1
                && subdirs.len() > 1
                && (wq.idle_workers.load(Ordering::Relaxed) > 0
                    || wq.queue_len.load(Ordering::Relaxed) < workers_count);
            if should_donate {
                let donate_count = subdirs.len() - 1;
                if let Ok(mut q) = wq.queue.lock() {
                    for sub in subdirs.drain(..donate_count) {
                        q.push_back(sub);
                    }
                    wq.queue_len.fetch_add(donate_count, Ordering::Relaxed);
                    drop(q);
                    wq.cv.notify_all();
                }
            }

            for sub in subdirs.drain(..).rev() {
                local_stack.push(sub);
            }
        }

        if wq.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            let _g = wq.queue.lock();
            wq.cv.notify_all();
            let _dg = wq.done_mu.lock();
            wq.done_cv.notify_all();
        }
    }

    WorkerResult {
        nodes: local_nodes,
        parents: local_parents,
    }
}

pub(crate) fn extract_lowercase_ext(name: &str) -> String {
    match Path::new(name).extension().and_then(|e| e.to_str()) {
        Some(ext) => {
            let mut out = String::with_capacity(1 + ext.len());
            out.push('.');
            out.push_str(ext);
            out.make_ascii_lowercase();
            out
        }
        None => String::new(),
    }
}

fn populate_find_pattern(
    dir_path: &Path,
    cwd: Option<&Path>,
    cwd_wide_len: usize,
    pattern_wide: &mut Vec<u16>,
) {
    pattern_wide.clear();
    pattern_wide.extend(dir_path.as_os_str().encode_wide());
    if !pattern_wide.ends_with(&[b'\\' as u16]) {
        pattern_wide.push(b'\\' as u16);
    }
    pattern_wide.push(b'*' as u16);
    pattern_wide.push(0);

    let effective_wide_len = if dir_path.is_relative() {
        cwd_wide_len
            .saturating_add(1)
            .saturating_add(pattern_wide.len())
    } else {
        pattern_wide.len()
    };

    // Win32 FindFirstFileExW enforces MAX_PATH (260) unless prefixed with \\?\
    if effective_wide_len >= 240 {
        let long_dir = if dir_path.is_relative() {
            cwd.map(|base| to_win32_long_path(&join_base_for_long_path(base, dir_path)))
                .unwrap_or_else(|| to_win32_long_path(dir_path))
        } else {
            to_win32_long_path(dir_path)
        };
        if long_dir != dir_path {
            pattern_wide.clear();
            pattern_wide.extend(long_dir.as_os_str().encode_wide());
            if !pattern_wide.ends_with(&[b'\\' as u16]) {
                pattern_wide.push(b'\\' as u16);
            }
            pattern_wide.push(b'*' as u16);
            pattern_wide.push(0);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_single_dir(
    worker_id: u16,
    dir_ref: NodeRef,
    dir_path: &Path,
    cwd: Option<&Path>,
    cwd_wide_len: usize,
    cancel: &AtomicBool,
    pattern_wide: &mut Vec<u16>,
    local_nodes: &mut Vec<StorageNode>,
    local_parents: &mut Vec<NodeRef>,
    subdirs: &mut Vec<(NodeRef, PathBuf)>,
) -> (u64, u64, u64) {
    populate_find_pattern(dir_path, cwd, cwd_wide_len, pattern_wide);

    // SAFETY: `WIN32_FIND_DATAW` is a plain C struct where all-zeroes is a valid initial state.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `pattern_wide` is NUL-terminated UTF-16 and `data` is a valid writable `WIN32_FIND_DATAW`.
    let handle: HANDLE = unsafe {
        FindFirstFileExW(
            pattern_wide.as_ptr(),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return (0, 0, 0);
    }

    let mut file_cnt = 0u64;
    let mut folder_cnt = 0u64;
    let mut byte_sum = 0u64;
    let mut iter_count = 0u32;

    loop {
        iter_count = iter_count.wrapping_add(1);
        if (iter_count & 0xFF) == 0 && cancel.load(Ordering::Relaxed) {
            break;
        }

        let c = &data.cFileName;
        let is_dot = c[0] == b'.' as u16 && c[1] == 0;
        let is_dotdot = c[0] == b'.' as u16 && c[1] == b'.' as u16 && c[2] == 0;
        let attrs = data.dwFileAttributes;
        let is_reparse = (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;

        if !is_dot && !is_dotdot && !is_reparse {
            let name = wide_slice_to_string(c);
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let modified = filetime_to_unix_secs(data.ftLastWriteTime);
            let local_idx = local_nodes.len() as u32;

            if is_dir {
                folder_cnt += 1;
                let sub_path = dir_path.join(&name);
                local_nodes.push(StorageNode {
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
                local_parents.push(dir_ref);
                subdirs.push((
                    NodeRef {
                        worker: worker_id,
                        local_idx,
                    },
                    sub_path,
                ));
            } else {
                let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
                file_cnt += 1;
                byte_sum = byte_sum.saturating_add(size);
                let ext = extract_lowercase_ext(&name);
                local_nodes.push(StorageNode {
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
                local_parents.push(dir_ref);
            }
        }

        // SAFETY: `handle` is a valid open find handle from `FindFirstFileExW` and `data` is writable.
        let has_next = unsafe { FindNextFileW(handle, &mut data) };
        if has_next == 0 {
            break;
        }
    }

    // SAFETY: `handle` is a valid open find handle owned by this function.
    unsafe {
        FindClose(handle);
    }

    (file_cnt, folder_cnt, byte_sum)
}

fn normalize_win_dos_path(raw: &str) -> Option<(u8, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains('/') {
        trimmed.replace('/', "\\")
    } else {
        trimmed.to_owned()
    };

    let is_verbatim = normalized.starts_with(r"\\?\");
    let dos_str = if let Some(rest) = normalized
        .strip_prefix(r"\\?\")
        .or_else(|| normalized.strip_prefix(r"\\.\"))
    {
        let rb = rest.as_bytes();
        if rb.len() >= 2
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && (rb.len() == 2 || rb[2] == b'\\')
        {
            rest
        } else {
            return None;
        }
    } else {
        normalized.as_str()
    };

    let bytes = dos_str.as_bytes();
    if bytes.len() < 2
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes.len() > 2 && bytes[2] != b'\\')
    {
        return None;
    }

    let drive = bytes[0].to_ascii_lowercase();
    let tail = if dos_str.len() > 2 { &dos_str[2..] } else { "" };
    let mut segments = Vec::new();
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            let cleaned = if is_verbatim {
                seg
            } else {
                seg.trim_end_matches(['.', ' '])
            };
            if cleaned.is_empty() {
                continue;
            }
            segments.push(cleaned.to_ascii_lowercase());
        }
    }
    Some((drive, segments))
}

pub(crate) fn is_critical_windows_path_with_env(
    path: &Path,
    system_root: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
    program_data: Option<&str>,
) -> bool {
    let raw = path.to_string_lossy();
    let Some((drive, segments)) = normalize_win_dos_path(&raw) else {
        return false;
    };

    // Protect any drive root (e.g., C:\, D:, \\?\E:\, C:\Windows\..)
    if segments.is_empty() {
        return true;
    }

    // Protect standard critical Windows roots & subtrees across any drive letter
    if matches!(
        segments[0].as_str(),
        "windows" | "program files" | "program files (x86)" | "programdata"
    ) {
        return true;
    }

    // Protect Users root only (do NOT block C:\Users\<user>\... personal/temp dirs)
    if segments.len() == 1 && segments[0] == "users" {
        return true;
    }

    // Protect custom/live OS environment locations (exact + subtree on segment boundaries)
    for env_raw in [system_root, program_files, program_files_x86, program_data]
        .into_iter()
        .flatten()
    {
        if let Some((env_drive, env_segs)) = normalize_win_dos_path(env_raw) {
            if !env_segs.is_empty()
                && drive == env_drive
                && segments.len() >= env_segs.len()
                && segments[..env_segs.len()] == env_segs[..]
            {
                return true;
            }
        }
    }

    false
}

pub fn is_critical_windows_path(path: &Path) -> bool {
    let sys_root = std::env::var("SystemRoot").ok();
    let prog_files = std::env::var("ProgramFiles").ok();
    let prog_files_x86 = std::env::var("ProgramFiles(x86)").ok();
    let prog_data = std::env::var("ProgramData").ok();
    let check_env = |p: &Path| {
        is_critical_windows_path_with_env(
            p,
            sys_root.as_deref(),
            prog_files.as_deref(),
            prog_files_x86.as_deref(),
            prog_data.as_deref(),
        )
    };

    if check_env(path) {
        return true;
    }

    let raw = path.to_string_lossy();
    let Some((drive, segments)) = normalize_win_dos_path(&raw) else {
        return false;
    };

    if let Ok(canon) = std::fs::canonicalize(path) {
        return check_env(&canon);
    }

    let drive_char = (drive as char).to_ascii_uppercase();
    for prefix_len in (1..=segments.len()).rev() {
        let mut candidate = PathBuf::from(format!("{drive_char}:\\"));
        for seg in &segments[..prefix_len] {
            candidate.push(seg);
        }
        if let Ok(mut canon) = std::fs::canonicalize(&candidate) {
            for seg in &segments[prefix_len..] {
                canon.push(seg);
            }
            return check_env(&canon);
        }
    }

    false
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

// Keep CloseHandle imported without unused warning if needed later
#[allow(dead_code)]
fn _unused_close(h: HANDLE) {
    // SAFETY: Caller must pass a valid `HANDLE` owned by this helper.
    unsafe {
        let _ = CloseHandle(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    struct TempDirFixture {
        path: PathBuf,
    }

    impl TempDirFixture {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let mut p = std::env::temp_dir();
            p.push(format!(
                "rts_scanner_test_{}_{}_{}",
                tag,
                std::process::id(),
                id
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("create temp fixture dir");
            Self { path: p }
        }

        fn write_file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).expect("create parent");
            }
            std::fs::write(&full, bytes).expect("write fixture file");
            full
        }
    }

    impl Drop for TempDirFixture {
        fn drop(&mut self) {
            if std::fs::remove_dir_all(&self.path).is_err() {
                let _ = std::fs::remove_dir_all(to_win32_long_path(&self.path));
            }
        }
    }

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

    #[test]
    fn is_critical_windows_path_matrix() {
        let crit = |p: &str| {
            is_critical_windows_path_with_env(
                Path::new(p),
                Some(r"C:\Windows"),
                Some(r"C:\Program Files"),
                Some(r"C:\Program Files (x86)"),
                Some(r"C:\ProgramData"),
            )
        };

        // Drive roots & normalization
        for root in [
            r"C:\",
            r"D:\",
            "D:",
            "d:/",
            r"\\?\C:\",
            r"\\.\E:\",
            r"C:\Windows\..",
        ] {
            assert!(crit(root), "expected critical drive root: {root}");
        }
        for invalid in ["", ":", "windows", "C:relative", r"\\server\share\Windows"] {
            assert!(
                !crit(invalid),
                "expected non-critical invalid/UNC: {invalid}"
            );
        }

        // Subtrees & drive-agnostic
        for p in [
            r"D:\Windows",
            r"D:\Windows\System32\cmd.exe",
            r"E:/Program Files/App/x.dll",
            r"C:\Program Files (x86)\Vendor\lib.dll",
            r"F:\ProgramData\Package Cache\data.cab",
            r"\\?\D:\Windows\explorer.exe",
        ] {
            assert!(crit(p), "expected critical subtree: {p}");
        }

        // Segment boundary protection (no false positives)
        for p in [
            r"C:\Windows.old",
            r"C:\Windows.old\Users",
            r"C:\Windows2\foo.txt",
            r"C:\Program Files2\app.exe",
            r"C:\Program Files (x86) Backup\app.exe",
            r"C:\ProgramDataBackup\cache.bin",
            r"C:\Users_backup\file.txt",
        ] {
            assert!(!crit(p), "false positive on segment boundary: {p}");
        }

        // Users root vs user subdir
        for p in [r"C:\Users", r"D:\Users\", "c:/users"] {
            assert!(crit(p), "expected critical Users root: {p}");
        }
        for p in [
            r"C:\Users\Alice",
            r"C:\Users\Alice\Downloads\big.iso",
            r"D:\Users\Bob\AppData\Local\Temp\scratch.txt",
        ] {
            assert!(!crit(p), "expected non-critical user subpath: {p}");
        }

        // Traversal resolution
        assert!(crit(r"C:\Temp\..\Windows\System32"));
        assert!(!crit(r"C:\Windows\..\Temp\scratch.txt"));

        // Custom env locations (e.g. D:\WinNT)
        assert!(is_critical_windows_path_with_env(
            Path::new(r"D:\WinNT\System32"),
            Some(r"D:\WinNT"),
            Some(r"D:\Apps"),
            None,
            None,
        ));
        assert!(!is_critical_windows_path_with_env(
            Path::new(r"D:\WinNTBackup\old"),
            Some(r"D:\WinNT"),
            Some(r"D:\Apps"),
            None,
            None,
        ));

        // Win32 trailing dots & spaces on non-\\?\ DOS paths
        assert!(crit(r"C:\Windows."));
        assert!(crit(r"C:\Windows.\System32"));
        assert!(crit(r"D:\Windows . \System32."));
        assert!(!crit(r"C:\Windows.old."));
    }

    #[test]
    fn is_critical_windows_path_resolves_short_8_3_and_trailing_dot_aliases() {
        assert!(is_critical_windows_path(Path::new(r"C:\Windows.")));
        assert!(is_critical_windows_path(Path::new(r"C:\Windows.\System32")));

        if Path::new(r"C:\PROGRA~1").exists() {
            assert!(is_critical_windows_path(Path::new(r"C:\PROGRA~1")));
            assert!(is_critical_windows_path(Path::new(
                r"C:\PROGRA~1\Common Files"
            )));
            assert!(is_critical_windows_path(Path::new(
                r"C:\PROGRA~1\NonExistentSubdir"
            )));
        }
        if Path::new(r"C:\PROGRA~2").exists() {
            assert!(is_critical_windows_path(Path::new(r"C:\PROGRA~2")));
        }

        let temp_dir = std::env::temp_dir();
        assert!(!is_critical_windows_path(&temp_dir));
        assert!(!is_critical_windows_path(
            &temp_dir.join("NonExistentChild")
        ));
    }

    #[test]
    fn extract_lowercase_ext_matches_path_extension_semantics() {
        assert_eq!(extract_lowercase_ext(".gitignore"), "");
        assert_eq!(extract_lowercase_ext("noext"), "");
        assert_eq!(extract_lowercase_ext("foo."), ".");
        assert_eq!(extract_lowercase_ext("ARCHIVE.ZIP"), ".zip");
        assert_eq!(extract_lowercase_ext(".foo.TAR.GZ"), ".gz");
    }

    #[test]
    fn spawn_scan_parallel_tree_consistency_and_cancellation() {
        let fx = TempDirFixture::new("scan");
        fx.write_file("a.bin", &[1u8; 100]);
        fx.write_file("d1/b.txt", &[2u8; 250]);
        fx.write_file("d1/sub/c.ZIP", &[3u8; 400]);
        fx.write_file("d2/d.log", &[4u8; 50]);
        fx.write_file("d3/nested/deep/e.dat", &[5u8; 200]);

        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let repainted = Arc::new(AtomicBool::new(false));
        let rp = Arc::clone(&repainted);
        spawn_scan(
            fx.path.to_string_lossy().into_owned(),
            tx,
            cancel,
            Some(Arc::new(move || rp.store(true, Ordering::Relaxed))),
        );

        let mut completed: Option<StorageTree> = None;
        while let Ok(ev) = rx.recv_timeout(Duration::from_secs(10)) {
            match ev {
                ScanEvent::Completed(tree) => {
                    completed = Some(tree);
                    break;
                }
                ScanEvent::Error(e) => panic!("unexpected scan error: {e}"),
                ScanEvent::Cancelled => panic!("unexpected cancellation"),
                ScanEvent::Progress(_) => {}
            }
        }

        let tree = completed.expect("expected ScanEvent::Completed");
        for _ in 0..100 {
            if repainted.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(repainted.load(Ordering::Relaxed));
        assert_eq!(tree.nodes[0].size, 1000);
        assert_eq!(tree.nodes[0].files, 5);
        assert_eq!(tree.nodes[0].folders, 6);

        // Verify id == index and bidirectional parent/children links across worker arenas
        for (idx, node) in tree.nodes.iter().enumerate() {
            assert_eq!(node.id, idx);
            if idx == 0 {
                assert_eq!(node.parent, None);
            } else {
                let pid = node.parent.expect("non-root node has parent");
                assert!(tree.nodes[pid].children.contains(&idx));
            }
            for &cid in &node.children {
                assert_eq!(tree.nodes[cid].parent, Some(idx));
            }
        }

        // Pre-cancelled scan must emit ScanEvent::Cancelled promptly
        let (tx_c, rx_c) = mpsc::channel();
        let cancel_now = Arc::new(AtomicBool::new(true));
        spawn_scan(
            fx.path.to_string_lossy().into_owned(),
            tx_c,
            cancel_now,
            None,
        );
        let mut saw_cancelled = false;
        while let Ok(ev) = rx_c.recv_timeout(Duration::from_secs(5)) {
            if matches!(ev, ScanEvent::Cancelled) {
                saw_cancelled = true;
                break;
            }
        }
        assert!(saw_cancelled, "expected ScanEvent::Cancelled");
    }

    #[test]
    fn spawn_scan_rejects_file_as_root_and_scans_beyond_max_path() {
        // 1. Passing a regular file path must emit ScanEvent::Error, not Completed(0)
        let fx = TempDirFixture::new("file_root_and_long");
        let regular_file = fx.write_file("single_file.txt", b"hello");

        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let repainted = Arc::new(AtomicBool::new(false));
        let rp = Arc::clone(&repainted);
        spawn_scan(
            regular_file.to_string_lossy().into_owned(),
            tx,
            cancel,
            Some(Arc::new(move || rp.store(true, Ordering::Relaxed))),
        );
        let ev = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("expected ScanEvent::Error for file root");
        match ev {
            ScanEvent::Error(msg) => {
                assert!(
                    msg.contains("not a directory"),
                    "expected 'not a directory' error, got: {msg}"
                );
            }
            _ => panic!("expected ScanEvent::Error, got unexpected event (is_dir=false)"),
        }
        for _ in 0..100 {
            if repainted.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(repainted.load(Ordering::Relaxed));

        // 2. Deep >300-char nested directory scanned from normal non-\\?\ DOS root path
        let deep_root = fx.path.join("long_root");
        std::fs::create_dir_all(&deep_root).expect("create deep_root");

        let mut deep_dir = deep_root.clone();
        while deep_dir.to_string_lossy().len() < 310 {
            deep_dir.push("segment_abcdefghij_1234567890");
        }
        let long_deep_dir = to_win32_long_path(&deep_dir);
        std::fs::create_dir_all(&long_deep_dir).expect("create >310 char nested dirs via \\\\?\\");
        let deep_file = long_deep_dir.join("payload.bin");
        let payload = b"0123456789abcdef";
        std::fs::write(&deep_file, payload).expect("write deep payload file");

        let root_str = deep_root.to_string_lossy().into_owned();
        assert!(!root_str.starts_with(r"\\?\"));

        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        spawn_scan(root_str.clone(), tx, cancel, None);

        let mut completed: Option<StorageTree> = None;
        while let Ok(ev) = rx.recv_timeout(Duration::from_secs(10)) {
            match ev {
                ScanEvent::Completed(tree) => {
                    completed = Some(tree);
                    break;
                }
                ScanEvent::Error(e) => panic!("unexpected scan error on deep tree: {e}"),
                ScanEvent::Cancelled => panic!("unexpected cancellation"),
                ScanEvent::Progress(_) => {}
            }
        }
        let tree = completed.expect("expected ScanEvent::Completed for deep tree");
        assert_eq!(
            tree.nodes[0].files, 1,
            "expected 1 deep file beyond MAX_PATH"
        );
        assert_eq!(
            tree.nodes[0].size,
            payload.len() as u64,
            "expected exact byte size"
        );
        let file_node_id = tree.top_files[0];
        let full_path_str = tree.full_path(file_node_id).to_string_lossy().into_owned();
        assert!(
            !full_path_str.starts_with(r"\\?\"),
            "full_path should preserve clean non-\\\\?\\ format: {full_path_str}"
        );
        assert!(
            full_path_str.len() > 300,
            "expected >300-char full_path, got len={}: {full_path_str}",
            full_path_str.len()
        );
        assert!(full_path_str.ends_with("payload.bin"));
    }

    #[test]
    fn spawn_scan_handles_deep_relative_root_beyond_max_path() {
        let fx = TempDirFixture::new("rel_deep");
        let mut deep_cwd = fx.path.clone();
        while deep_cwd.to_string_lossy().len() < 220 {
            deep_cwd.push("cwd_seg_12345678");
        }
        let cur_len = deep_cwd.to_string_lossy().len();
        if cur_len < 244 {
            let pad = (244 - cur_len).saturating_sub(1).max(4);
            deep_cwd.push("d".repeat(pad));
        }
        assert!(
            (240..=255).contains(&deep_cwd.to_string_lossy().len()),
            "expected deep_cwd in 240..=255 chars, got {}",
            deep_cwd.to_string_lossy().len()
        );
        let long_cwd = to_win32_long_path(&deep_cwd);
        std::fs::create_dir_all(&long_cwd).expect("create deep cwd base");

        let rel_sub = "sub_1234567890_1234567890_1234567890";
        let rel_dir = deep_cwd.join(rel_sub);
        let long_rel_dir = to_win32_long_path(&rel_dir);
        assert!(
            rel_dir.to_string_lossy().len() > 265,
            "combined path must exceed MAX_PATH: {}",
            rel_dir.to_string_lossy().len()
        );
        std::fs::create_dir_all(long_rel_dir.join("nested")).expect("create deep rel subdirs");
        std::fs::write(long_rel_dir.join("deep_rel.txt"), b"123456").expect("write deep_rel.txt");
        std::fs::write(long_rel_dir.join("nested").join("leaf.bin"), b"abcd")
            .expect("write leaf.bin");

        // 1. Direct helper checks (race-free with injected cwd)
        let dir_meta = resolve_scan_root_metadata(Path::new(rel_sub), Some(&deep_cwd))
            .expect("metadata for deep relative directory");
        assert!(dir_meta.is_dir());

        let rel_file = format!("{rel_sub}\\deep_rel.txt");
        let file_meta = resolve_scan_root_metadata(Path::new(&rel_file), Some(&deep_cwd))
            .expect("metadata for deep relative file");
        assert!(!file_meta.is_dir());

        assert!(
            resolve_scan_root_metadata(Path::new("nonexistent_relative_dir"), Some(&deep_cwd))
                .is_err()
        );

        let cwd_wide_len = deep_cwd.as_os_str().encode_wide().count();
        let mut pattern_wide = Vec::new();
        populate_find_pattern(
            Path::new(rel_sub),
            Some(&deep_cwd),
            cwd_wide_len,
            &mut pattern_wide,
        );
        let pat_str = wide_slice_to_string(&pattern_wide);
        assert!(
            pat_str.starts_with(r"\\?\") && pat_str.ends_with(r"\*"),
            "expected \\\\?\\...\\* pattern, got: {pat_str}"
        );

        // 2. Full coordinator + worker pipeline with injected cwd (race-free)
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        spawn_scan_impl(rel_sub.to_owned(), Some(deep_cwd.clone()), tx, cancel, None);
        let mut completed: Option<StorageTree> = None;
        while let Ok(ev) = rx.recv_timeout(Duration::from_secs(10)) {
            match ev {
                ScanEvent::Completed(tree) => {
                    completed = Some(tree);
                    break;
                }
                ScanEvent::Error(e) => panic!("unexpected error on deep relative root: {e}"),
                ScanEvent::Cancelled => panic!("unexpected cancellation"),
                ScanEvent::Progress(_) => {}
            }
        }
        let tree = completed.expect("expected ScanEvent::Completed for deep relative root");
        assert_eq!(tree.nodes[0].files, 2);
        assert_eq!(tree.nodes[0].folders, 1);
        assert_eq!(tree.nodes[0].size, 10);
        let top_file_path = tree
            .full_path(tree.top_files[0])
            .to_string_lossy()
            .into_owned();
        assert!(
            !top_file_path.starts_with(r"\\?\") && top_file_path.starts_with(rel_sub),
            "full_path should remain clean relative path: {top_file_path}"
        );

        // 3. End-to-end spawn_scan with real process CWD (serialized & restored via RAII guard)
        if deep_cwd.to_string_lossy().len() <= 255 {
            static CWD_LOCK: Mutex<()> = Mutex::new(());
            struct CwdGuard(PathBuf);
            impl Drop for CwdGuard {
                fn drop(&mut self) {
                    let _ = std::env::set_current_dir(&self.0);
                }
            }

            let _lock = CWD_LOCK.lock().expect("lock cwd");
            let orig_cwd = std::env::current_dir().expect("read current_dir");
            let _guard = CwdGuard(orig_cwd);
            if std::env::set_current_dir(&deep_cwd).is_ok() {
                let (tx, rx) = mpsc::channel();
                let cancel = Arc::new(AtomicBool::new(false));
                spawn_scan(rel_sub.to_owned(), tx, cancel, None);
                let mut completed_live: Option<StorageTree> = None;
                while let Ok(ev) = rx.recv_timeout(Duration::from_secs(10)) {
                    match ev {
                        ScanEvent::Completed(tree) => {
                            completed_live = Some(tree);
                            break;
                        }
                        ScanEvent::Error(e) => panic!("unexpected live deep rel scan error: {e}"),
                        ScanEvent::Cancelled => panic!("unexpected cancellation"),
                        ScanEvent::Progress(_) => {}
                    }
                }
                let live_tree = completed_live.expect("expected Completed for live deep cwd scan");
                assert_eq!(live_tree.nodes[0].files, 2);
                assert_eq!(live_tree.nodes[0].folders, 1);
                assert_eq!(live_tree.nodes[0].size, 10);
            }
        }
    }

    #[test]
    fn spawn_enumerate_drives_and_delete_emit_worker_events() {
        let (tx, rx) = mpsc::channel();
        let repainted = Arc::new(AtomicBool::new(false));
        let rp = Arc::clone(&repainted);
        spawn_enumerate_drives(
            tx,
            Some(Arc::new(move || rp.store(true, Ordering::Relaxed))),
        );
        let ev = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("DrivesLoaded event");
        match ev {
            StorageWorkerEvent::DrivesLoaded(drives) => {
                assert!(!drives.is_empty(), "expected at least one Windows drive");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        for _ in 0..100 {
            if repainted.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(repainted.load(Ordering::Relaxed));

        // Permanent delete of temp file & temp dir, plus error on missing path
        let fx = TempDirFixture::new("async_del");
        let file_p = fx.write_file("victim.txt", b"bye");
        let sub_dir = fx.path.join("subdir");
        std::fs::create_dir_all(&sub_dir).unwrap();
        fx.write_file("subdir/inner.bin", b"1234");

        let (tx, rx) = mpsc::channel();
        let rp_del = Arc::new(AtomicBool::new(false));
        let rp_clone = Arc::clone(&rp_del);
        spawn_delete_or_recycle(
            file_p.clone(),
            false,
            true,
            42,
            7,
            tx.clone(),
            Some(Arc::new(move || rp_clone.store(true, Ordering::Relaxed))),
        );
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("file delete")
        {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 42);
                assert_eq!(node_id, 7);
                assert!(permanent);
                assert!(result.is_ok(), "expected Ok, got {result:?}");
                assert!(!file_p.exists());
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(rp_del.load(Ordering::Relaxed));

        spawn_delete_or_recycle(sub_dir.clone(), true, true, 43, 8, tx.clone(), None);
        match rx.recv_timeout(Duration::from_secs(5)).expect("dir delete") {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 43);
                assert_eq!(node_id, 8);
                assert!(permanent);
                assert!(result.is_ok(), "expected Ok, got {result:?}");
                assert!(!sub_dir.exists());
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let missing = fx.path.join("does_not_exist.bin");
        spawn_delete_or_recycle(missing.clone(), false, true, 44, 9, tx.clone(), None);
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("missing err")
        {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 44);
                assert_eq!(node_id, 9);
                assert!(permanent);
                assert!(result.is_err());
            }
            other => panic!("unexpected event: {other:?}"),
        }

        spawn_delete_or_recycle(missing, false, false, 45, 10, tx, None);
        match rx
            .recv_timeout(Duration::from_secs(5))
            .expect("missing recycle err")
        {
            StorageWorkerEvent::DeleteCompleted {
                tree_gen,
                node_id,
                permanent,
                result,
            } => {
                assert_eq!(tree_gen, 45);
                assert_eq!(node_id, 10);
                assert!(!permanent);
                assert!(result.is_err());
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
