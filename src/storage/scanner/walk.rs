use std::collections::VecDeque;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
    WIN32_FIND_DATAW,
};

use crate::platform::win_util::filetime_to_u64;

use super::super::model::{
    ScanEvent, ScanProgress, ScanSource, StorageNode, StorageTree, NONE_NODE,
};

const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;

fn filetime_to_unix_secs(ft: FILETIME) -> i64 {
    let ticks = filetime_to_u64(ft);
    (ticks / 10_000_000) as i64 - WINDOWS_TO_UNIX_EPOCH_SECS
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
    name_arena: String,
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

            if let Ok(tree) =
                crate::storage::mft::try_scan_ntfs_mft(&display_root, &cancel, &tx, started)
            {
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
            let total_name_bytes: usize = display_root.len()
                + worker_results
                    .iter()
                    .flatten()
                    .map(|r| r.name_arena.len())
                    .sum::<usize>();
            let mut raw_nodes = Vec::with_capacity(1 + total_children);
            let mut name_arena = String::with_capacity(total_name_bytes);
            let mut root_name_len = display_root.len().min(u16::MAX as usize);
            while !display_root.is_char_boundary(root_name_len) {
                root_name_len -= 1;
            }
            name_arena.push_str(&display_root[..root_name_len]);
            raw_nodes.push(StorageNode::new(
                NONE_NODE,
                0,
                root_name_len as u16,
                true,
                0,
                0,
            ));

            let mut offsets = vec![0usize; workers];
            let mut cur_offset = 1usize;
            for (w, res_opt) in worker_results.iter().enumerate() {
                offsets[w] = cur_offset;
                if let Some(res) = res_opt {
                    cur_offset += res.nodes.len();
                }
            }

            for res_opt in worker_results {
                let Some(res) = res_opt else { continue };
                let name_base = name_arena.len() as u32;
                name_arena.push_str(&res.name_arena);
                for (mut node, parent_ref) in res.nodes.into_iter().zip(res.parents) {
                    let parent_id = if parent_ref.worker == ROOT_REF.worker {
                        0usize
                    } else {
                        offsets[parent_ref.worker as usize] + parent_ref.local_idx as usize
                    };
                    node.name_off = node.name_off.saturating_add(name_base);
                    node.parent = parent_id as u32;
                    raw_nodes.push(node);
                }
            }

            for id in 1..raw_nodes.len() {
                let parent_id = raw_nodes[id].parent as usize;
                let first = raw_nodes[parent_id].first_child;
                raw_nodes[id].next_sibling = first;
                raw_nodes[parent_id].first_child = id as u32;
            }

            let mut tree = StorageTree {
                root_path: display_root,
                nodes: raw_nodes,
                name_arena,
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
    let mut local_name_arena = String::new();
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
            &mut local_name_arena,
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
        name_arena: local_name_arena,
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
    local_name_arena: &mut String,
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
            let name_off = local_name_arena.len() as u32;
            let mut end = 0usize;
            while end < c.len() && c[end] != 0 {
                end += 1;
            }
            for ch in std::char::decode_utf16(c[..end].iter().copied()) {
                local_name_arena.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
            }
            let name_len = (local_name_arena.len() as u32 - name_off).min(u16::MAX as u32) as u16;
            let name_slice =
                &local_name_arena[name_off as usize..name_off as usize + name_len as usize];
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let modified = filetime_to_unix_secs(data.ftLastWriteTime);
            let local_idx = local_nodes.len() as u32;

            if is_dir {
                folder_cnt += 1;
                let sub_path = dir_path.join(name_slice);
                local_nodes.push(StorageNode::new(
                    NONE_NODE, name_off, name_len, true, 0, modified,
                ));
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
                local_nodes.push(StorageNode::new(
                    NONE_NODE, name_off, name_len, false, size, modified,
                ));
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

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::platform::win_util::wide_slice_to_string;
    use std::sync::mpsc;

    pub struct TempDirFixture {
        pub path: PathBuf,
    }

    impl TempDirFixture {
        pub fn new(tag: &str) -> Self {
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

        pub fn write_file(&self, rel: &str, bytes: &[u8]) -> PathBuf {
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
    fn ext_slice_matches_path_extension_semantics() {
        use crate::storage::model::ext_slice;
        assert_eq!(ext_slice(".gitignore"), "");
        assert_eq!(ext_slice("noext"), "");
        assert_eq!(ext_slice("foo."), ".");
        assert_eq!(ext_slice("ARCHIVE.ZIP"), ".ZIP");
        assert_eq!(ext_slice(".foo.TAR.GZ"), ".GZ");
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

        // Verify bidirectional parent/children links across worker arenas
        for (idx, node) in tree.nodes.iter().enumerate() {
            if idx == 0 {
                assert_eq!(node.parent_id(), None);
            } else {
                let pid = node.parent_id().expect("non-root node has parent");
                assert!(tree.children(pid).any(|c| c == idx));
            }
            for cid in tree.children(idx) {
                assert_eq!(tree.nodes[cid].parent_id(), Some(idx));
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
}
