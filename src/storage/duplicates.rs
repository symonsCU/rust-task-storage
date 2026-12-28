use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
};

use super::model::{
    DupEvent, DupFile, DupOptions, DupProgress, DuplicateGroup, StorageTree, StorageWorkerEvent,
};
use super::scanner;

const PARTIAL_WINDOW: usize = 4096;
const FULL_HASH_BUF: usize = 64 * 1024;

#[derive(Clone)]
struct DupCandidate {
    node_id: usize,
    path: PathBuf,
    size: u64,
    modified_unix_secs: i64,
}

fn file_identity_and_live_size(path: &Path) -> Option<((u32, u32, u32), u64)> {
    let file = std::fs::File::open(path).ok()?;
    let live_len = file.metadata().ok()?.len();
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct where all-zeroes is a valid initial state.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is an open `File` handle and `&mut info` is valid for writing.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return None;
    }
    Some((
        (
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ),
        live_len,
    ))
}

fn partial_fingerprint(path: &Path, size: u64) -> Result<[u8; 32], std::io::Error> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = [0u8; PARTIAL_WINDOW];
    let head_read = file.read(&mut buf)?;
    hasher.update(&buf[..head_read]);

    if size > PARTIAL_WINDOW as u64 {
        let tail_off = size.saturating_sub(PARTIAL_WINDOW as u64);
        file.seek(SeekFrom::Start(tail_off))?;
        let tail_read = file.read(&mut buf)?;
        hasher.update(&buf[..tail_read]);
    }

    Ok(*hasher.finalize().as_bytes())
}

fn full_blake3_hash(
    path: &Path,
    cancel: &AtomicBool,
    bytes_hashed: &AtomicU64,
) -> Result<[u8; 32], String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; FULL_HASH_BUF];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        bytes_hashed.fetch_add(n as u64, Ordering::Relaxed);
    }
    Ok(*hasher.finalize().as_bytes())
}

pub fn find_duplicates(
    tree: &StorageTree,
    opts: DupOptions,
    cancel: &AtomicBool,
    progress_tx: Option<&Sender<DupEvent>>,
) -> Result<Vec<DuplicateGroup>, String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }

    // Stage 0: Bucket by exact scanned byte size.
    let mut size_buckets: HashMap<u64, Vec<DupCandidate>> = HashMap::new();
    for (id, node) in tree.nodes.iter().enumerate() {
        if node.is_removed() || node.is_dir() || node.size < opts.min_bytes {
            continue;
        }
        let path = tree.full_path(id);
        if !opts.include_system && scanner::is_critical_windows_path(&path) {
            continue;
        }
        size_buckets
            .entry(node.size)
            .or_default()
            .push(DupCandidate {
                node_id: id,
                path,
                size: node.size,
                modified_unix_secs: node.modified_unix_secs,
            });
    }

    // Stage 1: Collapse NTFS hardlinks sharing physical file index & verify live file sizes.
    let mut partial_candidates: Vec<DupCandidate> = Vec::new();
    for (expected_size, bucket) in size_buckets {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        if bucket.len() < 2 {
            continue;
        }
        let mut seen_ids = HashSet::with_capacity(bucket.len());
        let mut physical = Vec::with_capacity(bucket.len());
        for cand in bucket {
            if let Some((fid, live_len)) = file_identity_and_live_size(&cand.path) {
                if live_len == expected_size && seen_ids.insert(fid) {
                    physical.push(cand);
                }
            }
        }
        if physical.len() >= 2 {
            partial_candidates.extend(physical);
        }
    }

    // Stage 2: 4 KB head+tail partial fingerprint.
    let mut partial_buckets: HashMap<(u64, [u8; 32]), Vec<DupCandidate>> = HashMap::new();
    for cand in partial_candidates {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        if let Ok(fp) = partial_fingerprint(&cand.path, cand.size) {
            partial_buckets
                .entry((cand.size, fp))
                .or_default()
                .push(cand);
        }
    }

    let mut full_candidates: Vec<DupCandidate> = Vec::new();
    for (_, bucket) in partial_buckets {
        if bucket.len() >= 2 {
            full_candidates.extend(bucket);
        }
    }

    if full_candidates.is_empty() {
        return Ok(Vec::new());
    }

    // Stage 3: Parallel full-file streaming BLAKE3 hash.
    let total_candidates = full_candidates.len();
    let next_idx = Arc::new(AtomicUsize::new(0));
    let hashed_files = Arc::new(AtomicUsize::new(0));
    let bytes_hashed = Arc::new(AtomicU64::new(0));
    type DupDigestMap = HashMap<(u64, [u8; 32]), Vec<DupFile>>;
    let results: Arc<Mutex<DupDigestMap>> = Arc::new(Mutex::new(HashMap::new()));
    let candidates_arc = Arc::new(full_candidates);

    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 8))
        .unwrap_or(4)
        .min(total_candidates);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let candidates = Arc::clone(&candidates_arc);
            let next_idx = Arc::clone(&next_idx);
            let hashed_files = Arc::clone(&hashed_files);
            let bytes_hashed = Arc::clone(&bytes_hashed);
            let results = Arc::clone(&results);
            scope.spawn(move || loop {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                let Some(cand) = candidates.get(idx) else {
                    return;
                };
                if let Ok(digest) = full_blake3_hash(&cand.path, cancel, &bytes_hashed) {
                    if let Ok(mut map) = results.lock() {
                        map.entry((cand.size, digest)).or_default().push(DupFile {
                            node_id: cand.node_id,
                            path: cand.path.clone(),
                            modified_unix_secs: cand.modified_unix_secs,
                        });
                    }
                }
                hashed_files.fetch_add(1, Ordering::Relaxed);
            });
        }

        if let Some(tx) = progress_tx {
            let mut last = Instant::now();
            while hashed_files.load(Ordering::Relaxed) < total_candidates {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                if last.elapsed() >= Duration::from_millis(120) {
                    let _ = tx.send(DupEvent::Progress(DupProgress {
                        hashed_files: hashed_files.load(Ordering::Relaxed),
                        total_candidates,
                        bytes_hashed: bytes_hashed.load(Ordering::Relaxed),
                    }));
                    last = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    });

    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }

    let map = results
        .lock()
        .map_err(|_| "Duplicate result lock poisoned".to_string())?;
    let mut groups: Vec<DuplicateGroup> = map
        .iter()
        .filter(|(_, files)| files.len() >= 2)
        .map(|((size, digest), files)| {
            let mut sorted = files.clone();
            sorted.sort_by(|a, b| {
                b.modified_unix_secs
                    .cmp(&a.modified_unix_secs)
                    .then_with(|| a.path.cmp(&b.path))
            });
            DuplicateGroup {
                hash_hex: blake3::Hash::from_bytes(*digest).to_hex().to_string(),
                file_size: *size,
                files: sorted,
            }
        })
        .collect();

    groups.sort_by_key(|g| std::cmp::Reverse(g.wasted_bytes()));
    Ok(groups)
}

pub fn spawn_find_duplicates(
    tree: StorageTree,
    opts: DupOptions,
    tx: Sender<DupEvent>,
    cancel: Arc<AtomicBool>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("storage-dup-scan".into())
        .spawn(move || {
            let res = find_duplicates(&tree, opts, &cancel, Some(&tx));
            match res {
                Ok(groups) => {
                    let _ = tx.send(DupEvent::Completed(groups));
                }
                Err(e) if e == "Cancelled" => {
                    let _ = tx.send(DupEvent::Cancelled);
                }
                Err(e) => {
                    let _ = tx.send(DupEvent::Error(e));
                }
            }
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}

pub fn spawn_recycle_batch(
    group_hash: String,
    items: Vec<(usize, PathBuf)>,
    tree_gen: u64,
    tx: Sender<StorageWorkerEvent>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("storage-dup-recycle".into())
        .spawn(move || {
            let mut recycled_node_ids = Vec::new();
            let mut failed_path = None;
            for (nid, path) in items {
                match scanner::move_to_recycle_bin(&path) {
                    Ok(()) => recycled_node_ids.push(nid),
                    Err(err) => {
                        if failed_path.is_none() {
                            failed_path = Some((path, err));
                        }
                    }
                }
            }
            let _ = tx.send(StorageWorkerEvent::DupRecycleCompleted {
                tree_gen,
                group_hash,
                recycled_node_ids,
                failed_path,
            });
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rts_dup_{label}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn scan_sync(path: &Path) -> StorageTree {
        let (tx, rx) = std::sync::mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        scanner::spawn_scan(path.to_string_lossy().into_owned(), tx, cancel, None);
        loop {
            match rx
                .recv_timeout(Duration::from_secs(10))
                .expect("scan event")
            {
                crate::storage::model::ScanEvent::Completed(t) => return t,
                crate::storage::model::ScanEvent::Progress(_) => continue,
                crate::storage::model::ScanEvent::Error(e) => panic!("scan error: {e}"),
                crate::storage::model::ScanEvent::Cancelled => panic!("scan cancelled"),
            }
        }
    }

    #[test]
    fn duplicates_pipeline_handles_head_tail_collisions_and_true_copies() {
        let root = make_temp_dir("pipeline");
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).unwrap();

        let mut base = vec![0x11u8; 65_536];
        base[32_000] = 0xAA;

        let mut mid_diff = base.clone();
        mid_diff[32_000] = 0xBB;

        let other = vec![0x99u8; 65_536];

        std::fs::write(root.join("dup_a.bin"), &base).unwrap();
        std::fs::write(sub.join("dup_b.bin"), &base).unwrap();
        std::fs::write(root.join("mid_diff.bin"), &mid_diff).unwrap();
        std::fs::write(root.join("other.bin"), &other).unwrap();

        let tree = scan_sync(&root);
        let cancel = AtomicBool::new(false);
        let groups = find_duplicates(
            &tree,
            DupOptions {
                min_bytes: 1024,
                include_system: true,
            },
            &cancel,
            None,
        )
        .expect("find_duplicates ok");

        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].file_size, 65_536);
        assert_eq!(groups[0].files.len(), 2);
        assert_eq!(groups[0].wasted_bytes(), 65_536);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicates_collapses_ntfs_hardlinks_to_single_physical_file() {
        let root = make_temp_dir("hardlink");
        let orig = root.join("orig.bin");
        let link = root.join("link.bin");
        let mut f = std::fs::File::create(&orig).unwrap();
        f.write_all(&vec![0x5Au8; 16_384]).unwrap();
        drop(f);
        std::fs::hard_link(&orig, &link).unwrap();

        let tree1 = scan_sync(&root);
        let cancel = AtomicBool::new(false);
        let g1 = find_duplicates(
            &tree1,
            DupOptions {
                min_bytes: 1024,
                include_system: true,
            },
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(g1.len(), 0);

        std::fs::write(root.join("copy.bin"), vec![0x5Au8; 16_384]).unwrap();
        let tree2 = scan_sync(&root);
        let g2 = find_duplicates(
            &tree2,
            DupOptions {
                min_bytes: 1024,
                include_system: true,
            },
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(g2.len(), 1);
        assert_eq!(g2[0].files.len(), 2);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicates_respects_cancel_flag() {
        let root = make_temp_dir("cancel");
        std::fs::write(root.join("a.bin"), vec![1u8; 8192]).unwrap();
        std::fs::write(root.join("b.bin"), vec![1u8; 8192]).unwrap();
        let tree = scan_sync(&root);

        let cancel = AtomicBool::new(true);
        let res = find_duplicates(
            &tree,
            DupOptions {
                min_bytes: 1024,
                include_system: true,
            },
            &cancel,
            None,
        );
        assert_eq!(res.unwrap_err(), "Cancelled");
        let _ = std::fs::remove_dir_all(&root);
    }
}
