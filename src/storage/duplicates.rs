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
const FULL_HASH_BUF: usize = 256 * 1024;

#[derive(Clone)]
struct DupCandidate {
    node_id: usize,
    path: PathBuf,
    size: u64,
    modified_unix_secs: i64,
}

enum IdentityFingerprint {
    Full {
        fid: (u32, u32, u32),
        digest: [u8; 32],
    },
    Partial {
        fid: (u32, u32, u32),
        fingerprint: [u8; 32],
    },
}

fn identity_and_fingerprint(path: &Path, expected_size: u64) -> Option<IdentityFingerprint> {
    let mut file = std::fs::File::open(path).ok()?;
    // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain C struct where all-zeroes is a valid initial state.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `file` is an open `File` handle and `&mut info` is valid for writing.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) } == 0 {
        return None;
    }
    let live_len = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    if live_len != expected_size {
        return None;
    }
    let fid = (
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    );

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; PARTIAL_WINDOW];
    if expected_size <= (PARTIAL_WINDOW as u64) * 2 {
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        return Some(IdentityFingerprint::Full {
            fid,
            digest: *hasher.finalize().as_bytes(),
        });
    }

    hasher.update(&expected_size.to_le_bytes());
    let head_read = file.read(&mut buf).ok()?;
    hasher.update(&buf[..head_read]);
    let tail_off = expected_size.saturating_sub(PARTIAL_WINDOW as u64);
    file.seek(SeekFrom::Start(tail_off)).ok()?;
    let tail_read = file.read(&mut buf).ok()?;
    hasher.update(&buf[..tail_read]);

    Some(IdentityFingerprint::Partial {
        fid,
        fingerprint: *hasher.finalize().as_bytes(),
    })
}

fn full_blake3_hash(
    path: &Path,
    buf: &mut [u8],
    cancel: &AtomicBool,
    bytes_hashed: &AtomicU64,
) -> Result<[u8; 32], String> {
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = blake3::Hasher::new();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let n = file
            .read(buf)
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
    let collisions = collect_size_collisions(tree, opts, cancel)?;
    hash_candidates(drop_critical(collisions, cancel)?, cancel, progress_tx)
}

/// Files that share a size with another file, copied out of the tree.
struct SizeCollisions {
    /// One bucket per size. Each file comes with its parent's node ID.
    buckets: Vec<Vec<(DupCandidate, Option<usize>)>>,
    /// Paths of those parents. `None` if system folders are included, as nothing is filtered then.
    parent_paths: Option<HashMap<usize, PathBuf>>,
}

/// The only step that reads the tree. It works in memory alone, so a caller that shares the tree
/// can release it quickly.
fn collect_size_collisions(
    tree: &StorageTree,
    opts: DupOptions,
    cancel: &AtomicBool,
) -> Result<SizeCollisions, String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }

    // Stage 0: Bucket node IDs by exact scanned byte size without resolving paths.
    let mut size_buckets: HashMap<u64, Vec<u32>> = HashMap::new();
    for (id, node) in tree.nodes.iter().enumerate() {
        if node.is_removed() || node.is_dir() || node.size < opts.min_bytes {
            continue;
        }
        size_buckets.entry(node.size).or_default().push(id as u32);
    }

    // Stage 1a: Resolve paths only for size collisions.
    let mut buckets = Vec::new();
    let mut parent_paths = (!opts.include_system).then(HashMap::new);
    for (size, ids) in size_buckets {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        if ids.len() < 2 {
            continue;
        }
        let mut bucket = Vec::with_capacity(ids.len());
        for id in ids {
            let node_id = id as usize;
            let node = &tree.nodes[node_id];
            let parent_id = node.parent_id();
            if let (Some(paths), Some(pid)) = (&mut parent_paths, parent_id) {
                paths.entry(pid).or_insert_with(|| tree.full_path(pid));
            }
            let candidate = DupCandidate {
                node_id,
                path: tree.full_path(node_id),
                size,
                modified_unix_secs: node.modified_unix_secs,
            };
            bucket.push((candidate, parent_id));
        }
        buckets.push(bucket);
    }
    Ok(SizeCollisions {
        buckets,
        parent_paths,
    })
}

/// Stage 1b: Removes files in critical Windows folders (memoizing parent dir criticality), then
/// sizes left with a single file. The criticality check resolves paths on disk.
fn drop_critical(
    collisions: SizeCollisions,
    cancel: &AtomicBool,
) -> Result<Vec<DupCandidate>, String> {
    let mut probe_list: Vec<DupCandidate> = Vec::new();
    // None = parent is a drive root or "Users", check child directly.
    let mut dir_crit_cache: HashMap<usize, Option<bool>> = HashMap::new();

    for bucket in collisions.buckets {
        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }
        let before = probe_list.len();
        for (candidate, parent_id) in bucket {
            if let Some(parent_paths) = &collisions.parent_paths {
                let parent = parent_id.and_then(|pid| Some((pid, parent_paths.get(&pid)?)));
                let dir_is_crit = parent.and_then(|(pid, p_path)| {
                    *dir_crit_cache.entry(pid).or_insert_with(|| {
                        let p_str = p_path.to_string_lossy();
                        let trimmed = p_str.trim().trim_end_matches(['\\', '/']);
                        let dos = trimmed
                            .strip_prefix(r"\\?\")
                            .or_else(|| trimmed.strip_prefix(r"\\.\"))
                            .unwrap_or(trimmed);
                        let is_drive_root = dos.len() == 2
                            && dos.as_bytes()[0].is_ascii_alphabetic()
                            && dos.as_bytes()[1] == b':';
                        let last_seg = dos
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or("")
                            .trim_end_matches(['.', ' ']);
                        if is_drive_root || last_seg.eq_ignore_ascii_case("users") {
                            None
                        } else {
                            Some(scanner::is_critical_windows_path(p_path))
                        }
                    })
                });
                if dir_is_crit.unwrap_or_else(|| scanner::is_critical_windows_path(&candidate.path))
                {
                    continue;
                }
            }
            probe_list.push(candidate);
        }
        if probe_list.len() - before < 2 {
            probe_list.truncate(before);
        }
    }
    Ok(probe_list)
}

fn hash_candidates(
    probe_list: Vec<DupCandidate>,
    cancel: &AtomicBool,
    progress_tx: Option<&Sender<DupEvent>>,
) -> Result<Vec<DuplicateGroup>, String> {
    // Stage 2: File identity + partial/full <=8KB fingerprinting in parallel across workers.
    type DupDigestMap = HashMap<(u64, [u8; 32]), Vec<DupFile>>;
    let mut direct_results: DupDigestMap = HashMap::new();
    let mut partial_buckets: HashMap<(u64, [u8; 32]), Vec<DupCandidate>> = HashMap::new();

    if !probe_list.is_empty() {
        let total_probes = probe_list.len();
        let next_idx = AtomicUsize::new(0);
        let probe_workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4)
            .min(total_probes);
        let probe_results: Vec<Vec<(usize, IdentityFingerprint)>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(probe_workers);
            for _ in 0..probe_workers {
                let list = &probe_list;
                let next = &next_idx;
                handles.push(scope.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(cand) = list.get(idx) else {
                            break;
                        };
                        if let Some(fp) = identity_and_fingerprint(&cand.path, cand.size) {
                            local.push((idx, fp));
                        }
                    }
                    local
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        if cancel.load(Ordering::Relaxed) {
            return Err("Cancelled".into());
        }

        let mut merged: Vec<(usize, IdentityFingerprint)> =
            Vec::with_capacity(probe_results.iter().map(Vec::len).sum());
        for chunk in probe_results {
            merged.extend(chunk);
        }
        merged.sort_unstable_by_key(|&(idx, _)| probe_list[idx].node_id);

        let mut seen_by_size: HashMap<u64, HashSet<(u32, u32, u32)>> = HashMap::new();
        for (idx, fp) in merged {
            let cand = &probe_list[idx];
            match fp {
                IdentityFingerprint::Full { fid, digest } => {
                    if seen_by_size.entry(cand.size).or_default().insert(fid) {
                        direct_results
                            .entry((cand.size, digest))
                            .or_default()
                            .push(DupFile {
                                node_id: cand.node_id,
                                path: cand.path.clone(),
                                modified_unix_secs: cand.modified_unix_secs,
                            });
                    }
                }
                IdentityFingerprint::Partial { fid, fingerprint } => {
                    if seen_by_size.entry(cand.size).or_default().insert(fid) {
                        partial_buckets
                            .entry((cand.size, fingerprint))
                            .or_default()
                            .push(cand.clone());
                    }
                }
            }
        }
    }

    let mut full_candidates: Vec<DupCandidate> = Vec::new();
    for (_, bucket) in partial_buckets {
        if bucket.len() >= 2 {
            full_candidates.extend(bucket);
        }
    }

    if !full_candidates.is_empty() {
        // Stage 3: Parallel full-file streaming BLAKE3 hash for partial collisions.
        let total_candidates = full_candidates.len();
        let next_idx = Arc::new(AtomicUsize::new(0));
        let hashed_files = Arc::new(AtomicUsize::new(0));
        let bytes_hashed = Arc::new(AtomicU64::new(0));
        let results: Arc<Mutex<DupDigestMap>> =
            Arc::new(Mutex::new(std::mem::take(&mut direct_results)));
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
                scope.spawn(move || {
                    let mut buf = vec![0u8; FULL_HASH_BUF];
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some(cand) = candidates.get(idx) else {
                            return;
                        };
                        if let Ok(digest) =
                            full_blake3_hash(&cand.path, &mut buf, cancel, &bytes_hashed)
                        {
                            if let Ok(mut map) = results.lock() {
                                map.entry((cand.size, digest)).or_default().push(DupFile {
                                    node_id: cand.node_id,
                                    path: cand.path.clone(),
                                    modified_unix_secs: cand.modified_unix_secs,
                                });
                            }
                        }
                        hashed_files.fetch_add(1, Ordering::Relaxed);
                    }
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

        direct_results = Arc::try_unwrap(results)
            .map_err(|_| "Duplicate result lock still shared".to_string())?
            .into_inner()
            .map_err(|_| "Duplicate result lock poisoned".to_string())?;
    }

    let mut groups: Vec<DuplicateGroup> = direct_results
        .into_iter()
        .filter(|(_, files)| files.len() >= 2)
        .map(|((size, digest), mut files)| {
            files.sort_by(|a, b| {
                b.modified_unix_secs
                    .cmp(&a.modified_unix_secs)
                    .then_with(|| a.path.cmp(&b.path))
            });
            DuplicateGroup {
                hash_hex: blake3::Hash::from_bytes(digest).to_hex().to_string(),
                file_size: size,
                files,
            }
        })
        .collect();

    groups.sort_by_key(|g| std::cmp::Reverse(g.wasted_bytes()));
    Ok(groups)
}

pub fn spawn_find_duplicates(
    tree: Arc<StorageTree>,
    opts: DupOptions,
    tx: Sender<DupEvent>,
    cancel: Arc<AtomicBool>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("storage-dup-scan".into())
        .spawn(move || {
            let collisions = collect_size_collisions(&tree, opts, &cancel);
            // Release the tree before any disk access, so that the UI can apply a delete to it
            // in place.
            drop(tree);
            let res = collisions
                .and_then(|c| drop_critical(c, &cancel))
                .and_then(|c| hash_candidates(c, &cancel, Some(&tx)));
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
