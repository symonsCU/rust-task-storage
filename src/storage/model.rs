use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct DriveInfo {
    pub root: String,
    pub label: String,
    pub drive_type: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl DriveInfo {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }

    pub fn display_name(&self) -> String {
        let drive_letter = self.root.trim_end_matches('\\');
        if self.label.is_empty() {
            format!("[{drive_letter}] ({})", self.drive_type)
        } else {
            format!("[{drive_letter}] {}", self.label)
        }
    }
}

#[derive(Clone, Debug)]
pub struct StorageNode {
    pub id: usize,
    pub parent: Option<usize>,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub items: u64,
    pub files: u64,
    pub folders: u64,
    pub modified_unix_secs: i64,
    pub ext: String,
    pub children: Vec<usize>,
    pub removed: bool,
}

#[derive(Clone, Debug)]
pub struct ExtStat {
    pub ext: String,
    pub description: String,
    pub rgb: [u8; 3],
    pub size: u64,
    pub files: u64,
    pub percent: f32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ScanSource {
    #[default]
    DirectoryWalk,
    NtfsMft,
}

#[derive(Clone, Debug, Default)]
pub struct StorageTree {
    pub root_path: String,
    pub nodes: Vec<StorageNode>,
    pub ext_stats: Vec<ExtStat>,
    pub top_files: Vec<usize>,
    pub scan_duration: Duration,
    pub scan_source: ScanSource,
}

impl StorageTree {
    pub fn root_id(&self) -> Option<usize> {
        if self.nodes.is_empty() {
            None
        } else {
            Some(0)
        }
    }

    pub fn full_path(&self, mut id: usize) -> PathBuf {
        let mut parts = Vec::new();
        while let Some(node) = self.nodes.get(id) {
            parts.push(node.name.as_str());
            match node.parent {
                Some(p) => id = p,
                None => break,
            }
        }
        parts.reverse();
        let mut out = PathBuf::new();
        for part in parts {
            out.push(part);
        }
        out
    }

    /// Recomputes bottom-up sizes/counts, sorts children by descending size,
    /// builds extension stats, and extracts the top largest files.
    pub fn finalize(&mut self) {
        if self.nodes.is_empty() {
            return;
        }

        // Bottom-up pass: nodes are appended arbitrarily across workers, so compute depth order via BFS from root.
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut visited = vec![false; self.nodes.len()];
        order.push(0usize);
        visited[0] = true;
        let mut idx = 0usize;
        while idx < order.len() {
            let nid = order[idx];
            idx += 1;
            for &cid in &self.nodes[nid].children {
                if cid < visited.len() && !visited[cid] {
                    visited[cid] = true;
                    order.push(cid);
                }
            }
        }

        for &nid in order.iter().rev() {
            if self.nodes[nid].removed || !self.nodes[nid].is_dir {
                continue;
            }
            let mut size = 0u64;
            let mut items = 0u64;
            let mut files = 0u64;
            let mut folders = 0u64;
            let mut latest_mod = self.nodes[nid].modified_unix_secs;

            let child_len = self.nodes[nid].children.len();
            for i in 0..child_len {
                let cid = self.nodes[nid].children[i];
                let c = &self.nodes[cid];
                if c.removed {
                    continue;
                }
                size = size.saturating_add(c.size);
                items = items.saturating_add(1).saturating_add(c.items);
                if c.is_dir {
                    folders = folders.saturating_add(1).saturating_add(c.folders);
                    files = files.saturating_add(c.files);
                } else {
                    files = files.saturating_add(1);
                }
                if c.modified_unix_secs > latest_mod {
                    latest_mod = c.modified_unix_secs;
                }
            }

            let n = &mut self.nodes[nid];
            n.size = size;
            n.items = items;
            n.files = files;
            n.folders = folders;
            n.modified_unix_secs = latest_mod;
        }

        for nid in 0..self.nodes.len() {
            if self.nodes[nid].is_dir && !self.nodes[nid].children.is_empty() {
                let mut children = std::mem::take(&mut self.nodes[nid].children);
                children.retain(|&c| !self.nodes[c].removed);
                children.sort_unstable_by(|&a, &b| {
                    self.nodes[b]
                        .size
                        .cmp(&self.nodes[a].size)
                        .then_with(|| a.cmp(&b))
                });
                self.nodes[nid].children = children;
            }
        }

        self.rebuild_ext_and_top_files();
    }

    pub fn rebuild_ext_and_top_files(&mut self) {
        let total_size = self.nodes.first().map(|n| n.size).unwrap_or(0).max(1);
        let est_files = self
            .nodes
            .first()
            .map(|n| n.files as usize)
            .unwrap_or(0)
            .min(self.nodes.len());
        let mut ext_map: HashMap<&str, (u64, u64)> = HashMap::new();
        let mut files: Vec<usize> = Vec::with_capacity(est_files);

        for node in &self.nodes {
            if node.removed || node.is_dir {
                continue;
            }
            let entry = ext_map.entry(node.ext.as_str()).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(node.size);
            entry.1 = entry.1.saturating_add(1);
            files.push(node.id);
        }

        let mut stats: Vec<ExtStat> = ext_map
            .into_iter()
            .map(|(ext, (size, count))| {
                let (rgb, desc) = ext_color_and_desc(ext);
                ExtStat {
                    ext: ext.to_owned(),
                    description: desc.to_string(),
                    rgb,
                    size,
                    files: count,
                    percent: (size as f64 / total_size as f64 * 100.0) as f32,
                }
            })
            .collect();
        stats.sort_unstable_by(|a, b| b.size.cmp(&a.size).then_with(|| a.ext.cmp(&b.ext)));

        const TOP_FILES_CAP: usize = 5_000;
        if files.len() > TOP_FILES_CAP {
            files.select_nth_unstable_by(TOP_FILES_CAP - 1, |&a, &b| {
                self.nodes[b]
                    .size
                    .cmp(&self.nodes[a].size)
                    .then_with(|| a.cmp(&b))
            });
            files.truncate(TOP_FILES_CAP);
        }
        files.sort_unstable_by(|&a, &b| {
            self.nodes[b]
                .size
                .cmp(&self.nodes[a].size)
                .then_with(|| a.cmp(&b))
        });

        self.top_files = files;
        self.ext_stats = stats;
    }

    /// Marks a node (and its subtree) removed and subtracts its size/counts from ancestors.
    pub fn remove_node(&mut self, id: usize) {
        let Some(node) = self.nodes.get(id) else {
            return;
        };
        if node.removed || id == 0 {
            return;
        }
        let delta_size = node.size;
        let delta_items = 1 + node.items;
        let delta_files = if node.is_dir { node.files } else { 1 };
        let delta_folders = if node.is_dir { 1 + node.folders } else { 0 };
        let parent_id = node.parent;

        // Mark subtree removed
        let mut stack = vec![id];
        while let Some(nid) = stack.pop() {
            if let Some(n) = self.nodes.get_mut(nid) {
                if !n.removed {
                    n.removed = true;
                    stack.extend(n.children.iter().copied());
                }
            }
        }

        if let Some(pid) = parent_id {
            if let Some(p) = self.nodes.get_mut(pid) {
                p.children.retain(|&c| c != id);
            }
        }

        let mut cur = parent_id;
        while let Some(pid) = cur {
            if let Some(p) = self.nodes.get_mut(pid) {
                p.size = p.size.saturating_sub(delta_size);
                p.items = p.items.saturating_sub(delta_items);
                p.files = p.files.saturating_sub(delta_files);
                p.folders = p.folders.saturating_sub(delta_folders);
                cur = p.parent;
            } else {
                break;
            }
        }

        self.rebuild_ext_and_top_files();
    }
}

pub fn ext_color_and_desc(ext: &str) -> ([u8; 3], &'static str) {
    match ext {
        "" => ([148, 163, 184], "(No Extension)"),
        ".exe" | ".msi" | ".msix" | ".bat" | ".cmd" => ([59, 130, 246], "Application"),
        ".dll" | ".sys" | ".drv" | ".ocx" => ([234, 179, 8], "System / Library"),
        ".zip" | ".7z" | ".rar" | ".tar" | ".gz" | ".xz" | ".iso" => {
            ([249, 115, 22], "Archive / Image")
        }
        ".mp4" | ".mkv" | ".avi" | ".mov" | ".wmv" | ".webm" => ([239, 68, 68], "Video"),
        ".mp3" | ".wav" | ".flac" | ".aac" | ".ogg" | ".m4a" => ([236, 72, 153], "Audio"),
        ".jpg" | ".jpeg" | ".png" | ".gif" | ".webp" | ".bmp" | ".svg" | ".psd" => {
            ([168, 85, 247], "Image")
        }
        ".pdf" | ".doc" | ".docx" | ".xls" | ".xlsx" | ".ppt" | ".pptx" | ".txt" | ".md" => {
            ([34, 197, 94], "Document")
        }
        ".pak" | ".upk" | ".vpk" | ".wad" | ".bin" | ".dat" | ".cab" | ".vhdx" | ".vmdk" => {
            ([20, 184, 166], "Package / Data")
        }
        ".log" | ".tmp" | ".dmp" | ".etl" | ".cache" => ([161, 161, 170], "Log / Temp"),
        _ => {
            // Deterministic muted palette from extension hash
            let mut h: u32 = 2166136261;
            for b in ext.as_bytes() {
                h ^= *b as u32;
                h = h.wrapping_mul(16777619);
            }
            let r = 80 + ((h & 0x7F) as u8);
            let g = 80 + (((h >> 8) & 0x7F) as u8);
            let b = 80 + (((h >> 16) & 0x7F) as u8);
            ([r, g, b], "File")
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanProgress {
    pub files_scanned: u64,
    pub folders_scanned: u64,
    pub bytes_scanned: u64,
    pub elapsed: Duration,
}

pub enum ScanEvent {
    Progress(ScanProgress),
    Completed(StorageTree),
    Cancelled,
    Error(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileLockOwner {
    pub pid: u32,
    pub app_name: String,
    pub service_short_name: String,
    pub process_type: String,
    pub restartable: bool,
    pub locked_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DupOptions {
    pub min_bytes: u64,
    pub include_system: bool,
}

impl Default for DupOptions {
    fn default() -> Self {
        Self {
            min_bytes: 1024 * 1024,
            include_system: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DupFile {
    pub node_id: usize,
    pub path: PathBuf,
    pub modified_unix_secs: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub hash_hex: String,
    pub file_size: u64,
    pub files: Vec<DupFile>,
}

impl DuplicateGroup {
    pub fn wasted_bytes(&self) -> u64 {
        self.file_size
            .saturating_mul((self.files.len() as u64).saturating_sub(1))
    }
}

#[derive(Clone, Debug)]
pub struct DupProgress {
    pub hashed_files: usize,
    pub total_candidates: usize,
    pub bytes_hashed: u64,
}

pub enum DupEvent {
    Progress(DupProgress),
    Completed(Vec<DuplicateGroup>),
    Cancelled,
    Error(String),
}

#[derive(Debug)]
pub enum StorageWorkerEvent {
    DrivesLoaded(Vec<DriveInfo>),
    DeleteCompleted {
        tree_gen: u64,
        node_id: usize,
        permanent: bool,
        result: Result<String, String>,
    },
    LocksChecked {
        target: String,
        result: Result<Vec<FileLockOwner>, String>,
    },
    DupRecycleCompleted {
        tree_gen: u64,
        group_hash: String,
        recycled_node_ids: Vec<usize>,
        failed_path: Option<(PathBuf, String)>,
    },
}

#[derive(Clone, Debug)]
pub struct InstalledProgram {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_date: Option<String>,
    pub estimated_size_kb: u64,
    pub install_location: String,
    pub uninstall_cmd: String,
    pub quiet_uninstall_cmd: String,
    pub source: &'static str,
    pub is_system_component: bool,
}

pub enum ProgramEvent {
    Loaded(Vec<InstalledProgram>),
    UninstallFinished {
        name: String,
        result: Result<(), String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum StorageSubView {
    #[default]
    TreeView,
    FileView,
    Duplicates,
    InstalledPrograms,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StorageConfirmAction {
    RecycleNode(usize),
    PermanentDeleteNode(usize),
    RecycleDupExtras(usize),
    UninstallProgram(usize),
}

#[derive(Clone, Debug)]
pub struct StorageConfirmModal {
    pub action: StorageConfirmAction,
    pub title: String,
    pub target_label: String,
    pub detail: String,
    pub is_critical_path: bool,
}

pub struct StorageState {
    pub drives: Vec<DriveInfo>,
    pub selected_path: String,
    pub sub_view: StorageSubView,
    pub tree: Option<StorageTree>,
    pub expanded: HashSet<usize>,
    pub selected_node: Option<usize>,
    pub treemap_root: usize,
    pub selected_ext: Option<String>,
    pub search_query: String,
    pub scanning: bool,
    pub scan_progress: Option<ScanProgress>,
    pub scan_cancel: Option<Arc<AtomicBool>>,
    pub programs: Vec<InstalledProgram>,
    pub programs_loaded: bool,
    pub programs_loading: bool,
    pub show_system_components: bool,
    pub confirm: Option<StorageConfirmModal>,
    pub status_message: Option<(String, bool)>,
}

impl Default for StorageState {
    fn default() -> Self {
        Self {
            drives: Vec::new(),
            selected_path: String::from(r"C:\"),
            sub_view: StorageSubView::TreeView,
            tree: None,
            expanded: HashSet::new(),
            selected_node: None,
            treemap_root: 0,
            selected_ext: None,
            search_query: String::new(),
            scanning: false,
            scan_progress: None,
            scan_cancel: None,
            programs: Vec::new(),
            programs_loaded: false,
            programs_loading: false,
            show_system_components: false,
            confirm: None,
            status_message: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_finalize_and_remove_updates_sizes() {
        let mut tree = StorageTree {
            root_path: r"C:\Test".into(),
            nodes: vec![
                StorageNode {
                    id: 0,
                    parent: None,
                    name: r"C:\Test".into(),
                    is_dir: true,
                    size: 0,
                    items: 0,
                    files: 0,
                    folders: 0,
                    modified_unix_secs: 100,
                    ext: String::new(),
                    children: vec![1, 2],
                    removed: false,
                },
                StorageNode {
                    id: 1,
                    parent: Some(0),
                    name: "big.bin".into(),
                    is_dir: false,
                    size: 1000,
                    items: 0,
                    files: 0,
                    folders: 0,
                    modified_unix_secs: 200,
                    ext: ".bin".into(),
                    children: vec![],
                    removed: false,
                },
                StorageNode {
                    id: 2,
                    parent: Some(0),
                    name: "sub".into(),
                    is_dir: true,
                    size: 0,
                    items: 0,
                    files: 0,
                    folders: 0,
                    modified_unix_secs: 150,
                    ext: String::new(),
                    children: vec![3],
                    removed: false,
                },
                StorageNode {
                    id: 3,
                    parent: Some(2),
                    name: "small.txt".into(),
                    is_dir: false,
                    size: 250,
                    items: 0,
                    files: 0,
                    folders: 0,
                    modified_unix_secs: 300,
                    ext: ".txt".into(),
                    children: vec![],
                    removed: false,
                },
            ],
            ..Default::default()
        };

        tree.finalize();
        assert_eq!(tree.nodes[0].size, 1250);
        assert_eq!(tree.nodes[0].files, 2);
        assert_eq!(tree.nodes[0].folders, 1);
        assert_eq!(tree.nodes[0].items, 3);
        assert_eq!(tree.nodes[2].size, 250);

        tree.remove_node(1);
        assert_eq!(tree.nodes[0].size, 250);
        assert_eq!(tree.nodes[0].files, 1);
        assert_eq!(tree.nodes[0].items, 2);
        assert!(tree.nodes[1].removed);
    }

    fn build_synthetic_file_tree(file_sizes: &[u64]) -> StorageTree {
        let mut nodes = Vec::with_capacity(1 + file_sizes.len());
        let children: Vec<usize> = (1..=file_sizes.len()).collect();
        nodes.push(StorageNode {
            id: 0,
            parent: None,
            name: r"C:\Synth".into(),
            is_dir: true,
            size: 0,
            items: 0,
            files: 0,
            folders: 0,
            modified_unix_secs: 0,
            ext: String::new(),
            children,
            removed: false,
        });
        for (idx, &sz) in file_sizes.iter().enumerate() {
            let ext = if idx % 3 == 0 {
                ".bin"
            } else if idx % 3 == 1 {
                ".log"
            } else {
                ""
            };
            nodes.push(StorageNode {
                id: idx + 1,
                parent: Some(0),
                name: format!("file_{idx}{ext}"),
                is_dir: false,
                size: sz,
                items: 0,
                files: 0,
                folders: 0,
                modified_unix_secs: idx as i64,
                ext: ext.to_owned(),
                children: Vec::new(),
                removed: false,
            });
        }
        StorageTree {
            root_path: r"C:\Synth".into(),
            nodes,
            ..Default::default()
        }
    }

    #[test]
    fn top_files_selection_matches_full_sort_across_boundaries() {
        for count in [0usize, 3, 4_999, 5_000, 5_500, 12_000] {
            let sizes: Vec<u64> = (0..count)
                .map(|i| ((i as u64 * 7919) % 1_000) + if i % 17 == 0 { 10_000 } else { 0 })
                .collect();
            let mut tree = build_synthetic_file_tree(&sizes);
            tree.finalize();

            let mut expected: Vec<usize> = (1..=count).collect();
            expected.sort_by(|&a, &b| {
                tree.nodes[b]
                    .size
                    .cmp(&tree.nodes[a].size)
                    .then_with(|| a.cmp(&b))
            });
            expected.truncate(5_000);

            assert_eq!(
                tree.top_files, expected,
                "top_files mismatch for count={count}"
            );
            assert_eq!(tree.nodes[0].files, count as u64);
            let ext_total_files: u64 = tree.ext_stats.iter().map(|e| e.files).sum();
            let ext_total_bytes: u64 = tree.ext_stats.iter().map(|e| e.size).sum();
            assert_eq!(ext_total_files, count as u64);
            assert_eq!(ext_total_bytes, tree.nodes[0].size);
        }
    }
}
