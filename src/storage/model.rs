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

pub const NONE_NODE: u32 = u32::MAX;
const FLAG_IS_DIR: u8 = 1 << 0;
const FLAG_REMOVED: u8 = 1 << 1;

#[derive(Clone, Copy, Debug)]
pub struct StorageNode {
    pub size: u64,
    pub modified_unix_secs: i64,
    pub parent: u32,
    pub name_off: u32,
    pub items: u32,
    pub files: u32,
    pub folders: u32,
    pub first_child: u32,
    pub next_sibling: u32,
    pub name_len: u16,
    pub flags: u8,
}

const _: () = assert!(std::mem::size_of::<StorageNode>() == 48);

impl StorageNode {
    #[inline]
    pub fn new(
        parent: u32,
        name_off: u32,
        name_len: u16,
        is_dir: bool,
        size: u64,
        modified_unix_secs: i64,
    ) -> Self {
        Self {
            size,
            modified_unix_secs,
            parent,
            name_off,
            items: 0,
            files: 0,
            folders: 0,
            first_child: NONE_NODE,
            next_sibling: NONE_NODE,
            name_len,
            flags: if is_dir { FLAG_IS_DIR } else { 0 },
        }
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.flags & FLAG_IS_DIR) != 0
    }

    #[inline]
    pub fn is_removed(&self) -> bool {
        (self.flags & FLAG_REMOVED) != 0
    }

    #[inline]
    pub fn set_removed(&mut self) {
        self.flags |= FLAG_REMOVED;
    }

    #[inline]
    pub fn parent_id(&self) -> Option<usize> {
        if self.parent == NONE_NODE {
            None
        } else {
            Some(self.parent as usize)
        }
    }

    #[inline]
    pub fn has_children(&self) -> bool {
        self.first_child != NONE_NODE
    }
}

pub struct ChildIter<'a> {
    nodes: &'a [StorageNode],
    cur: u32,
}

impl Iterator for ChildIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == NONE_NODE {
            return None;
        }
        let id = self.cur as usize;
        self.cur = self.nodes.get(id).map_or(NONE_NODE, |n| n.next_sibling);
        Some(id)
    }
}

/// Returns the extension slice including leading `.` (preserving original case),
/// matching `Path::new(name).extension()` semantics.
#[inline]
pub fn ext_slice(name: &str) -> &str {
    let bytes = name.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        let b = bytes[i];
        if b == b'.' {
            if i == 0 || bytes[i - 1] == b'\\' || bytes[i - 1] == b'/' {
                return "";
            }
            return &name[i..];
        }
        if b == b'\\' || b == b'/' {
            return "";
        }
    }
    ""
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
    pub name_arena: String,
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

    #[inline]
    pub fn node_name(&self, id: usize) -> &str {
        let Some(n) = self.nodes.get(id) else {
            return "";
        };
        let start = n.name_off as usize;
        let end = start + n.name_len as usize;
        self.name_arena.get(start..end).unwrap_or("")
    }

    #[inline]
    pub fn node_ext_raw(&self, id: usize) -> &str {
        ext_slice(self.node_name(id))
    }

    #[inline]
    pub fn node_ext_matches(&self, id: usize, ext_lower: &str) -> bool {
        self.node_ext_raw(id).eq_ignore_ascii_case(ext_lower)
    }

    #[inline]
    pub fn children(&self, id: usize) -> ChildIter<'_> {
        let first = self.nodes.get(id).map_or(NONE_NODE, |n| n.first_child);
        ChildIter {
            nodes: &self.nodes,
            cur: first,
        }
    }

    #[inline]
    pub fn push_node(
        &mut self,
        parent: Option<usize>,
        name: &str,
        is_dir: bool,
        size: u64,
        modified_unix_secs: i64,
    ) -> usize {
        let off = self.name_arena.len() as u32;
        let mut len = name.len().min(u16::MAX as usize);
        while !name.is_char_boundary(len) {
            len -= 1;
        }
        self.name_arena.push_str(&name[..len]);
        let id = self.nodes.len();
        let pid = parent.map_or(NONE_NODE, |p| p as u32);
        let mut node = StorageNode::new(pid, off, len as u16, is_dir, size, modified_unix_secs);
        if let Some(p) = parent {
            if let Some(pnode) = self.nodes.get_mut(p) {
                node.next_sibling = pnode.first_child;
                pnode.first_child = id as u32;
            }
        }
        self.nodes.push(node);
        id
    }

    #[inline]
    pub fn link_child(&mut self, parent_id: usize, child_id: usize) {
        let first = self.nodes[parent_id].first_child;
        self.nodes[child_id].parent = parent_id as u32;
        self.nodes[child_id].next_sibling = first;
        self.nodes[parent_id].first_child = child_id as u32;
    }

    pub fn full_path(&self, mut id: usize) -> PathBuf {
        let mut parts = Vec::new();
        while let Some(node) = self.nodes.get(id) {
            parts.push(self.node_name(id));
            match node.parent_id() {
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
        let n_nodes = self.nodes.len();
        let mut order = Vec::with_capacity(n_nodes);
        let mut visited = vec![false; n_nodes];
        order.push(0u32);
        visited[0] = true;
        let mut idx = 0usize;
        while idx < order.len() {
            let nid = order[idx] as usize;
            idx += 1;
            let mut cur = self.nodes[nid].first_child;
            while cur != NONE_NODE {
                let cid = cur as usize;
                cur = self.nodes[cid].next_sibling;
                if cid < visited.len() && !visited[cid] {
                    visited[cid] = true;
                    order.push(cid as u32);
                }
            }
        }

        let mut sort_scratch: Vec<u32> = Vec::new();
        for &nid_u32 in order.iter().rev() {
            let nid = nid_u32 as usize;
            if self.nodes[nid].is_removed() || !self.nodes[nid].is_dir() {
                continue;
            }
            let mut size = 0u64;
            let mut items = 0u32;
            let mut files = 0u32;
            let mut folders = 0u32;
            let mut latest_mod = self.nodes[nid].modified_unix_secs;

            sort_scratch.clear();
            let mut cur = self.nodes[nid].first_child;
            while cur != NONE_NODE {
                let cid = cur as usize;
                let c = &self.nodes[cid];
                cur = c.next_sibling;
                if c.is_removed() {
                    continue;
                }
                sort_scratch.push(cid as u32);
                size = size.saturating_add(c.size);
                items = items.saturating_add(1).saturating_add(c.items);
                if c.is_dir() {
                    folders = folders.saturating_add(1).saturating_add(c.folders);
                    files = files.saturating_add(c.files);
                } else {
                    files = files.saturating_add(1);
                }
                if c.modified_unix_secs > latest_mod {
                    latest_mod = c.modified_unix_secs;
                }
            }

            if sort_scratch.len() > 1 {
                sort_scratch.sort_unstable_by(|&a, &b| {
                    self.nodes[b as usize]
                        .size
                        .cmp(&self.nodes[a as usize].size)
                        .then_with(|| a.cmp(&b))
                });
            }

            let n = &mut self.nodes[nid];
            n.size = size;
            n.items = items;
            n.files = files;
            n.folders = folders;
            n.modified_unix_secs = latest_mod;

            let mut head = NONE_NODE;
            for &cid in sort_scratch.iter().rev() {
                self.nodes[cid as usize].next_sibling = head;
                head = cid;
            }
            self.nodes[nid].first_child = head;
        }

        self.rebuild_ext_and_top_files();
    }

    pub fn rebuild_ext_and_top_files(&mut self) {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        const TOP_FILES_CAP: usize = 5_000;
        let total_size = self.nodes.first().map(|n| n.size).unwrap_or(0).max(1);
        let mut ext_map: HashMap<String, (u64, u64)> = HashMap::new();
        let mut heap: BinaryHeap<Reverse<(u64, Reverse<u32>)>> =
            BinaryHeap::with_capacity(TOP_FILES_CAP + 1);
        let mut ext_buf = String::with_capacity(16);

        for id in 0..self.nodes.len() {
            let node = &self.nodes[id];
            if node.is_removed() || node.is_dir() {
                continue;
            }
            let raw_ext = self.node_ext_raw(id);
            if raw_ext.bytes().any(|b| b.is_ascii_uppercase()) {
                ext_buf.clear();
                ext_buf.push_str(raw_ext);
                ext_buf.make_ascii_lowercase();
                if let Some(entry) = ext_map.get_mut(ext_buf.as_str()) {
                    entry.0 = entry.0.saturating_add(node.size);
                    entry.1 = entry.1.saturating_add(1);
                } else {
                    ext_map.insert(ext_buf.clone(), (node.size, 1));
                }
            } else if let Some(entry) = ext_map.get_mut(raw_ext) {
                entry.0 = entry.0.saturating_add(node.size);
                entry.1 = entry.1.saturating_add(1);
            } else {
                ext_map.insert(raw_ext.to_owned(), (node.size, 1));
            }

            let entry = Reverse((node.size, Reverse(id as u32)));
            if heap.len() < TOP_FILES_CAP {
                heap.push(entry);
            } else if let Some(&min_entry) = heap.peek() {
                if entry < min_entry {
                    heap.pop();
                    heap.push(entry);
                }
            }
        }

        let mut stats: Vec<ExtStat> = ext_map
            .into_iter()
            .map(|(ext, (size, count))| {
                let (rgb, desc) = ext_color_and_desc(&ext);
                ExtStat {
                    ext,
                    description: desc.to_string(),
                    rgb,
                    size,
                    files: count,
                    percent: (size as f64 / total_size as f64 * 100.0) as f32,
                }
            })
            .collect();
        stats.sort_unstable_by(|a, b| b.size.cmp(&a.size).then_with(|| a.ext.cmp(&b.ext)));

        let mut files: Vec<usize> = heap
            .into_iter()
            .map(|Reverse((_, Reverse(id)))| id as usize)
            .collect();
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
        if node.is_removed() || id == 0 {
            return;
        }
        let delta_size = node.size;
        let delta_items = node.items.saturating_add(1);
        let delta_files = if node.is_dir() { node.files } else { 1 };
        let delta_folders = if node.is_dir() {
            node.folders.saturating_add(1)
        } else {
            0
        };
        let parent_id = node.parent_id();

        let mut stack = vec![id];
        while let Some(nid) = stack.pop() {
            let mut next = NONE_NODE;
            if let Some(n) = self.nodes.get_mut(nid) {
                if !n.is_removed() {
                    n.set_removed();
                    next = n.first_child;
                }
            }
            while next != NONE_NODE {
                let cid = next as usize;
                stack.push(cid);
                next = self.nodes.get(cid).map_or(NONE_NODE, |c| c.next_sibling);
            }
        }

        if let Some(pid) = parent_id {
            let mut prev = NONE_NODE;
            let mut cur = self.nodes[pid].first_child;
            while cur != NONE_NODE {
                let next = self.nodes[cur as usize].next_sibling;
                if cur as usize == id {
                    if prev == NONE_NODE {
                        self.nodes[pid].first_child = next;
                    } else {
                        self.nodes[prev as usize].next_sibling = next;
                    }
                    self.nodes[cur as usize].next_sibling = NONE_NODE;
                    break;
                }
                prev = cur;
                cur = next;
            }
        }

        let mut cur = parent_id;
        while let Some(pid) = cur {
            if let Some(p) = self.nodes.get_mut(pid) {
                p.size = p.size.saturating_sub(delta_size);
                p.items = p.items.saturating_sub(delta_items);
                p.files = p.files.saturating_sub(delta_files);
                p.folders = p.folders.saturating_sub(delta_folders);
                cur = p.parent_id();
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
    /// Shared with the duplicate scan while it lists candidate files.
    pub tree: Option<Arc<StorageTree>>,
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
            ..Default::default()
        };
        let root = tree.push_node(None, r"C:\Test", true, 0, 100);
        let big = tree.push_node(Some(root), "big.bin", false, 1000, 200);
        let sub = tree.push_node(Some(root), "sub", true, 0, 150);
        let _small = tree.push_node(Some(sub), "small.txt", false, 250, 300);

        tree.finalize();
        assert_eq!(tree.nodes[0].size, 1250);
        assert_eq!(tree.nodes[0].files, 2);
        assert_eq!(tree.nodes[0].folders, 1);
        assert_eq!(tree.nodes[0].items, 3);
        assert_eq!(tree.nodes[sub].size, 250);

        tree.remove_node(big);
        assert_eq!(tree.nodes[0].size, 250);
        assert_eq!(tree.nodes[0].files, 1);
        assert_eq!(tree.nodes[0].items, 2);
        assert!(tree.nodes[big].is_removed());
    }

    fn build_synthetic_file_tree(file_sizes: &[u64]) -> StorageTree {
        let mut tree = StorageTree {
            root_path: r"C:\Synth".into(),
            nodes: Vec::with_capacity(1 + file_sizes.len()),
            ..Default::default()
        };
        tree.push_node(None, r"C:\Synth", true, 0, 0);
        for (idx, &sz) in file_sizes.iter().enumerate() {
            let ext = if idx % 3 == 0 {
                ".bin"
            } else if idx % 3 == 1 {
                ".log"
            } else {
                ""
            };
            tree.push_node(Some(0), &format!("file_{idx}{ext}"), false, sz, idx as i64);
        }
        tree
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
            assert_eq!(tree.nodes[0].files, count as u32);
            let ext_total_files: u64 = tree.ext_stats.iter().map(|e| e.files).sum();
            let ext_total_bytes: u64 = tree.ext_stats.iter().map(|e| e.size).sum();
            assert_eq!(ext_total_files, count as u64);
            assert_eq!(ext_total_bytes, tree.nodes[0].size);
        }
    }
}
