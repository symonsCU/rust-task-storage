# Duplicate File Hunter, CLI (`rts-cli`), and GitHub CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a hardlink-safe 3-stage `blake3` Duplicate File Hunter (`Duplicates` sub-tab in Storage Management), a dedicated headless console CLI (`rts-cli.exe`), and a `windows-latest` GitHub Actions CI + release workflow to `rust-task-storage`.

**Architecture:** The duplicate engine (`src/storage/duplicates.rs`) consumes `&StorageTree` and cascades through size bucketing -> `GetFileInformationByHandle` hardlink collapsing -> 4 KB head+tail partial `blake3` -> parallel full-file `blake3`. The CLI (`src/bin/rts-cli.rs`) shares `rust_task_storage` library APIs directly with minimal hand-written JSON output and no GUI runtime initialization.

**Tech Stack:** Rust (`edition = 2021`), `blake3` (`"1"`), `windows-sys` `0.61` (`Win32_Storage_FileSystem::GetFileInformationByHandle`), `eframe`/`egui` `0.37`, `egui_kittest` `0.37`, GitHub Actions (`windows-latest`).

**Spec:** [2026-12-10-duplicates-cli-ci-design.md](file:///c:/Users/jwill/Desktop/performancemonitor/docs/superpowers/specs/2026-12-10-duplicates-cli-ci-design.md)

## Global Constraints
- `app.manifest` remains `asInvoker` and bound strictly to `rust-task-storage` binary (`build.rs`), leaving `rts-cli` as a standard console executable.
- No automatic or unconfirmed deletion of duplicate files; system paths (`C:\Windows`, `C:\Program Files`, etc.) are skipped unless `include_system` is explicitly enabled.
- Avoid `clap` / `serde_json` dependencies to preserve small binary sizes and fast builds.
- `cargo clippy --all-targets -- -D warnings` and all existing + new `cargo test` suites must pass.

## Review Focus
- Same-size files matching on the first+last 4 KB (only differing in the middle) must never be reported as duplicates — verified by synthetic head+tail collision test.
- NTFS hardlinks sharing `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` must collapse to one physical copy so single-inode hardlinks are never flagged as wasted space.
- Files modified or deleted between disk scan and duplicate hashing must be handled gracefully (verify live metadata length / skip vanished files without aborting the run).
- `StorageWorkerEvent` batch recycle (`RecycleDupExtras`) checks locks on error and updates both `StorageTree` and remaining duplicate groups cleanly.
- `rts-cli` exits with `2` on invalid arguments, `1` on runtime errors, and emits valid JSON under `--json` with Windows backslash paths properly escaped.

---

### Task 1: Hardlink-Safe 3-Stage Duplicate File Engine

**Files:**
- Modify: `Cargo.toml` (add `blake3 = "1"`)
- Modify: `src/storage/model.rs` (`DupOptions`, `DupFile`, `DuplicateGroup`, `DupProgress`, `DupEvent`, `StorageSubView::Duplicates`, `StorageConfirmAction`, `StorageWorkerEvent::DupRecycleCompleted`)
- Create: `src/storage/duplicates.rs`
- Modify: `src/storage/mod.rs`

**Interfaces:**
- Produces: `pub struct DupOptions { pub min_bytes: u64, pub include_system: bool }` (Default: `min_bytes = 1024 * 1024`, `include_system = false`)
- Produces: `pub struct DupFile { pub node_id: usize, pub path: PathBuf, pub modified_unix_secs: i64 }`
- Produces: `pub struct DuplicateGroup { pub hash_hex: String, pub file_size: u64, pub files: Vec<DupFile> }` with `pub fn wasted_bytes(&self) -> u64`
- Produces: `pub enum DupEvent { Progress(DupProgress), Completed(Vec<DuplicateGroup>), Cancelled, Error(String) }`
- Produces: `pub fn find_duplicates(tree: &StorageTree, opts: DupOptions, cancel: &AtomicBool, progress_tx: Option<&Sender<DupEvent>>) -> Result<Vec<DuplicateGroup>, String>`
- Produces: `pub fn spawn_find_duplicates(tree: StorageTree, opts: DupOptions, tx: Sender<DupEvent>, cancel: Arc<AtomicBool>, repaint: Option<Arc<dyn Fn() + Send + Sync>>)`
- Produces: `pub fn spawn_recycle_batch(group_hash: String, items: Vec<(usize, PathBuf)>, tree_gen: u64, tx: Sender<StorageWorkerEvent>, repaint: Option<Arc<dyn Fn() + Send + Sync>>)`

- [ ] **Step 1: Add `blake3 = "1"` to `Cargo.toml` and Duplicate data types to `src/storage/model.rs` + `src/storage/mod.rs`**
- [ ] **Step 2: Write failing unit tests in `src/storage/duplicates.rs`**
Tests:
1. `duplicates_pipeline_handles_head_tail_collisions_and_true_copies`: creates 4 files of identical size (`64 KB`) — two true duplicates, one matching first 4 KB + last 4 KB with 1 differing middle byte, and one completely different; asserts exactly 1 `DuplicateGroup` containing the 2 true copies and `wasted_bytes() == 65_536`.
2. `duplicates_collapses_ntfs_hardlinks_to_single_physical_file`: creates `orig.bin` (16 KB) + `std::fs::hard_link(&orig, &link)` + independent `copy.bin`; asserts hardlink pair alone returns 0 groups, and `orig + link + copy` returns 1 group with `files.len() == 2` (`orig` or `link` + `copy`).
3. `duplicates_respects_cancel_flag`: sets `cancel = true` and asserts `Err("Cancelled")` / `Ok` short-circuit cleanly.

- [ ] **Step 3: Run `cargo test storage::duplicates::tests` to confirm RED failure**
Expected: FAIL (`not implemented`).

- [ ] **Step 4: Implement `src/storage/duplicates.rs`**
Implement:
1. Candidate extraction from `StorageTree` (`!n.removed && !n.is_dir && n.size >= opts.min_bytes`, skipping `scanner::is_critical_windows_path(&path)` unless `opts.include_system`).
2. `file_volume_id(path: &Path) -> Option<(u32, u32, u32)>` using `OpenOptions::new().read(true).open(path)` + `GetFileInformationByHandle` (`dwVolumeSerialNumber`, `nFileIndexHigh`, `nFileIndexLow`); collapse duplicate file IDs within each size bucket down to 1 representative before proceeding. Also re-check `file.metadata()?.len() == expected_size`.
3. `partial_fingerprint(path: &Path, size: u64) -> Result<[u8; 32], std::io::Error>`: hashes `size` + first 4096 bytes + last 4096 bytes with `blake3::Hasher`. Keep only buckets with `len >= 2`.
4. Parallel full-file `blake3::Hasher::update_reader` (checking `cancel` in 64 KB chunk loop) across `clamp(available_parallelism, 2, 8)` worker threads; group identical `[u8; 32]` digests with `len >= 2`, sort files within each group newest-first (`modified_unix_secs` desc), sort groups descending by `wasted_bytes()`.
5. Implement `spawn_find_duplicates` and `spawn_recycle_batch` (`scanner::move_to_recycle_bin` per `(node_id, path)` returning recycled `node_id`s + first error if locked).

- [ ] **Step 5: Run tests + clippy and commit**
Run: `cargo test storage::duplicates::tests; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo clippy --all-targets -- -D warnings`
```powershell
git add Cargo.toml Cargo.lock src/storage/mod.rs src/storage/model.rs src/storage/duplicates.rs
git commit -m "feat(storage): add hardlink-safe 3-stage blake3 duplicate file finder"
```

---

### Task 2: `Duplicates` Sub-Tab & Batch Safe Cleanup in Storage UI

**Files:**
- Modify: `src/ui/storage.rs`
- Modify: `tests/ui_kittest.rs`

**Interfaces:**
- Consumes: `crate::storage::duplicates::*`, `crate::storage::model::{DupEvent, DupOptions, DuplicateGroup, DupProgress, StorageSubView::Duplicates, StorageWorkerEvent::DupRecycleCompleted}`
- Produces: `StorageTabController::show_dup_results_for_test(&mut self, groups: Vec<DuplicateGroup>)`

- [ ] **Step 1: Add failing `egui_kittest` in `tests/ui_kittest.rs` for `Duplicates` sub-tab controls & group action (`Recycle Extras`)**
- [ ] **Step 2: Run `cargo test --test ui_kittest` to watch it fail (RED)**
- [ ] **Step 3: Implement `StorageSubView::Duplicates` in `src/ui/storage.rs`**
- Add `"Duplicates"` sub-tab button alongside `Tree View | File View | Installed Programs`.
- Add controls row: `Find Duplicates` / `Stop` button (requires scanned `StorageTree` or prompts to scan first), Min Size combo (`100 KB`, `1 MB`, `10 MB`, `100 MB`), `Include System Folders` checkbox, and live progress indicator (`Hashing...`).
- Render `DuplicateGroup` list showing wasted space badge (`theme::STATUS_WARN`), file size, copy count, `[Recycle Extras (Keep Newest)]` button (confirms via modal -> `spawn_recycle_batch`), and collapsible/indented copy paths with per-file `Open Folder`, `Check Locks`, and `Recycle` buttons.
- Handle `StorageWorkerEvent::DupRecycleCompleted`: prune recycled `node_id`s from `tree`, prune deleted files from `dup_groups`, and trigger `trigger_lock_check` if any copy failed due to an OS lock.
- Expose `show_dup_results_for_test`.

- [ ] **Step 4: Run `cargo test` + `cargo clippy --all-targets -- -D warnings` and commit**
```powershell
git add src/ui/storage.rs tests/ui_kittest.rs
git commit -m "feat(ui): add Duplicates sub-tab with batch safe recycle and lock fallback"
```

---

### Task 3: Headless Console CLI Binary (`rts-cli`)

**Files:**
- Modify: `Cargo.toml` (add `[[bin]] name = "rts-cli" path = "src/bin/rts-cli.rs" test = false`)
- Create: `src/bin/rts-cli.rs`
- Create: `tests/cli_smoke.rs`

**Interfaces:**
- Produces: `rts-cli` subcommands `scan <path> [--json]`, `dups <path> [--min-mb N] [--include-system] [--json]`, `locks <path> [--json]`, `culprits [--top N] [--json]`

- [ ] **Step 1: Write failing integration tests in `tests/cli_smoke.rs`**
Create `tests/cli_smoke.rs` executing `env!("CARGO_BIN_EXE_rts-cli")`:
1. Missing args / unknown subcommand exits with code `2`.
2. `scan <temp_dir> --json` exits `0` and stdout contains valid JSON keys (`"root_path"`, `"total_bytes"`, `"files"`).
3. `dups <temp_dir> --min-mb 0 --json` exits `0` and stdout detects duplicate fixture group (`"groups"`, `"wasted_bytes"`).
4. `locks <temp_file> --json` exits `0` and outputs JSON `"owners"` array cleanly.

- [ ] **Step 2: Create stub `src/bin/rts-cli.rs` + add `[[bin]]` entry in `Cargo.toml`, run `cargo test --test cli_smoke` to verify RED**

- [ ] **Step 3: Implement `src/bin/rts-cli.rs`**
- Minimal argument parser with `--help` / exit `2` on invalid usage.
- `escape_json` helper escaping `\`, `"`, control chars.
- Reuse `storage::scanner::spawn_scan`, `storage::duplicates::find_duplicates`, `storage::locks::query_file_locks`, and `telemetry::start_sampler(None)` (`ForceRefresh` twice ~600ms apart for live rate snapshot, then `SamplerCmd::Shutdown`).

- [ ] **Step 4: Run `cargo test` + `cargo clippy --all-targets -- -D warnings` and commit**
```powershell
git add Cargo.toml src/bin/rts-cli.rs tests/cli_smoke.rs
git commit -m "feat(cli): add rts-cli console binary for headless scan, dups, locks, and culprits"
```

---

### Task 4: GitHub Actions CI, Release Workflow & `README.md` Polish

**Files:**
- Create: `.github/workflows/ci.yml`
- Modify: `README.md`

- [ ] **Step 1: Create `.github/workflows/ci.yml`**
Run on `windows-latest` for `push` (`main`, `v*` tags) and `pull_request` (`main`):
- `actions/checkout@v4`, `dtolnay/rust-toolchain@stable` (`components: clippy`), `Swatinem/rust-cache@v2`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`
- `cargo build --release`
- `release` job on `startsWith(github.ref, 'refs/tags/v')` using `softprops/action-gh-release@v2` uploading `target/release/rust-task-storage.exe` and `target/release/rts-cli.exe`.

- [ ] **Step 2: Update `README.md` (no emojis)**
Add GitHub Actions CI status badge (`https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml/badge.svg`), Duplicate Hunter feature bullet, ASCII Architecture diagram (`telemetry` / `storage` / `ui` / `rts-cli`), and CLI usage examples.

- [ ] **Step 3: Run full verification suite (`clippy`, `test`, `build --release`) and commit**
Run:
```powershell
cargo clippy --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo build --release
```
Expected: 0 warnings, all tests passing, both `rust-task-storage.exe` and `rts-cli.exe` built cleanly in `target\release\`.
```powershell
git add .github/workflows/ci.yml README.md
git commit -m "ci: add Windows CI/release workflow and update README architecture docs"
```
