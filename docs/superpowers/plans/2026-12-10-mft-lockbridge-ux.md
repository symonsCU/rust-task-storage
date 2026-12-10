# NTFS $MFT Engine, File-Lock Bridge, and Native Win11 UX Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an adaptive raw NTFS `$MFT` scanner (when elevated), Windows Restart Manager file-lock forensics bridging Storage Management to Performance Monitor, and a native Windows 11 Dark Graphite UX overhaul to `rust-task-storage`.

**Architecture:** Keep all Win32/NTFS unsafe logic strictly inside `src/storage/{mft, locks, scanner}.rs`, exposing pure-Rust parsers and async worker events via `StorageWorkerEvent` / `ScanEvent`. Decouple UI styling and icons into `src/ui/{theme, icons}.rs`, and route cross-tab process inspection through a single `UiNavigation` signal between `StorageTabController` and `PerfMonApp`.

**Tech Stack:** Rust (`edition = 2021`), `eframe`/`egui` `0.37`, `egui_extras` `0.37`, `windows-sys` `0.61` (`Win32_System_Ioctl`, `Win32_System_RestartManager`, `Win32_Storage_FileSystem`), `egui_kittest` `0.37`.

**Spec:** [2026-12-10-mft-lockbridge-ux-design.md](file:///c:/Users/jwill/Desktop/performancemonitor/docs/superpowers/specs/2026-12-10-mft-lockbridge-ux-design.md)

## Global Constraints
- `app.manifest` MUST remain `asInvoker` (no UAC prompt on startup; `cargo test` must stay runnable non-elevated).
- No continuous background file-lock polling on hover or arrow-key navigation; Restart Manager queries run on-demand or automatically on sharing-violation delete failure.
- Preserve M1/M2 behavior and keep all existing `90` tests passing.
- `cargo clippy --all-targets -- -D warnings` must pass with zero warnings.

## Review Focus
- Truncated or corrupted `$MFT` record / bad USA fixup / negative or overflowing LCN delta returns an `Err` and falls back to `FindFirstFileExW` without panicking.
- Multiple `FILE_NAME` attributes (`Win32` + `DOS` `8.3` alias) on the same MFT record must never create duplicate tree nodes.
- Restart Manager `RmStartSession` handles (`u32`) are always closed via a `Drop` guard even on error or early return, and directory targets cap registered resources cleanly.
- Cross-tab `JumpToProcessPid(pid)` switches out of filtered/grouped modes (`CulpritFilter::All`, `ViewMode::Flat`) and shows a clear non-fatal status toast if the PID exited before jumping.
- Icon-only controls using `Segoe Fluent Icons` (`C:\Windows\Fonts\segoeicons.ttf`) carry accessible labels so `egui_kittest` accessibility checks pass and degrade cleanly via `Painter` fallbacks.

---

### Task 1: Raw NTFS `$MFT` Volume Scanner & Pure Parsers

**Files:**
- Modify: `Cargo.toml`
- Create: `src/storage/mft.rs`
- Modify: `src/storage/mod.rs`
- Modify: `src/storage/model.rs` (`ScanSource` enum on `StorageTree`)
- Modify: `src/storage/scanner.rs` (adaptive MFT fast-path with automatic `FindFirstFileExW` fallback)

**Interfaces:**
- Produces: `pub enum ScanSource { DirectoryWalk, NtfsMft }` on `StorageTree::scan_source`
- Produces: `pub fn apply_usa_fixup(record: &mut [u8], sector_size: usize) -> Result<(), String>`
- Produces: `pub fn decode_data_runs(bytes: &[u8]) -> Result<Vec<(u64, i64)>, String>`
- Produces: `pub fn parse_mft_record(record: &[u8], record_index: u64) -> Result<Option<ParsedMftRecord>, String>`
- Produces: `pub fn try_scan_ntfs_mft(drive_root: &str, cancel: &AtomicBool, tx: &Sender<ScanEvent>, started: Instant) -> Result<StorageTree, String>`

- [ ] **Step 1: Add `Win32_System_Ioctl` to `Cargo.toml` and `ScanSource` to `src/storage/model.rs`**
Add `"Win32_System_Ioctl"` to `windows-sys` features in `Cargo.toml` and `#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)] pub enum ScanSource { #[default] DirectoryWalk, NtfsMft }` + `pub scan_source: ScanSource` field on `StorageTree`.

- [ ] **Step 2: Write failing unit tests for `$MFT` binary parsing in `src/storage/mft.rs`**
Create `src/storage/mft.rs` with stub signatures and unit tests:
```rust
#[test]
fn usa_fixup_validates_signature_and_restores_sector_tails() { /* ... */ }

#[test]
fn data_runs_decode_multi_extent_negative_delta_and_sparse() { /* ... */ }

#[test]
fn parse_mft_record_prefers_win32_name_over_dos_and_ignores_unused() { /* ... */ }
```

- [ ] **Step 3: Run tests to verify they fail**
Run: `cargo test storage::mft::tests`
Expected: FAIL (unimplemented stubs).

- [ ] **Step 4: Implement `src/storage/mft.rs` and adaptive hook in `src/storage/scanner.rs`**
Implement:
1. `apply_usa_fixup` verifying `"FILE"` magic (`0x454C_4946`), bounds-checking `usa_offset`/`usa_count`, comparing every sector's last 2 bytes to the update sequence number, and restoring original bytes.
2. `decode_data_runs` decoding `(header & 0x0F)` len bytes + `(header >> 4)` signed offset bytes into `(vcn_len, lcn_delta)` with checked arithmetic.
3. `parse_mft_record` scanning resident/non-resident attributes (`0x10` `$STANDARD_INFORMATION`, `0x30` `$FILE_NAME` picking namespace `1`/`3` over `2`, `0x80` unnamed `$DATA` size), ignoring records `< 24` except record `5` (`.`), and skipping `FILE_ATTRIBUTE_REPARSE_POINT`.
4. `try_scan_ntfs_mft`: verify elevation (`crate::actions::is_process_elevated()`), filesystem == `"NTFS"` via `GetVolumeInformationW`, open `\\.\X:` with `CreateFileW`, query `FSCTL_GET_NTFS_VOLUME_DATA`, read record `0` aligned to `BytesPerSector`, reject/fallback if record `0` has `$ATTRIBUTE_LIST` (`0x20`), stream all `$MFT` runs in 4 MiB sector-aligned chunks, map `mft_ref -> NodeId`, build `StorageTree` (`scan_source: ScanSource::NtfsMft`), and call `finalize()`.
5. In `scanner::spawn_scan`: if `drive_root` is an NTFS root (`X:\`), call `try_scan_ntfs_mft` first; on `Ok(tree)` emit `ScanEvent::Completed(tree)`, otherwise silently fall back to the parallel `FindFirstFileExW` walk (setting `ScanSource::DirectoryWalk`).

- [ ] **Step 5: Run tests and commit**
Run: `cargo test storage::mft::tests; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo test`
Expected: PASS across all tests.
```powershell
git add Cargo.toml src/storage/mod.rs src/storage/model.rs src/storage/mft.rs src/storage/scanner.rs
git commit -m "feat(storage): add adaptive raw NTFS MFT volume scanner with unit-tested parsers"
```

---

### Task 2: Windows Restart Manager File-Lock Inspector

**Files:**
- Modify: `Cargo.toml` (`Win32_System_RestartManager`)
- Create: `src/storage/locks.rs`
- Modify: `src/storage/mod.rs`
- Modify: `src/storage/model.rs` (`FileLockOwner` + `StorageWorkerEvent::LocksChecked`)

**Interfaces:**
- Produces: `pub struct FileLockOwner { pub pid: u32, pub app_name: String, pub service_short_name: String, pub process_type: String, pub restartable: bool, pub locked_path: String }`
- Produces: `StorageWorkerEvent::LocksChecked { target: String, result: Result<Vec<FileLockOwner>, String> }`
- Produces: `pub fn query_file_locks(path: &Path) -> Result<Vec<FileLockOwner>, String>`
- Produces: `pub fn spawn_check_locks(path: PathBuf, tx: Sender<StorageWorkerEvent>, repaint: Option<Arc<dyn Fn() + Send + Sync>>)`

- [ ] **Step 1: Add `Win32_System_RestartManager` to `Cargo.toml` and `FileLockOwner` / `LocksChecked` to `src/storage/model.rs`**

- [ ] **Step 2: Write failing integration test in `src/storage/locks.rs`**
Create `src/storage/locks.rs` with stub `query_file_locks` and a live Windows test:
```rust
#[test]
fn query_file_locks_returns_empty_or_handles_nonexistent_safely() { /* ... */ }

#[test]
fn query_file_locks_detects_open_exclusive_handle_or_clean_drop() {
    // Open a temp file exclusively (SHARE_NONE) via std::fs::OpenOptions,
    // verify query_file_locks(&path) returns Ok(_) without leaking RM session handles.
}
```

- [ ] **Step 3: Run test to verify it fails**
Run: `cargo test storage::locks::tests`
Expected: FAIL.

- [ ] **Step 4: Implement `src/storage/locks.rs`**
- Wrap `dwSession: u32` in `struct RmSession(u32)` with `Drop` calling `RmEndSession(self.0)`.
- If `path.is_dir()`, walk up to 64 files inside it (`FindFirstFileExW` / `std::fs::read_dir`, skipping reparse points) and register them in `RmRegisterResources`; if a file, register that single path; if missing, return `Err(...)`.
- Call `RmGetList` in an `ERROR_MORE_DATA` resize loop, deduplicate owners by `(pid, locked_path)`, and decode UTF-16 `strAppName` / `strServiceShortName` via `crate::platform::win_util::wide_slice_to_string`.
- Add `spawn_check_locks` emitting `StorageWorkerEvent::LocksChecked` + calling `repaint`.

- [ ] **Step 5: Run tests and commit**
Run: `cargo test storage::locks::tests; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo test`
Expected: PASS.
```powershell
git add Cargo.toml src/storage/mod.rs src/storage/model.rs src/storage/locks.rs
git commit -m "feat(storage): add Windows Restart Manager file-lock inspector"
```

---

### Task 3: Win11 Dark Graphite Theme, `segoeicons.ttf` Glyphs & Tab Shell

**Files:**
- Create: `src/ui/theme.rs`
- Create: `src/ui/icons.rs`
- Modify: `src/ui/mod.rs` (`configure_fonts_and_style`, `AppTab`, `UiNavigation` dispatch)

**Interfaces:**
- Produces: `pub mod theme` color constants (`BG_BASE`, `BG_SURFACE`, `BG_ELEVATED`, `BORDER_HAIRLINE`, `ACCENT_BLUE`, `TEXT_PRIMARY`, `TEXT_MUTED`, `STATUS_OK`, `STATUS_WARN`, `STATUS_ERR`) + `apply_theme(ctx: &egui::Context)`
- Produces: `pub enum UiIcon { Folder, File, ChevronRight, ChevronDown, Lock, Drive, Refresh, Search, Trash, App, Shield }`
- Produces: `pub fn icon_text(ui: &egui::Ui, icon: UiIcon, color: Color32) -> RichText` + fallback painter helper
- Produces: `pub enum UiNavigation { None, JumpToProcessPid(u32) }`

- [ ] **Step 1: Write unit/kittest check in `tests/ui_kittest.rs` verifying `app_tabs` and `Segoe Fluent Icons` fallback do not panic or fail accessibility**

- [ ] **Step 2: Create `src/ui/theme.rs` and `src/ui/icons.rs`, wire into `src/ui/mod.rs`**
- Load `C:\Windows\Fonts\segoeicons.ttf` as a fallback proportional font family (`"fluent_icons"`) in `configure_fonts_and_style`, keeping `segoeui.ttf` + `consolas.ttf`.
- Apply Win11 Dark Graphite visuals (`#14161A` panel, `#1C1F26` window, crisp `0.0`–`4.0` corner radii, 1px hairline strokes).
- Style top `app_tabs` with clean Win11 underline active indicator instead of generic blue pill buttons.
- Wire `UiNavigation::JumpToProcessPid(pid)` in `PerfMonApp::ui`: switch to `AppTab::Performance`, set `CulpritFilter::All` + `ViewMode::Flat`, find `pid` in `state.processes`, set `state.selected = Some(key)` (or show a toast if `pid` already exited).

- [ ] **Step 3: Run `cargo test` & `cargo clippy --all-targets -- -D warnings` and commit**
```powershell
git add src/ui/theme.rs src/ui/icons.rs src/ui/mod.rs tests/ui_kittest.rs
git commit -m "feat(ui): introduce Win11 Dark Graphite theme, Fluent icons, and cross-tab navigation"
```

---

### Task 4: Performance Monitor UX Polish (Sparkline Cards, Table & Drawers)

**Files:**
- Modify: `src/ui/cards.rs`
- Modify: `src/ui/table.rs`
- Modify: `src/ui/modals.rs`

**Interfaces:**
- Consumes: `crate::ui::theme::*`, `crate::ui::icons::*`

- [ ] **Step 1: Refactor `cards.rs`, `table.rs`, and `modals.rs` onto `ui::theme` + `ui::icons` + tabular numeric formatting**
- Replace hardcoded `Color32::from_rgb(...)` Tailwind slate colors with `theme::*` tokens.
- Align numeric table columns (`PID`, `Score`, `CPU %`, `Mem`, `GPU %`, `Disk`) right/tabular with `egui::FontId::monospace`.
- Add right-click context menu on each process row (`Efficiency Mode`, `Graceful Close`, `Force Kill`, `End Tree`, `Open Folder`).
- Keep `modals.rs` detail drawer & confirmation dialog spacing consistent and clip-free.

- [ ] **Step 2: Run `cargo test` & `cargo clippy --all-targets -- -D warnings` and commit**
```powershell
git add src/ui/cards.rs src/ui/table.rs src/ui/modals.rs
git commit -m "refactor(ui): unify Performance Monitor styling, tabular metrics, and row context menus"
```

---

### Task 5: Storage Management UX Overhaul (Breadcrumbs, Splitter, Context Menus & Lock Inspector)

**Files:**
- Modify: `src/ui/storage.rs`
- Modify: `src/ui/treemap.rs`

**Interfaces:**
- Consumes: `crate::storage::{locks, model::{FileLockOwner, ScanSource, StorageWorkerEvent}}`, `crate::ui::{theme, icons, mod::UiNavigation}`
- Produces: `pub enum StorageUiAction { None, JumpToProcessPid(u32), RequestAdminElevation }`
- Produces: `StorageTabController::render_tab(&mut self, ui: &mut egui::Ui, is_elevated: bool) -> StorageUiAction` (keeping `pub fn render(&mut self, ui: &mut egui::Ui)` delegating to `render_tab(ui, false)` so `tests/ui_kittest.rs` stays green mid-plan)

- [ ] **Step 1: Add clickable path breadcrumbs, `ScanSource` badge (`NTFS $MFT` vs `Win32 Walk`), and `Scan with MFT (Admin)` button when `!is_elevated`**
- [ ] **Step 2: Add draggable vertical splitter (`split_ratio: f32`, clamped `0.25..=0.80`) between top tables and bottom Treemap + Lock Inspector**
- [ ] **Step 3: Add right-click context menus on Tree rows, File View rows, and Treemap leaves (`Check Locks`, `Open Folder`, `Copy Path`, `Drill Treemap`, `Move to Recycle Bin`, `Delete Permanently`)**
- [ ] **Step 4: Add async Lock Inspector panel + automatic lock check when Recycle/Delete fails**
Render `FileLockOwner` rows with `Jump to Performance` button returning `UiNavigation::JumpToProcessPid(owner.pid)`.
- [ ] **Step 5: Run `cargo test` & `cargo clippy --all-targets -- -D warnings` and commit**
```powershell
git add src/ui/storage.rs src/ui/treemap.rs src/ui/mod.rs
git commit -m "feat(ui): add Storage breadcrumbs, splitter, context menus, and Lock Inspector bridge"
```

---

### Task 6: Cross-Tab `egui_kittest` Suite, `README.md` Update & Release Verification

**Files:**
- Modify: `tests/ui_kittest.rs`
- Modify: `README.md`

- [ ] **Step 1: Add `egui_kittest` tests for Lock Inspector rendering, breadcrumbs, `MFT (Admin)` button visibility when non-elevated, and `JumpToProcessPid` navigation**
- [ ] **Step 2: Update `README.md` concisely (no emojis) documenting adaptive `$MFT` scanning and Restart Manager file-lock forensics**
- [ ] **Step 3: Run full verification suite**
Run:
```powershell
cargo clippy --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo test; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo build --release
```
Expected: 0 clippy warnings, all unit + e2e + kittest tests passing, release `.exe` built cleanly.
- [ ] **Step 4: Commit**
```powershell
git add tests/ui_kittest.rs README.md
git commit -m "test(ui): add cross-tab lock bridge kittests and update README"
```
