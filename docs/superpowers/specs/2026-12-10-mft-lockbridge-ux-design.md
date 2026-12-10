# Design Spec: NTFS `$MFT` Engine, File-Lock Bridge, and Native Win11 UX

Date: 2026-12-10
Project: `rust-task-storage` (`c:\Users\DemoUser\Desktop\performancemonitor`)

## 1. Intent & Why
Upgrade `rust-task-storage` from an isolated process monitor + standard directory walker into a portfolio-grade Windows systems engineering utility with authentic native UX:
1. **Systems depth**: Parse raw NTFS `$MFT` volume records directly when elevated (WizTree-grade scan speeds) and bridge Tab 2 (**Storage Management**) to Tab 1 (**Performance Monitor**) via Windows Restart Manager (`RmGetList`) file-lock forensics.
2. **Standout non-AI UX**: Strip generic Tailwind dark-slate rounded-card styling and ASCII glyphs (`">"`, `"v"`, `"●"`) in favor of a dense, keyboard- and right-click-friendly Windows 11 utility layout inspired by Sysinternals Process Explorer and WizTree.

---

## 2. Goals, Non-Goals & Anti-Goals
### Goals
- Adaptive scanning: launch cleanly with `asInvoker` (no UAC prompt on start), use fast parallel `FindFirstFileExW` for non-admin/subfolder/non-NTFS scans, and automatically engage raw NTFS `$MFT` parsing on local NTFS drive roots when running as Administrator (plus a one-click **Scan with MFT (Admin)** elevation action).
- On-demand + auto-on-error file-lock inspection using Windows Restart Manager (`Win32_System_RestartManager`) on any file or folder (enumerating up to top files inside a selected folder), showing locking PIDs/apps and jumping directly to the locking process in Tab 1.
- Cohesive Win11 Dark Graphite UX (`C:\Windows\Fonts\segoeicons.ttf` vector glyphs with `Painter` fallback, tabular aligned figures, clickable path breadcrumbs, right-click context menus, and draggable tree/treemap splitters).

### Non-Goals & Anti-Goals
- No kernel-mode driver development (`NtQuerySystemInformation` + Restart Manager + `\\.\X:` volume handle stay user-mode).
- No continuous background lock polling on row hover/arrow keys (would slow down navigation and waste handles).
- No generic SaaS dashboard chrome (pill badges everywhere, glowing borders, oversized padding, or multi-panel clutter).
- Do not break existing M1/M2 behavior (`asInvoker` manifest, process termination policy, or existing `90` tests).

---

## 3. Approaches Considered

| Approach | Summary | Trade-offs | Decision |
|---|---|---|---|
| **Option A: Smart Adaptive (`asInvoker` + MFT when Admin)** | Keep `asInvoker` in `app.manifest`. Offer standard parallel `FindFirstFileExW` immediately; auto-use raw `$MFT` on NTFS drive roots when elevated, with an inline **Scan with MFT (Admin)** button. | Requires 1 UAC click if launched non-elevated for MFT speed; keeps startup instant and non-admin tests working seamlessly. | **Selected** |
| **Option B: Always Admin (`requireAdministrator`)** | Force UAC prompt on every launch like WizTree so raw volume handles are always allowed. | Interrupts casual launches, breaks non-elevated automated test runners, and duplicates existing `RestartAsAdmin` flow. | Rejected |

**Builder's UX & Lock-Trigger Calls** (documented for approval):
- **Theme**: **Win11 Dark Graphite** (`#14161A` base canvas, `#1C1F26` surface, `#2D323D` crisp 1px hairlines, muted semantic accents) — high-contrast and native without Tailwind slate/blue saturation.
- **Lock Detection Trigger**: Run Restart Manager **on-demand** (`Check Locks` button / row context menu) **and automatically when `Move to Recycle Bin` or `Delete Permanently` fails**, rendering results cleanly in a dedicated bottom-right **Lock Inspector** pane next to the Cushion Treemap rather than blocking UI rows.

---

## 4. Architecture & Component Design

### 4.1 Raw NTFS `$MFT` Volume Scanner (`src/storage/mft.rs`)
Invoked by `scanner::spawn_scan` when all three hold:
1. Target is an NTFS volume root (verified via `GetVolumeInformationW` filesystem name == `"NTFS"` and normalized drive root `X:\`).
2. Process is elevated (`is_process_elevated()`).
3. Volume opens cleanly with `CreateFileW(r"\\.\X:", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, ...)` (if `ERROR_ACCESS_DENIED`, cleanly falls back to `FindFirstFileExW` and notes why in scan metadata).

**Binary Parsing Pipeline (Pure Rust, zero-alloc hot loops + unit-tested parsers)**:
1. `DeviceIoControl(..., FSCTL_GET_NTFS_VOLUME_DATA)` reads `BytesPerSector`, `BytesPerCluster`, `BytesPerFileRecordSegment`, `MftStartLcn`, and `MftValidDataLength`. All raw volume reads are aligned to `BytesPerSector`.
2. Read File Record `0` (`$MFT` itself) at `MftStartLcn * BytesPerCluster`, validate `"FILE"` magic + Update Sequence Array (USA) fixups (`apply_usa_fixup`), and decode its `$DATA` (`0x80`) non-resident **Mapping Pairs / Data Runs** into `(vcn_len, lcn_offset)` extents (falling back cleanly to `FindFirstFileExW` if `$MFT` record `0` relies on `$ATTRIBUTE_LIST` `0x20`).
3. Stream all `$MFT` runs in large sector-aligned chunks (e.g., 4 MB buffers) and parse in-use `FILE` records (`flags & 0x01 != 0`):
   - Extract `STANDARD_INFORMATION` (`0x10`, modified timestamp), `FILE_NAME` (`0x30`, prefer `Win32`/`Win32AndDos` namespace over `DOS` `8.3` alias to avoid duplicates, parent MFT ref `u64 & 0x0000_FFFF_FFFF_FFFF`, name UTF-16), and `DATA` (`0x80`, real/allocated size for default unnamed stream).
   - Ignore metadata records `< 24` (`$MFT`, `$LogFile`, etc., except root `.` record `5`) and skip reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) to match existing loop-guard semantics. Safely skip entries whose parent MFT ref is not an active directory.
4. Assemble `MftEntry` table -> construct `StorageTree` mapped from parent MFT ref `5` -> call `tree.finalize()`.
5. Stamp `ScanSource::NtfsMft` vs `ScanSource::DirectoryWalk` on `StorageTree` so the scan status bar clearly displays e.g. `1.42s (NTFS $MFT)` vs `8.30s (Win32 Walk)`.

### 4.2 File-Lock Inspector & Cross-Tab Bridge (`src/storage/locks.rs`)
Add `Win32_System_RestartManager` feature to `Cargo.toml`.
- `query_file_locks(path: &Path) -> Result<Vec<FileLockOwner>, String>`:
  - If `path` is a file, register that single path; if `path` is a directory, collect up to 64 files inside it (shallow + largest descendants) to avoid exhausting `RmRegisterResources`.
  - Calls `RmStartSession` -> `RmRegisterResources` -> `RmGetList` (handling `ERROR_MORE_DATA` resize loop cleanly) -> `RmEndSession` via RAII drop guard.
  - Returns `FileLockOwner { pid: u32, app_name: String, service_short_name: String, process_type: String, restartable: bool, locked_path: String }`.
- Runs asynchronously on a worker thread (`spawn_check_locks`) emitting `StorageWorkerEvent::LocksChecked { target: PathBuf, result }`.
- **Cross-Tab Navigation**:
  - In `PerfMonApp`, pass an output action/signal from `StorageTabController` back to `PerfMonApp`: `UiNavigation::JumpToProcessPid(u32)`.
  - Clicking **Inspect in Performance** on any `FileLockOwner` switches `active_tab = AppTab::Performance`, switches filter to `CulpritFilter::All` + `ViewMode::Flat`, locates matching `pid` in `state.processes`, sets `state.selected = Some(key)` (opening the Process Detail Drawer immediately where the user can Graceful Close / End Tree / Efficiency Mode), and scrolls/highlights it!

### 4.3 Native Windows 11 Utility UX Overhaul (`src/ui/`)
1. **Shared Theme & Font Glyphs (`src/ui/theme.rs`, `src/ui/icons.rs`)**:
   - Load `C:\Windows\Fonts\segoeicons.ttf` alongside `segoeui.ttf` + `consolas.ttf` (`configure_fonts_and_style`).
   - Provide clean semantic color tokens (`BG_BASE`, `BG_SURFACE`, `BG_ELEVATED`, `BORDER_HAIRLINE`, `TEXT_PRIMARY`, `TEXT_MUTED`, accents) replacing hardcoded per-file `Color32::from_rgb(...)`.
   - Helper `tabular_label` / monospace numeric alignment for all sizes, percentages, PIDs, and byte rates.
   - Crisp icon glyphs (`Folder`, `File`, `ChevronRight`, `ChevronDown`, `Lock`, `Drive`, `Refresh`, `Search`, `Trash`, `App`) using `Segoe Fluent Icons` Unicode codepoints with clean `Painter` vector fallbacks, always paired with accessible widget labels so `egui_kittest` accessibility checks pass.
2. **Unified Cleanliness Across Views**:
   - **Tab Bar & Pulse Bar**: Slim Win11-style header tabs with underline active indicator; single compact status/action strip.
   - **Storage Toolbar**: Drive dropdown + **clickable Path Breadcrumb bar** (`C:` > `Users` > `DemoUser`) when a tree is loaded (plus `Edit Path` toggle or inline path box), `[Scan]` / `[Stop]`, and `[MFT Turbo (Admin)]` when non-elevated.
   - **Draggable Splitter**: Smooth vertical resize bar (`Sense::drag()`) between top split (Tree/File + Extensions) and bottom split (Cushion Treemap + Lock Inspector).
   - **Right-Click Context Menus**: Available on Tree rows, File View rows, Extension rows, Treemap cells, and Process Monitor rows (`Open Folder`, `Check Locks`, `Copy Path`, `Move to Recycle Bin`, `Delete Permanently`, `Drill Treemap`).
   - **Modals & Drawers**: Consistent header bar, single-line aligned key/value grids, clear non-overlapping button rows.

### 4.4 Modularity & Clean Boundaries
- Keep OS/Win32 unsafe code isolated to `src/platform/`, `src/telemetry/`, and `src/storage/{scanner, mft, locks, programs}.rs`.
- `src/ui/` interacts only with typed models and channel commands/events — zero direct Win32 calls inside widget rendering (extracting `ui::theme` and `ui::icons` removes duplicated `Color32` literals and styling across modules).

---

## 5. Verification Plan
1. **Unit Tests (Deterministic & Fast)**:
   - `$MFT` parser tests on synthetic binary buffers: `apply_usa_fixup` (valid fixup, corrupt sector check, truncated buffer), `decode_data_runs` (single extent, sparse `0`-offset run, negative LCN delta, multi-run accumulation), `parse_file_record` (`STANDARD_INFORMATION` + multi `FILE_NAME` Win32 vs DOS preference + `$DATA` size).
   - `Treemap` & `StorageTree` regression tests (`ScanSource` metadata, ancestor pruning).
2. **Integration Test (`tests/`)**:
   - **File-Lock Bridge live test**: Open an exclusive temporary file in the test process (`std::fs::File::create`), call `query_file_locks(&temp_path)`, and assert the current process PID (`std::process::id()`) is returned accurately, then drops cleanly after `File` closes!
   - **`egui_kittest` UI tests**: Verify breadcrumbs, context-menu/action paths, `Lock Inspector` rendering, and cross-tab `JumpToProcessPid` navigation cleanly switch to Performance Monitor and select the target process without accessibility errors.
3. **Full Suite & Visual Inspection**:
   - `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`.
   - Update `.agents/skills/win-gui-debug/SKILL.md` / run visual inspection if user launches elevated `rust-task-storage.exe` for live `$MFT` timing + UI screenshot check.
