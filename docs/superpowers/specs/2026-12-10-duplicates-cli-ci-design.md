# Design Spec: Duplicate File Hunter, Headless CLI (`rts-cli`), and GitHub CI/Releases

Date: 2026-12-10
Project: `rust-task-storage` (`c:\Users\DemoUser\Desktop\performancemonitor`)

## 1. Intent & Why
Add two high-leverage software engineering pillars on top of `rust-task-storage` (`v0.2.0`):
1. **3-Stage Parallel Duplicate File Hunter (`src/storage/duplicates.rs`)**: Eliminate multi-gigabyte redundant storage waste without a second directory walk by reusing the in-memory `StorageTree` and cascading through **Exact Size -> Partial 4 KB Head+Tail Fingerprint -> Parallel `blake3` Full Hash**.
2. **Headless CLI (`rts-cli.exe`) + GitHub Actions CI & Auto-Releases**: Prove clean core/UI separation by exposing disk scan, duplicate search, file-lock forensics, and live sluggish-process diagnostics from a native console binary, backed by `windows-latest` CI checks and automatic `.exe` release artifacts.

---

## 2. Goals, Non-Goals & Anti-Goals
### Goals
- **Duplicate Hunter (`Duplicates` sub-tab inside Storage Management)**:
  - Analyze any scanned `StorageTree` without re-walking disk directories.
  - Configurable minimum size threshold (`100 KB`, `1 MB` default, `10 MB`, `100 MB`) and `Skip Windows / Program Files` safety toggle (on by default).
  - Live cancelable progress (`hashing X/Y candidates`, bytes hashed) + grouped results sorted descending by **Wasted Space** (`file_size * (copies - 1)`).
  - Safe one-click **Keep Newest / Recycle Others** (plus per-file **Recycle** / **Check Locks** / **Open Folder**) routed through the existing async `StorageWorkerEvent::DeleteCompleted` & `storage::locks` safeguards.
- **Headless CLI (`src/bin/rts-cli.rs`)**:
  - Subcommands: `scan <path> [--json]`, `dups <path> [--min-mb N] [--include-system] [--json]`, `locks <path> [--json]`, `culprits [--top N] [--json]`.
  - Clean exit codes (`0` success, `1` runtime error, `2` usage error) and clean stdout piping without `windows_subsystem = "windows"` console detachment issues.
- **GitHub CI & Releases (`.github/workflows/ci.yml`) + `README.md` Polish**:
  - Run `cargo clippy --all-targets -- -D warnings`, `cargo test`, and `cargo build --release` on every push/PR to `main`.
  - On `v*` tag push, build release binaries and publish `rust-task-storage.exe` + `rts-cli.exe` to GitHub Releases.
  - Add CI badge, ASCII architecture overview, and CLI documentation to `README.md` (no emojis).

### Non-Goals & Anti-Goals
- No automatic/silent duplicate deletion without user confirmation.
- No fuzzy/perceptual image similarity in `v0.2.0` (exact byte-identical `blake3` content duplicates only).
- No heavy CLI parser or JSON proc-macro crates (`clap` / `serde_json` avoided to keep binary size and build times minimal).

---

## 3. Approaches Considered

| Decision Area | Option A (Selected) | Option B (Rejected) | Why |
|---|---|---|---|
| **CLI Packaging** | **Dedicated `rts-cli` (`[[bin]]` console subsystem)** | Single GUI `.exe` using `AttachConsole` | Native PowerShell/CI stdout & piping (`--json`), proper process blocking, zero GUI runtime overhead. |
| **Duplicate Hashing** | **Size -> 4 KB Head+Tail `blake3` -> Full `blake3` (`std::thread` pool)** | Full-file read or non-crypto 64-bit hash only | `blake3` has zero collision risk before file deletion while partial 4 KB pre-filtering avoids reading large unique files. |

**Builder Calls Marked Explicitly**:
- Reuse `std::fs::File::metadata()?.len()` verification before hashing to guard against stale `StorageTree` sizes if a file changed since scan.
- Hardlink guard on NTFS: check file identity where needed (optional `BY_HANDLE_FILE_INFORMATION` `nFileIndexHigh`/`Low` or keep standard path-distinct dedup; note hardlinks pointing to the same inode do NOT waste extra disk space, so checking `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` before counting a file as "wasted space" is huge systems-engineering bonus points — let's include a clean Windows `file_id` check so NTFS hardlinks in `WinSxS`/repos are never falsely flagged as duplicates!).

---

## 4. Component Design

### 4.1 Hardlink-Safe 3-Stage Duplicate Engine (`src/storage/duplicates.rs`)
- **Stage 0 (Filter & Bucket by Exact Size)**:
  - Collect non-removed files in `StorageTree` where `size >= min_bytes` and (`include_system` OR `!scanner::is_critical_windows_path(&path)`).
  - Group into `HashMap<u64, Vec<DupCandidate>>`, retaining only size buckets with `len >= 2`.
- **Stage 1 (NTFS Hardlink & Volume File-ID Filter)**:
  - Within each size bucket, collapse files sharing the same `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` (`GetFileInformationByHandle`) down to one physical representative so NTFS hardlinks (e.g., `WinSxS`) are never falsely flagged as wasted space; only buckets with >= 2 distinct physical files advance.
- **Stage 2 (4 KB Head+Tail Partial `blake3`)**:
  - For each file >= 8 KB in remaining size buckets, hash first 4 KB + last 4 KB (plus exact size); discard unique partial hashes immediately.
- **Stage 3 (Parallel Full-File Streaming `blake3`)**:
  - Distribute surviving candidates across `clamp(available_parallelism, 2, 8)` worker threads using 64 KB stack buffers, checking `Arc<AtomicBool>` cancel flag cleanly between chunks.
  - Build `DuplicateGroup { hash_hex, file_size, files: Vec<DupFile> }` (`wasted_bytes() = file_size * (files.len() as u64 - 1)`), sorted descending by `wasted_bytes()`.
- Emit `DupEvent::{Progress, Completed, Cancelled, Error}` via `spawn_find_duplicates`.

### 4.2 `Duplicates` Sub-Tab (`src/ui/storage.rs`)
- Add `StorageSubView::Duplicates` alongside `TreeView`, `FileView`, `InstalledPrograms`.
- Controls: `Find Duplicates` / `Stop` button, Min Size selector (`100 KB`, `1 MB`, `10 MB`, `100 MB`), `Include System Folders` toggle, and live hashing progress bar.
- Table + group list: expands/displays each `DuplicateGroup` (`Wasted`, `Copy Size`, `Copies`, paths, modified timestamp), with `Recycle Extras (Keep Newest)` (routed through confirmation modal + batch recycle), `Recycle`, `Open Folder`, and `Check Locks`.

### 4.3 Headless CLI Binary (`src/bin/rts-cli.rs`)
- Shares `rust_task_storage` lib targets directly:
  - `rts-cli scan <path> [--json]` -> invokes `scanner::spawn_scan`, prints summary or JSON (`scan_source`, `duration_ms`, `total_bytes`, `files`, `top_entries`, `extensions`).
  - `rts-cli dups <path> [--min-mb <f64>] [--include-system] [--json]` -> scans + runs `find_duplicates` + prints wasted space groups.
  - `rts-cli locks <path> [--json]` -> calls `locks::query_file_locks` + prints locking PIDs/apps.
  - `rts-cli culprits [--top <usize>] [--json]` -> starts `telemetry::start_sampler(None)`, waits for two ticks to establish CPU/IO/GPU rates, shuts sampler down cleanly, prints top culprits sorted by sluggishness score.
- Hand-rolled minimal JSON serializer (`escape_json`) — zero extra dependencies.

### 4.4 GitHub Actions Workflow (`.github/workflows/ci.yml`) & `README.md`
- `on: [push (main), pull_request (main), push (tags: v*)]` on `runs-on: windows-latest`.
- Steps: checkout -> `dtolnay/rust-toolchain@stable` (`clippy`) -> `Swatinem/rust-cache@v2` -> `cargo clippy --all-targets -- -D warnings` -> `cargo test` -> `cargo build --release`.
- Release job (`if: startsWith(github.ref, 'refs/tags/v')`): uploads `target/release/rust-task-storage.exe` and `target/release/rts-cli.exe` via `softprops/action-gh-release@v2`.
- Update `README.md` with CI status badge, modular architecture overview, and `rts-cli` command examples (no emojis).

---

## 5. Verification Plan
1. **Unit Tests (`src/storage/duplicates.rs`)**:
   - Synthetic temp directory with: unique files, same-size different-content files (tests head-match/tail-mismatch + full hash divergence), byte-identical duplicates across folders, and NTFS hardlink test (`std::fs::hard_link` verifying hardlinked files on the same volume are excluded from wasted space!).
   - Cancel-flag test verifying clean early termination.
2. **CLI Integration Tests (`tests/cli_smoke.rs`)**:
   - Invoke compiled `rts-cli` binary (`CARGO_BIN_EXE_rts-cli`) on temp fixture for `scan --json`, `dups --json`, `locks --json`, and invalid-arg exit code `2`!
3. **UI Tests (`tests/ui_kittest.rs`)**:
   - Verify `Duplicates` sub-tab renders controls (`Find Duplicates`, `Min Size`), displays injected duplicate groups cleanly, and keeps accessibility checks green.
4. **Full Build & Lint Gate**:
   - `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`.
