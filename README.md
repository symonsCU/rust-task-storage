# rust-task-storage

[![CI](https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml/badge.svg)](https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml)

A lightweight Windows performance monitor, storage analyzer, duplicate file finder, and headless diagnostic CLI written in Rust.

## Architecture

```text
+-------------------------------------------------------------------+
|  rust-task-storage.exe (eframe/glow GUI)   |  rts-cli.exe (CLI)   |
+--------------------------------------------+----------------------+
|  ui (theme, icons, cards, table, storage, treemap, modals)        |
+-------------------------+-----------------------------------------+
|  telemetry              |  storage                                |
|  - NtQuerySystemInfo    |  - Raw NTFS $MFT volume parser          |
|  - PDH (Disk/GPU/VRAM)  |  - Parallel FindFirstFileExW fallback   |
|  - Sluggishness scoring |  - 3-stage hardlink-safe BLAKE3 dups    |
|  - 3-tier process kill  |  - Restart Manager file-lock forensics  |
+-------------------------+-----------------------------------------+
|  platform::win_util (Win32 UTF-16, NT path mapping, DWM helpers)  |
+-------------------------------------------------------------------+
```

## Features

### Performance Monitor
- System vitals cards with sparklines (CPU, DPC/IRQ, Memory, Disk, GPU/VRAM, UI & Network)
- Sluggishness scoring to surface processes causing system lag
- Process grouping, freeze-on-hover row protection, right-click context actions, and safe termination (Efficiency Mode, Graceful Close, Force Kill, End Tree)
- Pauses telemetry when minimized

### Storage Management
- Adaptive disk scanner: direct raw NTFS `$MFT` volume parsing when running elevated, with automatic multi-threaded `FindFirstFileExW` fallback for non-admin sessions, subfolders, and non-NTFS drives
- Hardlink-safe 3-stage `BLAKE3` Duplicate File Hunter (`Exact Size -> NTFS File-ID -> 4 KB Head+Tail -> Full Hash`) with batch safe Recycle Bin cleanup
- Folder tree view with percent-of-parent bars, clickable path breadcrumbs, file view, and file extension breakdown
- Interactive cushion treemap with draggable splitter and right-click context menus
- Windows Restart Manager (`RmGetList`) File Lock Inspector with one-click jump to the locking process in Performance Monitor
- Installed Programs manager with search and uninstall support

### Headless CLI (`rts-cli`)
```powershell
rts-cli scan C:\ --json
rts-cli dups C:\Users --min-mb 10 --json
rts-cli locks C:\path\to\locked.db
rts-cli culprits --top 10
```

## Build & Test

Requires Windows and the Rust toolchain (`stable-x86_64-pc-windows-msvc`).

```powershell
cargo test
cargo build --release
```

Compiled binaries are written to `target\release\rust-task-storage.exe` and `target\release\rts-cli.exe`.
