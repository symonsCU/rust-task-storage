# rust-task-storage

A lightweight Windows performance monitor and storage management utility written in Rust.

## Features

### Performance Monitor
- System vitals cards with sparklines (CPU, DPC/IRQ, Memory, Disk, GPU/VRAM, UI & Network)
- Sluggishness scoring to surface processes causing system lag
- Process grouping, freeze-on-hover row protection, right-click context actions, and safe termination (Efficiency Mode, Graceful Close, Force Kill, End Tree)
- Pauses telemetry when minimized

### Storage Management
- Adaptive disk scanner: direct raw NTFS `$MFT` volume parsing when running elevated, with automatic multi-threaded `FindFirstFileExW` fallback for non-admin sessions, subfolders, and non-NTFS drives
- Folder tree view with percent-of-parent bars, clickable path breadcrumbs, file view, and file extension breakdown
- Interactive cushion treemap with draggable splitter and right-click context menus
- Windows Restart Manager (`RmGetList`) File Lock Inspector with one-click jump to the locking process in Performance Monitor
- File cleanup (Move to Recycle Bin, Permanent Delete with system-path warnings, Open Folder)
- Installed Programs manager with search and uninstall support

## Build

Requires Windows and the Rust toolchain (`stable-x86_64-pc-windows-msvc`).

```powershell
cargo build --release
```

The compiled executable is written to `target\release\rust-task-storage.exe`.

## Test

```powershell
cargo test
```
