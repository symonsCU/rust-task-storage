# rust-task-storage

A lightweight Windows performance monitor and storage management utility written in Rust.

## Features

### Performance Monitor
- System vitals cards with sparklines (CPU, DPC/IRQ, Memory, Disk, GPU/VRAM, UI & Network)
- Sluggishness scoring to surface processes causing system lag
- Process grouping, freeze-on-hover row protection, and safe process actions (Efficiency Mode, Graceful Close, Force Kill, End Tree)
- Runs un-elevated (`asInvoker`) by default with an in-app **Restart as Admin** option for managing elevated/system processes
- Pauses telemetry when minimized

### Storage Management
- Multi-threaded drive and folder scanner
- Folder tree view with percent-of-parent bars, file view, and file extension breakdown
- Interactive cushion treemap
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
