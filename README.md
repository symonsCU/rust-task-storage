# rust-task-storage

[![CI](https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml/badge.svg)](https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml)
[![Release](https://github.com/symonsCU/rust-task-storage/actions/workflows/release.yml/badge.svg)](https://github.com/symonsCU/rust-task-storage/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](https://github.com/symonsCU/rust-task-storage/releases)

A native Windows disk space analyzer and process monitor built in Rust. Includes both a GPU-accelerated desktop GUI (`rust-task-storage.exe`) and a scriptable CLI (`rts-cli.exe`).

![Performance Monitor Preview](docs/images/performance-preview.png)

![Storage Management Preview](docs/images/storage-preview.png)

## Architecture

```
+-------------------------------------------------------------------+
|                        User Interfaces                            |
|   rust-task-storage.exe (eframe/egui)      rts-cli.exe (clap)     |
+-----------------------------------+-------------------------------+
                                    |
+-----------------------------------v-------------------------------+
|                         Core Engine (src/)                        |
|  - Scanner: jwalk parallel traversal + raw NTFS $MFT reader       |
|  - Treemap: squarified layout + interactive zoom/drill-down       |
|  - Deduplication: size-bucketed partial + full SHA-256 hashing    |
|  - File Locks: Windows Restart Manager & handle inspection        |
|  - Process Monitor: sysinfo CPU/RAM sampling + culprit attribution |
+-------------------------------------------------------------------+
```

## Download & Install

Prebuilt 64-bit Windows binaries are published on the [GitHub Releases](https://github.com/symonsCU/rust-task-storage/releases) page.

### Windows Installer (Recommended)

Download `rust-task-storage-v<version>-x86_64-setup.exe` from the latest release and run it. The installer supports per-user or machine-wide installation, Start Menu and optional Desktop shortcuts, and an option to add `rts-cli.exe` to your user `PATH`.

### Portable Zip

Download `rust-task-storage-v<version>-x86_64-pc-windows-msvc.zip`, extract it to any folder, and run `rust-task-storage.exe` or `rts-cli.exe` directly.

### Scoop

```powershell
scoop bucket add rts https://github.com/symonsCU/rust-task-storage
scoop install rust-task-storage
```

### WinGet

WinGet manifests are generated with each release via `packaging/winget/generate-manifests.ps1` and attached to release assets. You can install locally from the generated manifest directory with `winget install --manifest <dir>`.

### Verify Downloads (SHA-256)

Every release includes a `SHA256SUMS.txt` file. Verify your downloaded archive or installer in PowerShell before running:

```powershell
Get-FileHash .\rust-task-storage-v0.3.0-x86_64-setup.exe -Algorithm SHA256
```

Compare the output hash against the corresponding entry in `SHA256SUMS.txt`.

## SmartScreen & Admin Elevation

- **Windows SmartScreen:** Release binaries are currently unsigned. Windows Defender SmartScreen may display an "Unknown publisher" warning on first launch. You can verify the binary integrity using `SHA256SUMS.txt` or build directly from source.
- **Privilege Level (`asInvoker`):** Both `rust-task-storage.exe` and `rts-cli.exe` run as a standard user (`asInvoker`) by default. Administrator privileges are **not** required for standard filesystem scanning, treemaps, duplicate detection, or process monitoring.
- **Optional Elevation for Raw `$MFT`:** Reading the raw NTFS Master File Table (`\\.\C:` / `$MFT`) for maximum scan speed requires Administrator privileges. If you want raw `$MFT` scanning, launch the application or terminal as Administrator; otherwise, it automatically falls back to standard parallel directory traversal.

## Features

- **Fast Disk Scanning:** Parallel directory traversal (`jwalk`) with optional raw NTFS `$MFT` reading for local NTFS volumes.
- **Interactive Treemap:** Squarified treemap with hover tooltips, click-to-zoom, breadcrumb navigation, and extension breakdown.
- **Duplicate File Finder:** Multi-stage deduplication (file size grouping, partial-hash pre-filter, full SHA-256 verification).
- **File Lock Inspector:** Identify which processes hold locks on a file or directory using the Windows Restart Manager API.
- **Process & Culprit Monitor:** Live CPU and memory usage tracking with culprit attribution for high-resource processes.

## `rts-cli` Usage

`rts-cli.exe` exposes the core analysis engines for terminal and automation workflows:

```powershell
# Print version
rts-cli --version

# Scan a directory or drive
rts-cli scan C:\Users\you\Downloads

# Find duplicate files
rts-cli dups C:\Users\you\Documents

# Check which processes have locks on a path
rts-cli locks C:\path\to\locked\file.txt

# Show top CPU/RAM culprit processes
rts-cli culprits
```

Run `rts-cli --help` or `rts-cli <subcommand> --help` for full flags and JSON output options.

## Build & Test

### Prerequisites

- Windows 10/11 (x64)
- Rust toolchain (stable MSVC, e.g. `1.85+`)

### Commands

```powershell
# Run all unit and integration tests
cargo test

# Build release binaries (target\release\rust-task-storage.exe & rts-cli.exe)
cargo build --release --locked
```
