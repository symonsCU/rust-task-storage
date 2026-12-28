# rust-task-storage

[![CI](https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml/badge.svg)](https://github.com/symonsCU/rust-task-storage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](https://github.com/symonsCU/rust-task-storage/releases)

Native Windows disk usage analyzer and process monitor built in Rust. Ships a desktop GUI (`rust-task-storage.exe`) and a scriptable CLI (`rts-cli.exe`).

![Performance Monitor Preview](docs/images/performance-preview.png)

![Storage Management Preview](docs/images/storage-preview.png)

## Architecture

```
rust-task-storage.exe (eframe/egui)      rts-cli.exe (zero-dep arg parser)
                 |                                      |
                 +-----------------+--------------------+
                                   v
Core Engine (src/)
  Scanner: parallel Win32 FindFirstFileExW + optional raw NTFS $MFT reader
  Tree: 48-byte flat arena StorageNode with contiguous name_arena
  Treemap: squarified layout with zoom and drill-down
  Duplicates: size bucketing, hardlink collapse, partial + full BLAKE3
  File Locks: Windows Restart Manager query (64-file directory cap)
  Telemetry: NtQuerySystemInformation, PDH, cached physical NIC LUIDs
```

## Download and install

Prebuilt 64-bit Windows binaries are published on [GitHub Releases](https://github.com/symonsCU/rust-task-storage/releases).

### Windows installer

Download `rust-task-storage-v<version>-x86_64-setup.exe` and run it. The installer supports per-user or machine-wide installation, Start Menu and optional Desktop shortcuts, and adding `rts-cli.exe` to user `PATH`.

### Portable zip

Download `rust-task-storage-v<version>-x86_64-pc-windows-msvc.zip`, extract it, and run `rust-task-storage.exe` or `rts-cli.exe`.

### Scoop

```powershell
scoop bucket add rts https://github.com/symonsCU/rust-task-storage
scoop install rust-task-storage
```

### WinGet

WinGet manifests are generated on each tagged release via `packaging/winget/generate-manifests.ps1` and attached to the release. Install locally from an extracted manifest directory with `winget install --manifest <dir>`.

### Verify downloads (SHA-256)

Every release includes `SHA256SUMS.txt`. Check the hash in PowerShell before running:

```powershell
Get-FileHash .\rust-task-storage-v0.4.0-x86_64-setup.exe -Algorithm SHA256
```

## SmartScreen and elevation

- Release binaries are unsigned, so Windows Defender SmartScreen may show an "Unknown publisher" prompt on first launch. Verify hashes against `SHA256SUMS.txt` or build from source.
- Both binaries run as a standard user (`asInvoker`). Standard scanning, treemaps, duplicate detection, and process monitoring do not require Administrator rights.
- Raw NTFS `$MFT` scanning (`\\.\C:`) requires Administrator rights. Without elevation, scanning falls back to parallel `FindFirstFileExW` traversal.

## `rts-cli` usage

```powershell
rts-cli --version
rts-cli scan C:\Users\you\Downloads
rts-cli dups C:\Users\you\Documents
rts-cli locks C:\path\to\locked\file.txt
rts-cli culprits
```

Run `rts-cli --help` for flags and `--json` output options.

## Build and test

Requires Windows 10/11 (x64) and a stable MSVC Rust toolchain.

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```
