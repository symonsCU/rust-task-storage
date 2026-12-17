# Changelog

All notable changes to `rust-task-storage` will be documented in this file.

## [0.3.0] - 2026-12-16

### Added
- OSS project metadata, MIT `LICENSE`, `SECURITY.md`, and `deny.toml` for `cargo-deny`.
- Release packaging, CI/CD workflows, and security hardening.

## [0.2.0] - 2026-12-10

### Added
- `rts-cli` command-line interface for disk scanning, duplicate file detection (BLAKE3), and process/lock inspection.
- NTFS MFT Turbo scanning (elevated) and Windows Restart Manager lock-bridge integration.
- Interactive treemap, breadcrumb path bar, and duplicate file management in the GUI.

## [0.1.0] - 2026-12-01

### Added
- Initial release of `rust-task-storage`: Windows performance monitor and disk usage analyzer built with `eframe`/`egui` and `windows-sys`.
