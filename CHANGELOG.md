# Changelog

All notable changes to `rust-task-storage` will be documented in this file.

## [0.4.0] - 2026-12-28

### Performance
- Flattened `StorageNode` from 144 bytes to 48 bytes (3.0x smaller struct) with contiguous `name_arena` and intrusive child links, removing per-node heap allocations for names, extensions, and child vectors.
- Cut `rts-cli scan` wall time on the 12,081-file benchmark corpus from 112.0 ms to 40.0 ms (internal scan 51 ms to 13–15 ms, peak private memory 6.74 MB to 3.61 MB, -46%).
- Cut `StorageTree::finalize()` on 201,001 synthetic nodes from 33.0 ms to 19.5 ms (vec size 27 MB to 9 MB) and bounded `top_files` selection to a 5,000-entry min-heap.
- Streamed NTFS `$MFT` records directly into `StorageTree` and decoded only the winning `$FILE_NAME` UTF-16 slice into `name_arena`.
- Reworked duplicate detection to bucket node IDs without resolving unique-size paths, merge file identity and partial hashing into one open (with a direct BLAKE3 path for files up to 8 KB), memoize parent directory criticality, parallelize Stage 1+2 probing, and stream Stage 3 with 256 KB buffers. `dups` dropped from 132.4 ms to 40.3 ms (3.3x) on the corpus and from ~369 ms to 96.4 ms (3.8x) on `target\release\build --min-mb 0`.
- Added `PhysicalNetPoller` to cache physical NIC LUIDs and poll via `GetIfEntry2`, cutting network polling from 1.82 ms to 0.044 ms (41x faster). Removed per-window class `String` allocations, switched CPU queries to stack buffers, reused `prev_procs` maps, replaced per-process `HashSet` cycle checks in `build_process_groups`, removed `ext: String` from `TreemapLeaf`, and added zero-allocation ASCII case-insensitive table sorting.

### Fixed
- Corrected stale `README.md` architecture notes (replaced `jwalk`, `clap`, `SHA-256`, and `sysinfo` references with actual Win32, zero-dep parser, BLAKE3, and NT/PDH implementations) and removed the broken `release.yml` badge.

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
