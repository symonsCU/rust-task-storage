# Design: Production Polish, Security Hardening, History Scrub & CI/CD Distribution (`v0.3.0`)

**Project:** `rust-task-storage`
**Target Version:** `0.3.0`
**Approach Selected:** Approach A (Full Engineering Polish + Portable & Installer CI) + Full Git History Scrub

---

## 1. Intent & Why

Turn `rust-task-storage` from an impressive feature prototype into an unmistakably professional, security-audited, easy-to-install Windows open-source project on GitHub. Every file in the repository, every commit in Git history, every `unsafe` boundary, and every CI/CD release artifact must reflect senior systems engineering rather than AI-generated boilerplate.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. **Zero Personal Traces & Zero Leaks:** Remove all local usernames, absolute local machine paths, and personal academic email addresses from both tracked files and pushed Git commit history (`git filter-repo` + verification scan).
2. **Audit-Grade Security & Safety:** Document explicit `// SAFETY:` invariants on every `unsafe` block, harden registry `UninstallString` execution and delete/recycle boundary guards against injection/reparse abuse, eliminate panics/unwraps in production paths where avoidable, and enforce `rustfmt`, strict `clippy`, `cargo-audit`, `cargo-deny`, and `gitleaks` in CI.
3. **Clean Modular Architecture:** Break up the two largest monolith files (`src/ui/storage.rs` and `src/storage/scanner.rs`) into single-responsibility submodules without altering user-facing features or `asInvoker` UAC semantics.
4. **Professional Branding & OSS Documentation:** Replace placeholder `"Performance Monitor"` window title, embed a custom multi-size Windows icon, sync crate/CLI versioning (`0.3.0`), and add `LICENSE` (MIT), `SECURITY.md`, `CHANGELOG.md`, GitHub topics/description, and a polished `README.md` with Quick Install instructions and a real screenshot.
5. **Working Automated Release Pipeline & Distribution Channels:** Fix the `v0.2.0` release `403` failure, ship reproducible tagged GitHub Releases (`v0.3.0`) containing a portable `.zip`, a Windows Setup installer (`.exe`), `SHA256SUMS.txt`, an auto-updated Scoop manifest (`bucket/rust-task-storage.json`), and versioned `winget` manifests.

### Non-Goals
- **Code Signing Certificate Procurement:** Paid EV/Authenticode signing certificates are out of scope. Releases will include verified `SHA256SUMS.txt` hashes, optional CI signing secret hooks (no-op unless configured), and transparent SmartScreen notes in documentation.
- **Net-New Core Features:** No new telemetry subsystems (e.g., ETW/WCT/TCP monitors or USN background services) are introduced in this milestone.
- **Non-Windows Targets:** Remains strictly scoped to `x86_64-pc-windows-msvc`.

### Anti-Goals
- Suppressing `clippy`, `cargo-audit`, or `cargo-deny` failures with broad ignore flags without technical justification.
- Changing `app.manifest` away from `asInvoker` (which would break non-admin launches and CI tests).
- Force-pushing rewritten Git history without first validating a local mirror backup and re-running the full CI test suite on the rewritten tree.

---

## 3. Considered Approaches

| Approach | Summary | Tradeoff | Verdict |
|---|---|---|---|
| **A (Selected + History Scrub)** | Full privacy scrub (files + Git history), safety invariant audit, modularize `ui/storage.rs` & `storage/scanner.rs`, custom icon/branding, strict CI (`fmt`, `clippy`, `test`, `audit`, `deny`, `gitleaks`), zip + installer + checksums + Scoop/WinGet manifests | Larger upfront refactor & test verification pass; requires one coordinated `git push --force` for scrubbed history | **Selected** |
| **B** | Security CI gates + packaging + PII scrub in tracked files only; leave large files and Git history untouched | Lowest merge conflict/regression risk, but monolith files and pushed personal commit email remain visible | Rejected |
| **C** | Approach A plus `SHFileOperationW` -> `IFileOperation` COM rewrite and broad new UI visual tests | Highest time cost and COM threading complexity beyond polish scope | Rejected |

---

## 4. Architecture & Workstreams

### Workstream 1 — Privacy Scrub, Hygiene & Repository Essentials

1. **Tracked File Sanitization:**
   - Replace hardcoded developer-specific path literals (e.g., user-directory downloads paths) in `src/policy.rs` tests with generic synthetic fixtures (e.g., `C:\Users\DemoUser\Downloads\csrss.exe`).
   - Scrub absolute local machine paths and personal usernames from `docs/superpowers/` plans/specs so all documentation uses repo-relative paths.
   - Add `.agents/` (and installer build output dirs like `dist/`) to `.gitignore` and remove untracked clutter from `git status`.
2. **Git History Rewrite (`git filter-repo`):**
   - Run `git filter-repo` on a clean local clone/backup using a `--mailmap` / author rewrite callback and path-text / blob replacement rules to:
     - Rewrite personal academic author/committer email & display name to GitHub noreply identity (`symonsCU <110437603+symonsCU@users.noreply.github.com>`).
     - Replace occurrences of the local developer username/workspace path in historical commits (`--replace-text`).
   - Verify with `git log --format="%ae %an" | Sort-Object -Unique` and `git log -S` searches before force-pushing (`git push --force --all` and re-tagging cleanly).
   - Delete stale failed tag `v0.2.0` and branch `origin/feat/mft-lockbridge-ux` from `origin` (keeping the repo intact rather than recreating it, accepting GitHub's immutable `refs/pull/1/head` cache).
   - **Confirmed:** Rewrite history with `git filter-repo` (preserving commit structure cleanly) and force-push rewritten `main`.
3. **OSS & GitHub Metadata:**
   - Add `LICENSE` (`MIT`, copyright `symonsCU`).
   - Enable GitHub Private Vulnerability Reporting (`gh api -X PUT repos/symonsCU/rust-task-storage/private-vulnerability-reporting`) and add `SECURITY.md` pointing to GitHub Security Advisories, documenting trust boundaries (local admin optionality, `SeDebugPrivilege` usage, protected system process guards, recycle-bin vs permanent delete confirmation).
   - Add `CHANGELOG.md` summarizing `v0.1.0`, `v0.2.0`, and `v0.3.0`.
   - Complete `Cargo.toml` metadata: `version = "0.3.0"`, `description`, `license = "MIT"`, `repository`, `readme = "README.md"`, `keywords`, `categories`, `authors = ["symonsCU"]`.
   - Update GitHub repository `description` and `topics` (`rust`, `windows`, `performance-monitor`, `disk-analyzer`, `ntfs`, `egui`, `cli`) via `gh repo edit`.

### Workstream 2 — Security Audit & Code Quality Hardening

1. **Formatting & Strict Lints:**
   - Run `cargo fmt` across the workspace so `cargo fmt --check` passes with zero diffs.
   - Add workspace-wide lint configuration in `[lints.clippy]` / crate attributes (`src/lib.rs`, `src/main.rs`, `src/bin/rts-cli.rs`):
     - `undocumented_unsafe_blocks = "deny"`
     - Review and tighten `cast_possible_truncation` / safety boundaries where practical without noise.
   - Audit the 3 non-test `.expect(...)` calls (`src/telemetry/mod.rs`, `src/ui/treemap.rs`) so only truly invariant OS/state expectations remain (or convert to graceful fallbacks / error returns).
2. **`unsafe` Invariant Documentation & Bounds Audit (All 13 Files):**
   - Inspect every `unsafe` block in `src/actions.rs`, `src/platform/win_util.rs`, `src/storage/{duplicates,locks,mft,programs,scanner}.rs`, `src/telemetry/{mod,nt_sys,pdh,system}.rs`, `src/main.rs`, and `src/ui/mod.rs`.
   - Attach an accurate `// SAFETY: ...` comment directly above each `unsafe` block verifying pointer validity, buffer lengths, alignment, handle lifetimes, and Win32 preconditions.
   - Confirm `$MFT` parsing (`src/storage/mft.rs`) and `NtQuerySystemInformation` buffer parsing (`src/telemetry/nt_sys.rs`) have strict slice/bounds checks on untrusted/kernel offsets before pointer reads.
3. **Command Execution & Filesystem Boundary Audit:**
   - **`src/storage/programs.rs` (`parse_uninstall_command` / `uninstall_program`):**
     - Audit how registry `UninstallString` / `QuietUninstallString` values are parsed and executed.
     - Reject empty/control-character strings, validate resolved executable paths when non-builtin (checking existence / rejecting bare directory paths), avoid implicit shell execution unless invoking `.bat`/`.cmd` explicitly, and verify quoted paths with spaces cannot mis-split into unintended binaries (`C:\Program.exe`). Add adversarial unit tests covering malformed/whitespace/control-char strings.
   - **`src/actions.rs` & `src/policy.rs`:**
     - Verify `check_policy_and_toctou` enforces `OpenProcess` -> `GetProcessTimes` `create_time_100ns` match + `IsProcessCritical` check before any suspend/eco/terminate action.
   - **`src/storage/scanner` & `src/storage/duplicates.rs`:**
     - Verify reparse-point / junction / symlink skipping (`FILE_ATTRIBUTE_REPARSE_POINT`) prevents recursive deletes or duplicate scans from crossing into symlink targets (add/verify regression tests).
     - Verify `is_critical_windows_path` normalization catches alternate slashes, trailing slashes, UNC/extended `\\?\` prefixes, and drive roots (`C:\`, `C:\Windows`, `C:\Program Files`, etc.).
4. **Supply-Chain & Secret Policy (`deny.toml`):**
   - Add `deny.toml` for `cargo-deny` covering:
     - Allowed open-source licenses (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-3-Clause`, `BSD-2-Clause`, `ISC`, `Zlib`, `CC0-1.0`, etc. — verified against `Cargo.lock`).
     - `[advisories]` (RustSec checks via `cargo audit` & `cargo deny check advisories`).
     - `[sources]` restricting dependencies to crates.io (`unknown-registry = "deny"`, `unknown-git = "deny"`).
   - Add `.gitleaks.toml` (if needed for benign Windows fixture exclusions) and run `gitleaks` in CI.

### Workstream 3 — Modularity Cleanup (Split Monolith Files)

Refactor large files into cohesive, single-responsibility modules without changing public behavior or test contracts:

1. **Split `src/ui/storage.rs` (1,936 lines) into `src/ui/storage/`:**
   - `src/ui/storage/mod.rs`: `StorageUiAction`, `StorageTabController` struct, event polling (`poll_events`), top-level `render_tab`, navigation/action orchestration.
   - `src/ui/storage/toolbar.rs`: top drive/scan/elevation bar, clickable breadcrumbs, subview navigation bar.
   - `src/ui/storage/analyzer.rs`: split-pane analyzer coordinator + sortable Tree Table (`render_tree_table`) + File Table (`render_file_table`) + Extensions breakdown (`render_extension_table`).
   - `src/ui/storage/treemap_pane.rs`: treemap canvas interaction, hover tooltip, zoom/path selection.
   - `src/ui/storage/duplicates.rs`: `Duplicates` sub-tab controls, grouped results view, batch recycle trigger & lock-check fallback.
   - `src/ui/storage/programs.rs`: `Installed Programs` view, search/filter, uninstall confirm flow.
   - `src/ui/storage/locks.rs`: File Lock Inspector bottom pane & Jump-to-Process action.
   - `src/ui/storage/modals.rs`: unified delete/recycle/uninstall confirmation modal + queue helper (`queue_confirm_delete`).
2. **Split `src/storage/scanner.rs` (1,673 lines) into `src/storage/scanner/`:**
   - `src/storage/scanner/mod.rs`: public scan API (`spawn_scan`, `DriveInfo`, `WorkQueue`, coordinator).
   - `src/storage/scanner/walk.rs`: parallel `FindFirstFileExW` directory walker, win32 long path conversion, root metadata resolution.
   - `src/storage/scanner/drives.rs`: Windows drive enumeration (`enumerate_drives`, `spawn_enumerate_drives`).
   - `src/storage/scanner/safety.rs`: `normalize_win_dos_path`, `is_critical_windows_path` + unit tests.
   - `src/storage/scanner/delete.rs`: `move_to_recycle_bin`, `delete_permanently`, `spawn_delete_or_recycle`, `open_in_explorer`.

Keep existing re-exports in `src/storage/mod.rs` and `src/ui/mod.rs` clean so integration tests (`tests/e2e_suite.rs`, `tests/ui_kittest.rs`, `tests/cli_smoke.rs`) continue compiling untouched.

### Workstream 4 — Branding, UX Polish & README Showcase

1. **Application Identity & Icon:**
   - Design and commit a crisp custom geometric SVG/PNG/ICO asset (`assets/app.ico` + embedded `assets/icon-64.rgba` or PNG bytes) representing combined telemetry pulse + storage treemap tiles in Dark Graphite + Cobalt Accent (`#0078D4` / `#38BDF8`).
   - Wire `ViewportBuilder::default().with_title("rust-task-storage").with_icon(...)` in `src/main.rs`.
   - Embed the Windows `.ico` + version info (`ProductName`, `FileVersion`, `FileDescription`) into `rust-task-storage.exe` via `build.rs` using `winresource` (or MSVC `rc.exe` fallback) so File Explorer and Task Manager show a real icon and metadata instead of blank executable properties.
2. **UI/CLI Version Consistency:**
   - Add `CARGO_PKG_VERSION` display subtly in the header/status bar of `PerfMonApp` and add `--version` / `-V` support to `rts-cli` (`src/bin/rts-cli.rs`).
   - Verify `cargo test` including `tests/ui_kittest.rs` and capture a clean screenshot for `README.md` (`docs/images/preview.png`, either rendered on a Windows display session or deterministic UI capture — never committed with PII).
3. **`README.md` Overhaul (Zero Emoji, High Credibility):**
   - CI, Release, License, and Windows badges at top.
   - Clear value proposition + clean architecture diagram + real UI preview screenshot.
   - **Download & Install** section right near the top:
     - **Windows Installer (`Setup.exe`)** (recommended for end users)
     - **Portable Zip** (`rust-task-storage.exe` + `rts-cli.exe`)
     - **Scoop** (`scoop bucket add ...` / manifest link)
     - **WinGet** (`winget` manifest status / local `winget install -m` usage)
     - **Verify Checksum** (`Get-FileHash ...` vs `SHA256SUMS.txt`)
   - Transparent note on **Windows Defender SmartScreen** for unsigned community builds + **Admin Elevation** (`asInvoker` by default, optional elevation for raw `$MFT` parsing & protected system telemetry).

### Workstream 5 — CI/CD Security Gates & Multi-Channel Release Automation

1. **Continuous Integration (`.github/workflows/ci.yml`):**
   - Triggers: `push` to `main`, `pull_request` to `main`, `push` tags `v*`.
   - Permissions: explicit minimal default (`contents: read`), upgraded to `contents: write` only in release job (or `permissions: contents: write` on tag workflow).
   - Pin/update action versions cleanly to avoid Node 20 deprecation warnings (`actions/checkout@v4` or `@v5` / `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24=true` tested cleanly — pick verified working versions on GitHub-hosted `windows-latest`).
   - **Quality & Security Jobs:**
     - `fmt`: `cargo fmt --all -- --check`
     - `clippy`: `cargo clippy --all-targets -- -D warnings`
     - `test`: `cargo test --locked`
     - `security-audit`: `cargo deny check` + `rustsec/audit-check` (or `cargo audit`)
     - `secret-scan`: `gitleaks/gitleaks-action@v2` (with `fetch-depth: 0` on a Linux lightweight runner for fast secret scanning across commits!).
2. **Release Packaging Pipeline (`release` job gated on `startsWith(github.ref, 'refs/tags/v')` & passing all checks):**
   - Build release binaries: `cargo build --release --locked`
   - Assemble **Portable Archive**:
     - `dist/rust-task-storage-<tag>-x86_64-pc-windows-msvc.zip` containing `rust-task-storage.exe`, `rts-cli.exe`, `LICENSE`, `README.md`, `CHANGELOG.md`.
   - Build **Windows Installer (`.exe`)**:
     - Inno Setup script `packaging/windows/installer.iss` compiled via `iscc` on `windows-latest` (`choco install innosetup` if not cached, or `iscc` if preinstalled).
     - Installer installs `rust-task-storage.exe` + `rts-cli.exe` to `{autopf}\rust-task-storage`, creates Start Menu shortcut + optional Desktop shortcut, registers Add/Remove Programs uninstaller (`AppPublisher=symonsCU`, `DisplayIcon`, `DisplayVersion`), and offers an optional ticked task `"Add rts-cli to user PATH"`.
     - **Call made:** Chosen Inno Setup `.exe` installer over WiX `.msi` because `windows-latest` compiles `.iss` cleanly with modern dark-mode-friendly UX and optional user-scope `PATH` registration for `rts-cli.exe` without requiring per-file WiX GUID maintenance.
   - Generate **`SHA256SUMS.txt`** covering both the `.zip` and `-setup.exe`.
   - Generate/emit **Package Manager Manifests**:
     - Self-hosted **Scoop bucket**: render `bucket/rust-task-storage.json` with exact tag version, release `.zip` URL, and SHA-256 hash, attach `rust-task-storage.json` to the GitHub Release, and auto-commit/push the updated `bucket/rust-task-storage.json` back to `main` (users install via `scoop bucket add rts https://github.com/symonsCU/rust-task-storage` + `scoop install rust-task-storage`).
     - Generate **WinGet manifests** (`packaging/winget/generate-manifests.ps1` producing `symonsCU.RustTaskStorage.yaml`, `.installer.yaml`, `.locale.en-US.yaml` with `Publisher: symonsCU`, `PackageLocale: en-US`, `License: MIT`, stamped with real SHA-256 hashes from the release build) and attach `winget-manifests-<tag>.zip` to the GitHub Release so submitting/updating `microsoft/winget-pkgs` is a one-PR copy/upload (`wingetcreate` / PR).
   - Publish GitHub Release via `softprops/action-gh-release@v2` with auto/changelog release body (`CHANGELOG.md` extraction or `generate_release_notes: true`) and all assets attached.

---

## 5. Verification Plan

1. **Local Automated Verification (before tagging `v0.3.0`):**
   - `cargo fmt --all -- --check` -> 0 diffs.
   - `cargo clippy --all-targets -- -D warnings` -> 0 warnings (including `undocumented_unsafe_blocks`).
   - `cargo test --locked` -> all unit, `e2e_suite`, `cli_smoke`, `telemetry_smoke`, and `ui_kittest` tests pass (target: >= existing 102 + new security/parser tests).
   - `cargo deny check` & `cargo audit` (if installed locally or via CI dry-run) -> 0 violations.
   - Local PII grep + Git history grep verifying zero matches for personal usernames, local desktop paths, or academic emails.
   - Local Inno Setup script dry build / validation if `iscc` is installed, or syntax validation + CI verification on tag/PR.
2. **Remote CI & Release Verification:**
   - Open PR / push to `main` and confirm all CI checks (`fmt`, `clippy`, `test`, `security-audit`, `secret-scan`) turn green via `gh run watch`.
   - Tag `v0.3.0`, confirm release workflow builds `.zip`, `-setup.exe`, `SHA256SUMS.txt`, `bucket/rust-task-storage.json`, and `winget-manifests-v0.3.0.zip`, and verify published release assets via `gh release view v0.3.0`.
   - Download & verify SHA-256 checksums locally.
