# Production Polish, Security Hardening, History Scrub & CI/CD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Polish `rust-task-storage` (`v0.3.0`) into a modular, security-audited, leak-free Windows open-source release with automated CI gates, portable `.zip`, Inno Setup `.exe` installer, `SHA256SUMS.txt`, Scoop bucket, and WinGet manifests.

**Architecture:** Harden safety boundaries and uninstall/path validation first, split the two largest monoliths (`src/storage/scanner.rs` and `src/ui/storage.rs`) into cohesive submodule trees preserving all public APIs, embed a custom icon and `0.3.0` branding, wire strict CI/CD + Windows packaging, and finish by scrubbing pushed Git history with `git filter-repo` before tagging `v0.3.0`.

**Tech Stack:** Rust (`stable-x86_64-pc-windows-msvc`), `eframe`/`egui 0.37`, `windows-sys 0.61`, `blake3`, `egui_kittest`, GitHub Actions (`windows-latest`, `ubuntu-latest`), Inno Setup (`iscc`), `cargo-deny`, `cargo-audit`, `gitleaks`, `git filter-repo`, `gh` CLI.

**Spec:** [2026-12-16-polish-security-cicd-design.md](../specs/2026-12-16-polish-security-cicd-design.md)

## Global Constraints

- Target platform is strictly `x86_64-pc-windows-msvc`; preserve `asInvoker` UAC manifest in `app.manifest`.
- Public publisher, copyright, and author identity across `LICENSE`, `Cargo.toml`, `.exe` metadata, Inno Setup, Scoop, and WinGet is `symonsCU` (`MIT` license).
- Zero personal traces (`DemoUser`, local desktop paths, `symons@chapman.edu`) may remain in tracked files or pushed `main` Git history.
- Keep existing `tests/e2e_suite.rs`, `tests/ui_kittest.rs`, `tests/telemetry_smoke.rs`, and `tests/cli_smoke.rs` contracts passing after every refactor task.
- All CI checks (`cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`, `cargo deny check`, `cargo audit`, `gitleaks`) must pass without blanket suppressions.
- PowerShell 5.1 does not support `&&`; chain commands with `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`.

## Review Focus

1. **Malformed or space-containing registry `UninstallString`:** Unquoted `C:\Program Files\Vendor\unins000.exe /SILENT` or strings with control chars / directory-only targets must not mis-split into `C:\Program.exe` or launch directories; `parse_uninstall_command` must validate and reject unsafe forms.
2. **Reparse-point / NTFS junction traversal during duplicate scan or delete:** Recursive directory walks (`scanner` and `duplicates`) must skip `FILE_ATTRIBUTE_REPARSE_POINT` so junctions pointing into `C:\Windows` are never traversed or deleted.
3. **Critical Windows path bypasses:** Forward slashes, trailing slashes, lowercase/uppercase, or `\\?\` extended prefixes on `C:\Windows` or drive roots must still trigger `is_critical_windows_path(...) == true`.
4. **PowerShell/CI quoting and permissions in GitHub Release:** `.github/workflows/ci.yml` must declare `contents: write` for tag releases and handle Inno Setup `iscc` pathing and `bucket/rust-task-storage.json` commit-back cleanly without failing on unchanged files.
5. **Pre-scrub mirror safety during `git filter-repo`:** Never run destructive history rewrites without an external backup clone, and verify `git log` + `git grep` return zero PII matches before force-pushing `main`.

---

### Task 1: OSS Essentials, Metadata Bump & Tracked PII Scrub

**Files:**
- Create: `LICENSE`, `SECURITY.md`, `CHANGELOG.md`, `deny.toml`
- Modify: `.gitignore`, `Cargo.toml`, `src/policy.rs`, `docs/superpowers/plans/2026-12-10-*.md`, `docs/superpowers/specs/2026-12-10-*.md`

**Interfaces:**
- Produces: Crate version `0.3.0`, `MIT` license metadata, `deny.toml` license/advisory/source policy, sanitized tracked files.

- [ ] **Step 1: Add `.agents/` and `dist/` to `.gitignore`, and create `LICENSE` (MIT, `symonsCU`), `SECURITY.md`, and `CHANGELOG.md`**

Create `LICENSE` with standard MIT text (`Copyright (c) 2026 symonsCU`), `SECURITY.md` pointing to GitHub Private Vulnerability Reporting (`https://github.com/symonsCU/rust-task-storage/security/advisories/new`) and documenting trust boundaries (`asInvoker`, `SeDebugPrivilege`, critical process/path guards, Recycle Bin vs permanent delete), and `CHANGELOG.md` covering `0.1.0`, `0.2.0`, and `0.3.0`.

- [ ] **Step 2: Create `deny.toml` and update `Cargo.toml` to `0.3.0`**

Update `Cargo.toml` `[package]` with `version = "0.3.0"`, `authors = ["symonsCU"]`, `description`, `license = "MIT"`, `repository = "https://github.com/symonsCU/rust-task-storage"`, `readme = "README.md"`, `keywords`, and `categories`. Create `deny.toml` allowing `MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-3-Clause`, `BSD-2-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `BSL-1.0`, `MPL-2.0` (verify against `cargo deny check` if installed, or `Cargo.lock` licenses), denying unknown registries/git sources, and enabling `[advisories]`.

- [ ] **Step 3: Scrub local username/workspace paths from `src/policy.rs` and `docs/superpowers/2026-12-10-*`**

Replace `C:\Users\DemoUser\Downloads\csrss.exe` in `src/policy.rs` test fixture with `C:\Users\DemoUser\Downloads\csrss.exe`, and replace `DemoUser` / `c:\Users\DemoUser\Desktop\performancemonitor` in `docs/superpowers/plans/2026-12-10-*.md` and `docs/superpowers/specs/2026-12-10-*.md` with repo-relative paths / `DemoUser`.

- [ ] **Step 4: Verify zero tracked PII and green tests**

Run: `git grep -n -i "DemoUser"; cargo test --locked`
Expected: `git grep` exits 1 (0 matches), `cargo test --locked` passes.

- [ ] **Step 5: Commit**

```powershell
git add .gitignore LICENSE SECURITY.md CHANGELOG.md deny.toml Cargo.toml src/policy.rs docs/superpowers
git commit -m "chore: add OSS metadata, license, security policy, and scrub tracked PII"
```

---

### Task 2: Security Audit, `unsafe` Invariant Documentation & `rustfmt`

**Files:**
- Modify: `Cargo.toml` (`[lints.clippy]`), `src/storage/programs.rs`, `src/storage/duplicates.rs`, `src/actions.rs`, `src/platform/win_util.rs`, `src/storage/{locks,mft,scanner}.rs`, `src/telemetry/{mod,nt_sys,pdh,system}.rs`, `src/main.rs`, `src/ui/mod.rs`, `src/ui/treemap.rs`

**Interfaces:**
- Produces: Hardened `parse_uninstall_command(raw: &str) -> Option<(String, Vec<String>)>`, `undocumented_unsafe_blocks = "deny"`, `cargo fmt --all -- --check` clean workspace.

- [ ] **Step 1: Add adversarial unit tests to `src/storage/programs.rs`**

Add tests pinning:
- `test_parse_uninstall_rejects_control_chars`: `parse_uninstall_command("C:\\app\\unins.exe\n/S")` returns `None`.
- `test_parse_uninstall_rejects_bare_dir_and_empty_exe`: `parse_uninstall_command("\"C:\\Program Files\\App\\\" /S")` returns `None`.
- `test_parse_uninstall_unquoted_space_path_does_not_mis_split`: verify quoted/unquoted `.exe` splitting keeps full `.exe` token and arguments intact.
- Add `is_reparse_point` / `FILE_ATTRIBUTE_REPARSE_POINT` test coverage in `src/storage/duplicates.rs` if not already explicitly pinned.

- [ ] **Step 2: Run tests to verify new assertions**

Run: `cargo test programs::tests`
Expected: FAIL on any newly added control-char / validation case before hardening.

- [ ] **Step 3: Harden `parse_uninstall_command` & `uninstall_program` in `src/storage/programs.rs`**

Reject strings containing ASCII control characters (`c.is_control()`), reject directory paths (`exe.ends_with('\\') || exe.ends_with('/')`), reject relative/ambiguous non-launcher executables that don't resolve cleanly (`!is_launcher_exe(&exe)` when `Path::new(&exe).is_dir()`), and validate non-empty sanitized tokens. Review the 3 production `.expect(...)` calls (`src/telemetry/mod.rs`, `src/ui/treemap.rs`) and replace any non-invariant panic with safe fallback where appropriate.

- [ ] **Step 4: Document `// SAFETY:` invariants on every `unsafe` block and enable `[lints.clippy]`**

Add `[lints.clippy]` `undocumented_unsafe_blocks = "deny"` to `Cargo.toml`. Inspect and document every `unsafe` block across all 13 `src/` files with exact pointer/slice/handle/Win32 preconditions. Run `cargo fmt --all`.

- [ ] **Step 5: Verify `fmt`, `clippy`, and `test`**

Run: `cargo fmt --all -- --check; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo clippy --all-targets -- -D warnings; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }; cargo test --locked`
Expected: 0 fmt diffs, 0 clippy warnings, all tests pass.

- [ ] **Step 6: Commit**

```powershell
git add -A
git commit -m "security: document unsafe invariants, harden uninstall parsing, and apply rustfmt"
```

---

### Task 3: Modularize `src/storage/scanner.rs` into `src/storage/scanner/`

**Files:**
- Delete/Split: `src/storage/scanner.rs`
- Create: `src/storage/scanner/mod.rs`, `src/storage/scanner/drives.rs`, `src/storage/scanner/walk.rs`, `src/storage/scanner/safety.rs`, `src/storage/scanner/delete.rs`
- Verify: `src/storage/mod.rs`

**Interfaces:**
- Preserves verbatim: `enumerate_drives`, `spawn_scan`, `is_critical_windows_path`, `move_to_recycle_bin`, `delete_permanently`, `spawn_enumerate_drives`, `spawn_delete_or_recycle`, `open_in_explorer`.

- [ ] **Step 1: Add/verify critical-path edge tests in `safety.rs` (e.g. `\\?\C:\Windows\`, forward slashes `c:/windows/system32`)**
- [ ] **Step 2: Split `src/storage/scanner.rs` into `src/storage/scanner/{mod,drives,walk,safety,delete}.rs`**

Move functions and their unit tests into their matching submodule (`drives.rs` for drive enumeration, `walk.rs` for parallel `FindFirstFileExW` traversal + `to_win32_long_path`, `safety.rs` for `normalize_win_dos_path` + `is_critical_windows_path`, `delete.rs` for `move_to_recycle_bin` / `delete_permanently` / `open_in_explorer`, `mod.rs` for re-exports & `spawn_scan`). Remove dead `_unused_close` if unused.

- [ ] **Step 3: Run `fmt`, `clippy`, and full `cargo test --locked`**

Expected: All unit + `e2e_suite` + `cli_smoke` tests compile and pass with 0 warnings.

- [ ] **Step 4: Commit**

```powershell
git add src/storage
git commit -m "refactor(storage): split scanner monolith into focused submodules"
```

---

### Task 4: Modularize `src/ui/storage.rs` into `src/ui/storage/`

**Files:**
- Delete/Split: `src/ui/storage.rs`
- Create: `src/ui/storage/mod.rs`, `src/ui/storage/toolbar.rs`, `src/ui/storage/analyzer.rs`, `src/ui/storage/treemap_pane.rs`, `src/ui/storage/duplicates.rs`, `src/ui/storage/programs.rs`, `src/ui/storage/locks.rs`, `src/ui/storage/modals.rs`

**Interfaces:**
- Preserves verbatim: `StorageUiAction`, `StorageTabController::{new, poll_events, render, render_tab, show_lock_results_for_test, show_dup_results_for_test}`.

- [ ] **Step 1: Split `src/ui/storage.rs` into `src/ui/storage/` submodules**

Keep `StorageTabController` struct, state fields, `poll_events`, and `render_tab` in `src/ui/storage/mod.rs`, moving each `impl StorageTabController` section (`toolbar.rs`, `analyzer.rs`, `treemap_pane.rs`, `duplicates.rs`, `programs.rs`, `locks.rs`, `modals.rs`) cleanly into its dedicated file.

- [ ] **Step 2: Run `fmt`, `clippy`, and `cargo test --locked` (including `tests/ui_kittest.rs`)**

Expected: All 100+ tests including `egui_kittest` UI/accessibility tests pass with 0 clippy warnings.

- [ ] **Step 3: Commit**

```powershell
git add src/ui
git commit -m "refactor(ui): split storage UI controller into cohesive submodules"
```

---

### Task 5: Branding, Custom Icon, Version Display & `rts-cli --version`

**Files:**
- Create: `assets/app.ico`, `assets/app.rc` (or `build.rs` `winresource`/RC embedding)
- Modify: `build.rs`, `src/main.rs`, `src/ui/mod.rs`, `src/bin/rts-cli.rs`, `tests/cli_smoke.rs`

**Interfaces:**
- Produces: `rts-cli --version` / `-V` outputting `rts-cli 0.3.0`; window title `"rust-task-storage"` with custom `IconData` + embedded EXE `.ico` and Win32 version info (`symonsCU`).

- [ ] **Step 1: Write failing `tests/cli_smoke.rs` test for `rts-cli --version`**

Assert `rts-cli --version` exits 0 and stdout contains `env!("CARGO_PKG_VERSION")`.

- [ ] **Step 2: Run `cargo test --test cli_smoke` to verify it fails**
- [ ] **Step 3: Generate deterministic `assets/app.ico` + RGBA icon data and wire `build.rs`, `src/main.rs`, `src/ui/mod.rs`, and `src/bin/rts-cli.rs`**

- Generate a clean multi-resolution (`16x16`, `32x32`, `48x48`, `256x256`) `assets/app.ico` and PNG/RGBA bytes in-repo (Dark Graphite `#1E222A` rounded square + Cobalt `#38BDF8` treemap/pulse motif).
- Update `build.rs` to embed `app.manifest` AND compile/link `assets/app.rc` (icon + `VERSIONINFO` with `ProductName = "rust-task-storage"`, `CompanyName = "symonsCU"`, `FileVersion = "0.3.0.0"`) when `rc.exe` is available (always present on MSVC Windows + CI `windows-latest`, with graceful skip warning if missing).
- Update `src/main.rs` viewport title to `"rust-task-storage"` and attach `.with_icon(...)`.
- Display subtle `v0.3.0` (`concat!("v", env!("CARGO_PKG_VERSION"))`) label in `src/ui/mod.rs` top tab bar right side.
- Support `--version` / `-V` in `src/bin/rts-cli.rs`.

- [ ] **Step 4: Run `cargo fmt --all -- --check; cargo clippy --all-targets -- -D warnings; cargo test --locked`**
- [ ] **Step 5: Commit**

```powershell
git add assets build.rs src/main.rs src/ui/mod.rs src/bin/rts-cli.rs tests/cli_smoke.rs
git commit -m "feat(branding): embed custom Windows icon, version metadata, and CLI --version"
```

---

### Task 6: Windows Installer, Scoop/WinGet Manifests & `README.md` Overhaul

**Files:**
- Create: `packaging/windows/installer.iss`, `packaging/winget/generate-manifests.ps1`, `bucket/rust-task-storage.json`
- Modify: `README.md`

**Interfaces:**
- Produces: Inno Setup script reading `VERSION` define (`iscc /DMyAppVersion=...`), PowerShell WinGet manifest generator (`-Version`, `-InstallerUrl`, `-InstallerSha256`, `-OutDir`), initial `bucket/rust-task-storage.json` schema, and complete zero-emoji `README.md`.

- [ ] **Step 1: Create `packaging/windows/installer.iss` (Inno Setup)**

Configure `AppName=rust-task-storage`, `AppPublisher=symonsCU`, `AppVersion={#MyAppVersion}`, `DefaultDirName={autopf}\rust-task-storage`, `SetupIconFile=..\..\assets\app.ico`, installing `rust-task-storage.exe`, `rts-cli.exe`, `LICENSE`, `README.md`, Start Menu icon, optional Desktop icon, and optional user-scope `PATH` task for `rts-cli.exe`.

- [ ] **Step 2: Create `packaging/winget/generate-manifests.ps1` and `bucket/rust-task-storage.json`**

Emit `symonsCU.RustTaskStorage.yaml`, `symonsCU.RustTaskStorage.installer.yaml` (Inno type, `x64`, URL + SHA256), and `symonsCU.RustTaskStorage.locale.en-US.yaml` (`License: MIT`, `Publisher: symonsCU`). Create valid Scoop manifest template in `bucket/rust-task-storage.json` (`version`, `architecture.64bit.url`, `bin: ["rust-task-storage.exe", "rts-cli.exe"]`, `shortcuts`).

- [ ] **Step 3: Overhaul `README.md` (zero emoji)**

Add CI, Release, License, and Windows badges, concise architecture diagram, **Download & Install** section (Setup `.exe`, Portable `.zip`, Scoop `scoop bucket add rts https://github.com/symonsCU/rust-task-storage; scoop install rust-task-storage`, WinGet manifest note, `Get-FileHash` verification against `SHA256SUMS.txt`), SmartScreen & Admin Elevation transparency section, and clean build/CLI instructions.

- [ ] **Step 4: Commit**

```powershell
git add packaging bucket README.md
git commit -m "build(packaging): add Inno Setup installer, Scoop/WinGet manifests, and README install guide"
```

---

### Task 7: Hardened CI/CD Workflow & Multi-Asset Release Automation

**Files:**
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Produces: Multi-job CI (`checks` on `windows-latest`, `secret-scan` on `ubuntu-latest` with `gitleaks`, `security-audit` with `cargo-deny` + `cargo-audit`, and `release` gated on `refs/tags/v*` with `permissions: contents: write`).

- [ ] **Step 1: Upgrade `.github/workflows/ci.yml`**

Configure:
- Top-level `permissions: contents: read`.
- `checks` job (`windows-latest`): `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --locked`.
- `security-audit` job (`ubuntu-latest` or `windows-latest`): `EmbarkStudios/cargo-deny-action@v2` + `rustsec/audit-check@v2`.
- `secret-scan` job (`ubuntu-latest`, `fetch-depth: 0`): `gitleaks/gitleaks-action@v2`.
- `release` job (`windows-latest`, `needs: [checks, security-audit, secret-scan]`, `if: startsWith(github.ref, 'refs/tags/v')`, `permissions: contents: write`):
  1. Build `cargo build --release --locked`.
  2. Assemble `dist/rust-task-storage-${TAG}-x86_64-pc-windows-msvc.zip`.
  3. Install Inno Setup (`choco install innosetup -y` if `iscc` not on PATH) and compile `packaging/windows/installer.iss` -> `dist/rust-task-storage-${TAG}-x86_64-setup.exe`.
  4. Generate `dist/SHA256SUMS.txt` across `.zip` and `-setup.exe`.
  5. Update `bucket/rust-task-storage.json` with exact tag version & `.zip` SHA-256, copy to `dist/rust-task-storage.json`, and commit/push `bucket/rust-task-storage.json` back to `main` (skipping cleanly if unchanged).
  6. Run `packaging/winget/generate-manifests.ps1` -> zip into `dist/winget-manifests-${TAG}.zip`.
  7. Publish GitHub Release via `softprops/action-gh-release@v2` with `generate_release_notes: true` and all `dist/*` files.

- [ ] **Step 2: Commit**

```powershell
git add .github/workflows/ci.yml
git commit -m "ci: add fmt, cargo-deny, cargo-audit, gitleaks, installer, and release automation"
```

---

### Task 8: Git History Scrub, GitHub Settings & Verified `v0.3.0` Release

**Files:**
- Local backup mirror outside workspace (temporary verification only; never committed)
- Remote repo: `symonsCU/rust-task-storage`

**Interfaces:**
- Produces: Scrubbed `main` history, `origin/feat/mft-lockbridge-ux` and `v0.2.0` deleted, Private Vulnerability Reporting enabled, GitHub description & topics set, `v0.3.0` tag green in CI with published release assets.

- [ ] **Step 1: Create local mirror backup and run `git filter-repo` history scrub**

Ensure `git filter-repo` is installed (`pip install git-filter-repo` or verify `git filter-repo --version`). Back up `.git` to a temp directory outside the workspace, rewrite author/committer (`symons@chapman.edu` / `Will Symons` -> `symonsCU <110437603+symonsCU@users.noreply.github.com>`) and historical blobs (`DemoUser` -> `DemoUser`, local workspace path -> `<workspace>`), then verify:
- `git log --format="%ae %an" | Sort-Object -Unique` shows only `110437603+symonsCU@users.noreply.github.com symonsCU`.
- `git log -S "symons@chapman.edu"` and `git log -S "DemoUser"` return empty.
- Re-run `cargo test --locked` on scrubbed working tree.

- [ ] **Step 2: Force-push scrubbed `main` and delete stale remote refs**

Run: `git push --force origin main; git push origin --delete feat/mft-lockbridge-ux; git push origin --delete v0.2.0`

- [ ] **Step 3: Configure GitHub Private Vulnerability Reporting, description, and topics**

Run `gh api -X PUT repos/symonsCU/rust-task-storage/private-vulnerability-reporting` and `gh repo edit --description "..." --add-topic ...`.

- [ ] **Step 4: Tag `v0.3.0`, push tag, watch CI, and verify release assets**

Run `git tag v0.3.0; git push origin v0.3.0`, watch workflow run via `gh run watch`, and verify `gh release view v0.3.0` lists `.zip`, `-setup.exe`, `SHA256SUMS.txt`, `rust-task-storage.json`, and `winget-manifests-v0.3.0.zip`.
