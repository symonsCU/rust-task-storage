# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `rust-task-storage` or `rts-cli`, please report it privately via GitHub Security Advisories:

https://github.com/symonsCU/rust-task-storage/security/advisories/new

Please do not open public issues for unpatched security vulnerabilities.

## Trust Boundaries & Privilege Model

- **UAC Execution Level (`asInvoker`)**: Both `rust-task-storage` and `rts-cli` run at the caller's current privilege level by default. Elevation is only requested when explicitly triggered by the user (e.g., launching MFT Turbo mode on NTFS volumes).
- **`SeDebugPrivilege`**: When available (typically when elevated), `SeDebugPrivilege` is used strictly for read-only process inspection (image paths, memory/CPU metrics) and user-confirmed process termination.
- **Critical Process & Path Guards**: Built-in policy checks (`src/policy.rs`) prevent accidental termination of critical Windows system processes (e.g., `csrss.exe`, `smss.exe`, `lsass.exe`, `wininit.exe`, `services.exe`) and block deletion of protected system directories.
- **Recycle Bin vs. Permanent Delete**: File deletion defaults to moving items to the Windows Recycle Bin. Permanent deletion requires explicit user confirmation.
