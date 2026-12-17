use std::path::{Path, PathBuf};

fn normalize_win_dos_path(raw: &str) -> Option<(u8, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains('/') {
        trimmed.replace('/', "\\")
    } else {
        trimmed.to_owned()
    };

    let is_verbatim = normalized.starts_with(r"\\?\");
    let dos_str = if let Some(rest) = normalized
        .strip_prefix(r"\\?\")
        .or_else(|| normalized.strip_prefix(r"\\.\"))
    {
        let rb = rest.as_bytes();
        if rb.len() >= 2
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && (rb.len() == 2 || rb[2] == b'\\')
        {
            rest
        } else {
            return None;
        }
    } else {
        normalized.as_str()
    };

    let bytes = dos_str.as_bytes();
    if bytes.len() < 2
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes.len() > 2 && bytes[2] != b'\\')
    {
        return None;
    }

    let drive = bytes[0].to_ascii_lowercase();
    let tail = if dos_str.len() > 2 { &dos_str[2..] } else { "" };
    let mut segments = Vec::new();
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            segments.pop();
        } else {
            let cleaned = if is_verbatim {
                seg
            } else {
                seg.trim_end_matches(['.', ' '])
            };
            if cleaned.is_empty() {
                continue;
            }
            segments.push(cleaned.to_ascii_lowercase());
        }
    }
    Some((drive, segments))
}

pub(crate) fn is_critical_windows_path_with_env(
    path: &Path,
    system_root: Option<&str>,
    program_files: Option<&str>,
    program_files_x86: Option<&str>,
    program_data: Option<&str>,
) -> bool {
    let raw = path.to_string_lossy();
    let Some((drive, segments)) = normalize_win_dos_path(&raw) else {
        return false;
    };

    // Protect any drive root (e.g., C:\, D:, \\?\E:\, C:\Windows\..)
    if segments.is_empty() {
        return true;
    }

    // Protect standard critical Windows roots & subtrees across any drive letter
    if matches!(
        segments[0].as_str(),
        "windows" | "program files" | "program files (x86)" | "programdata"
    ) {
        return true;
    }

    // Protect Users root only (do NOT block C:\Users\<user>\... personal/temp dirs)
    if segments.len() == 1 && segments[0] == "users" {
        return true;
    }

    // Protect custom/live OS environment locations (exact + subtree on segment boundaries)
    for env_raw in [system_root, program_files, program_files_x86, program_data]
        .into_iter()
        .flatten()
    {
        if let Some((env_drive, env_segs)) = normalize_win_dos_path(env_raw) {
            if !env_segs.is_empty()
                && drive == env_drive
                && segments.len() >= env_segs.len()
                && segments[..env_segs.len()] == env_segs[..]
            {
                return true;
            }
        }
    }

    false
}

pub fn is_critical_windows_path(path: &Path) -> bool {
    let sys_root = std::env::var("SystemRoot").ok();
    let prog_files = std::env::var("ProgramFiles").ok();
    let prog_files_x86 = std::env::var("ProgramFiles(x86)").ok();
    let prog_data = std::env::var("ProgramData").ok();
    let check_env = |p: &Path| {
        is_critical_windows_path_with_env(
            p,
            sys_root.as_deref(),
            prog_files.as_deref(),
            prog_files_x86.as_deref(),
            prog_data.as_deref(),
        )
    };

    if check_env(path) {
        return true;
    }

    let raw = path.to_string_lossy();
    let Some((drive, segments)) = normalize_win_dos_path(&raw) else {
        return false;
    };

    if let Ok(canon) = std::fs::canonicalize(path) {
        return check_env(&canon);
    }

    let drive_char = (drive as char).to_ascii_uppercase();
    for prefix_len in (1..=segments.len()).rev() {
        let mut candidate = PathBuf::from(format!("{drive_char}:\\"));
        for seg in &segments[..prefix_len] {
            candidate.push(seg);
        }
        if let Ok(mut canon) = std::fs::canonicalize(&candidate) {
            for seg in &segments[prefix_len..] {
                canon.push(seg);
            }
            return check_env(&canon);
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_critical_windows_path_matrix() {
        let crit = |p: &str| {
            is_critical_windows_path_with_env(
                Path::new(p),
                Some(r"C:\Windows"),
                Some(r"C:\Program Files"),
                Some(r"C:\Program Files (x86)"),
                Some(r"C:\ProgramData"),
            )
        };

        // Drive roots & normalization
        for root in [
            r"C:\",
            r"D:\",
            "D:",
            "d:/",
            r"\\?\C:\",
            r"\\.\E:\",
            r"C:\Windows\..",
        ] {
            assert!(crit(root), "expected critical drive root: {root}");
        }
        for invalid in ["", ":", "windows", "C:relative", r"\\server\share\Windows"] {
            assert!(
                !crit(invalid),
                "expected non-critical invalid/UNC: {invalid}"
            );
        }

        // Subtrees & drive-agnostic
        for p in [
            r"D:\Windows",
            r"D:\Windows\System32\cmd.exe",
            r"E:/Program Files/App/x.dll",
            r"C:\Program Files (x86)\Vendor\lib.dll",
            r"F:\ProgramData\Package Cache\data.cab",
            r"\\?\D:\Windows\explorer.exe",
        ] {
            assert!(crit(p), "expected critical subtree: {p}");
        }

        // Segment boundary protection (no false positives)
        for p in [
            r"C:\Windows.old",
            r"C:\Windows.old\Users",
            r"C:\Windows2\foo.txt",
            r"C:\Program Files2\app.exe",
            r"C:\Program Files (x86) Backup\app.exe",
            r"C:\ProgramDataBackup\cache.bin",
            r"C:\Users_backup\file.txt",
        ] {
            assert!(!crit(p), "false positive on segment boundary: {p}");
        }

        // Users root vs user subdir
        for p in [r"C:\Users", r"D:\Users\", "c:/users"] {
            assert!(crit(p), "expected critical Users root: {p}");
        }
        for p in [
            r"C:\Users\Alice",
            r"C:\Users\Alice\Downloads\big.iso",
            r"D:\Users\Bob\AppData\Local\Temp\scratch.txt",
        ] {
            assert!(!crit(p), "expected non-critical user subpath: {p}");
        }

        // Traversal resolution
        assert!(crit(r"C:\Temp\..\Windows\System32"));
        assert!(!crit(r"C:\Windows\..\Temp\scratch.txt"));

        // Custom env locations (e.g. D:\WinNT)
        assert!(is_critical_windows_path_with_env(
            Path::new(r"D:\WinNT\System32"),
            Some(r"D:\WinNT"),
            Some(r"D:\Apps"),
            None,
            None,
        ));
        assert!(!is_critical_windows_path_with_env(
            Path::new(r"D:\WinNTBackup\old"),
            Some(r"D:\WinNT"),
            Some(r"D:\Apps"),
            None,
            None,
        ));

        // Win32 trailing dots & spaces on non-\\?\ DOS paths
        assert!(crit(r"C:\Windows."));
        assert!(crit(r"C:\Windows.\System32"));
        assert!(crit(r"D:\Windows . \System32."));
        assert!(!crit(r"C:\Windows.old."));
    }

    #[test]
    fn is_critical_windows_path_resolves_short_8_3_and_trailing_dot_aliases() {
        assert!(is_critical_windows_path(Path::new(r"C:\Windows.")));
        assert!(is_critical_windows_path(Path::new(r"C:\Windows.\System32")));

        if Path::new(r"C:\PROGRA~1").exists() {
            assert!(is_critical_windows_path(Path::new(r"C:\PROGRA~1")));
            assert!(is_critical_windows_path(Path::new(
                r"C:\PROGRA~1\Common Files"
            )));
            assert!(is_critical_windows_path(Path::new(
                r"C:\PROGRA~1\NonExistentSubdir"
            )));
        }
        if Path::new(r"C:\PROGRA~2").exists() {
            assert!(is_critical_windows_path(Path::new(r"C:\PROGRA~2")));
        }

        let temp_dir = std::env::temp_dir();
        assert!(!is_critical_windows_path(&temp_dir));
        assert!(!is_critical_windows_path(
            &temp_dir.join("NonExistentChild")
        ));
    }
}
