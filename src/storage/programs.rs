use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::platform::win_util::{expand_env_strings, to_wide_null, wide_slice_to_string};

use super::model::{InstalledProgram, ProgramEvent};

const KNOWN_EXE_EXTS: [&str; 5] = [".exe", ".bat", ".cmd", ".com", ".msi"];

pub fn decode_reg_string_value(buf: &[u16], reg_type: u32) -> Option<String> {
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }
    let decoded = wide_slice_to_string(buf);
    let value = if reg_type == REG_EXPAND_SZ {
        expand_env_strings(&decoded)
    } else {
        decoded
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

pub fn format_install_date(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let year: u32 = trimmed[0..4].parse().ok()?;
        let month: u32 = trimmed[4..6].parse().ok()?;
        let day: u32 = trimmed[6..8].parse().ok()?;
        if year >= 1970 && (1..=12).contains(&month) && (1..=31).contains(&day) {
            return Some(format!("{year:04}-{month:02}-{day:02}"));
        }
        return None;
    }
    if trimmed.chars().all(|c| c == '0' || c == '-') {
        return None;
    }
    Some(trimmed.to_owned())
}

fn is_launcher_exe(first: &str) -> bool {
    let base = first.rsplit(['\\', '/']).next().unwrap_or(first);
    base.eq_ignore_ascii_case("msiexec")
        || base.eq_ignore_ascii_case("msiexec.exe")
        || base.eq_ignore_ascii_case("rundll32")
        || base.eq_ignore_ascii_case("rundll32.exe")
}

fn starts_with_rooted_path(rest: &str) -> bool {
    let bytes = rest.as_bytes();
    (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/'))
        || rest.starts_with(r"\\")
}

fn find_unquoted_exe_split(s: &str) -> Option<usize> {
    let mut prev_ws = false;
    let mut last_match = None;
    for (idx, ch) in s.char_indices() {
        if ch == '"' {
            break;
        }
        if prev_ws && (ch == '/' || ch == '-') {
            break;
        }
        if prev_ws && last_match.is_some() && starts_with_rooted_path(&s[idx..]) {
            break;
        }
        for ext in KNOWN_EXE_EXTS {
            let end = idx + ext.len();
            if end <= s.len() && s.is_char_boundary(end) && s[idx..end].eq_ignore_ascii_case(ext) {
                let next_ok =
                    end == s.len() || s[end..].chars().next().is_some_and(char::is_whitespace);
                if next_ok {
                    if is_launcher_exe(&s[..end]) {
                        return Some(end);
                    }
                    last_match = Some(end);
                }
            }
        }
        prev_ws = ch.is_whitespace();
    }
    last_match
}

fn tokenize_windows_args(rest: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut in_token = false;
    let mut chars = rest.chars().peekable();

    while let Some(ch) = chars.next() {
        if !in_quotes && ch.is_whitespace() {
            if in_token {
                args.push(std::mem::take(&mut current));
                in_token = false;
            }
            continue;
        }

        if ch == '\\' {
            let mut bs_count = 1usize;
            while matches!(chars.peek(), Some('\\')) {
                chars.next();
                bs_count += 1;
            }
            if matches!(chars.peek(), Some('"')) {
                current.extend(std::iter::repeat_n('\\', bs_count / 2));
                chars.next(); // consume '"'
                in_token = true;
                if bs_count % 2 == 1 {
                    current.push('"');
                } else if in_quotes && matches!(chars.peek(), Some('"')) {
                    chars.next();
                    current.push('"');
                    in_quotes = false;
                } else {
                    in_quotes = !in_quotes;
                }
            } else {
                current.extend(std::iter::repeat_n('\\', bs_count));
                in_token = true;
            }
            continue;
        }

        if ch == '"' {
            in_token = true;
            if in_quotes && matches!(chars.peek(), Some('"')) {
                chars.next();
                current.push('"');
                in_quotes = false;
            } else {
                in_quotes = !in_quotes;
            }
            continue;
        }

        current.push(ch);
        in_token = true;
    }

    if in_token {
        args.push(current);
    }

    args
}

pub fn parse_uninstall_command(raw: &str) -> Option<(String, Vec<String>)> {
    let s = raw.trim();
    if s.is_empty() || s.chars().any(char::is_control) {
        return None;
    }

    let (exe, rest) = if let Some(after_double) = s.strip_prefix("\"\"") {
        let close_idx = after_double.find("\"\"")?;
        let exe = &after_double[..close_idx];
        if exe.trim().is_empty() || exe.contains('"') {
            return None;
        }
        (exe, &after_double[close_idx + 2..])
    } else if let Some(after_open) = s.strip_prefix('"') {
        let close_idx = after_open.find('"')?;
        let exe = &after_open[..close_idx];
        if exe.trim().is_empty() {
            return None;
        }
        (exe, &after_open[close_idx + 1..])
    } else if let Some(ws_idx) = s.find(char::is_whitespace) {
        let first = &s[..ws_idx];
        if is_launcher_exe(first) {
            (first, &s[ws_idx..])
        } else if let Some(split_at) = find_unquoted_exe_split(s) {
            (&s[..split_at], &s[split_at..])
        } else {
            (first, &s[ws_idx..])
        }
    } else {
        (s, "")
    };

    if exe.ends_with('\\') || exe.ends_with('/') {
        return None;
    }

    Some((exe.to_owned(), tokenize_windows_args(rest)))
}

pub fn uninstall_program(cmd_line: &str) -> Result<(), String> {
    let (exe, args) = parse_uninstall_command(cmd_line)
        .ok_or_else(|| "Invalid or empty uninstall command.".to_owned())?;

    if exe.ends_with('\\') || exe.ends_with('/') || Path::new(&exe).is_dir() {
        return Err("Invalid uninstall command: executable path is a directory.".to_owned());
    }

    let mut cmd = std::process::Command::new(&exe);
    cmd.args(&args);

    let exe_lower = exe.to_ascii_lowercase();
    let base_lower = Path::new(&exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if exe_lower.ends_with(".bat")
        || exe_lower.ends_with(".cmd")
        || base_lower == "cmd.exe"
        || base_lower == "cmd"
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let status = cmd
        .status()
        .map_err(|e| format!("Failed to launch uninstaller: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "Uninstaller exited with status {}",
            status.code().unwrap_or(-1)
        ))
    }
}

fn read_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide_null(name);
    let mut ty = 0u32;
    let mut bytes = 0u32;
    // SAFETY: `hkey` is a valid open registry key; `wname` is NUL-terminated UTF-16 and `ty`/`bytes` are valid out-pointers.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            std::ptr::null_mut(),
            &mut bytes,
        )
    };
    if rc != ERROR_SUCCESS || bytes == 0 || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }

    let mut buf = vec![0u16; (bytes as usize).div_ceil(2) + 1];
    let mut actual = (buf.len() * 2) as u32;
    // SAFETY: `hkey` is a valid open registry key; `buf` is allocated for `actual` bytes.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut actual,
        )
    };
    if rc != ERROR_SUCCESS || (ty != REG_SZ && ty != REG_EXPAND_SZ) {
        return None;
    }

    let u16_len = (actual as usize / 2).min(buf.len());
    decode_reg_string_value(&buf[..u16_len], ty)
}

fn read_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide_null(name);
    let mut ty = 0u32;
    let mut val = 0u32;
    let mut bytes = std::mem::size_of::<u32>() as u32;
    // SAFETY: `hkey` is a valid open registry key; `val` is a 4-byte `u32` matching `bytes`.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            (&mut val as *mut u32).cast(),
            &mut bytes,
        )
    };
    if rc == ERROR_SUCCESS && ty == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

pub fn load_installed_programs() -> Vec<InstalledProgram> {
    let roots: [(HKEY, &str, &'static str); 3] = [
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "System (64-bit)",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "System (32-bit)",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "Current User",
        ),
    ];

    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for (hive, subkey, source) in roots {
        let wsub = to_wide_null(subkey);
        let mut hroot: HKEY = std::ptr::null_mut();
        // SAFETY: `hive` is a predefined HKEY constant; `wsub` is NUL-terminated UTF-16 and `hroot` is a valid out-pointer.
        let rc = unsafe { RegOpenKeyExW(hive, wsub.as_ptr(), 0, KEY_READ, &mut hroot) };
        if rc != ERROR_SUCCESS || hroot.is_null() {
            continue;
        }

        let mut idx = 0u32;
        let mut name_buf = [0u16; 512];
        loop {
            let mut name_len = name_buf.len() as u32;
            // SAFETY: `hroot` is an open registry key and `name_buf` is a 512-element writable `u16` buffer.
            let rc = unsafe {
                RegEnumKeyExW(
                    hroot,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            idx += 1;
            if rc != ERROR_SUCCESS {
                break;
            }

            let subkey_len = (name_len as usize).min(name_buf.len());
            let subkey_name = wide_slice_to_string(&name_buf[..subkey_len]);

            let mut happ: HKEY = std::ptr::null_mut();
            // SAFETY: `hroot` is an open registry key and `name_buf` holds a NUL-terminated subkey name from `RegEnumKeyExW`.
            let rc_open =
                unsafe { RegOpenKeyExW(hroot, name_buf.as_ptr(), 0, KEY_READ, &mut happ) };
            if rc_open != ERROR_SUCCESS || happ.is_null() {
                continue;
            }

            let display_name = read_reg_string(happ, "DisplayName");
            let uninstall_cmd = read_reg_string(happ, "UninstallString").unwrap_or_default();
            let quiet_uninstall_cmd =
                read_reg_string(happ, "QuietUninstallString").unwrap_or_default();

            if let Some(name) = display_name {
                if !uninstall_cmd.is_empty() || !quiet_uninstall_cmd.is_empty() {
                    let version = read_reg_string(happ, "DisplayVersion").unwrap_or_default();
                    let dedup_key = (name.to_ascii_lowercase(), version.to_ascii_lowercase());
                    if seen.insert(dedup_key) {
                        let publisher = read_reg_string(happ, "Publisher").unwrap_or_default();
                        let install_date = read_reg_string(happ, "InstallDate")
                            .as_deref()
                            .and_then(format_install_date);
                        let estimated_size_kb =
                            read_reg_dword(happ, "EstimatedSize").unwrap_or(0) as u64;
                        let install_location =
                            read_reg_string(happ, "InstallLocation").unwrap_or_default();
                        let is_system_component =
                            read_reg_dword(happ, "SystemComponent").unwrap_or(0) == 1;

                        out.push(InstalledProgram {
                            id: format!("{source}:{subkey_name}"),
                            name,
                            publisher,
                            version,
                            install_date,
                            estimated_size_kb,
                            install_location,
                            uninstall_cmd,
                            quiet_uninstall_cmd,
                            source,
                            is_system_component,
                        });
                    }
                }
            }

            // SAFETY: `happ` is an open registry key handle owned by this loop iteration.
            unsafe {
                RegCloseKey(happ);
            }
        }

        // SAFETY: `hroot` is an open registry key handle owned by this loop iteration.
        unsafe {
            RegCloseKey(hroot);
        }
    }

    out.sort_by(|a, b| {
        b.estimated_size_kb.cmp(&a.estimated_size_kb).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    out
}

pub fn spawn_load_programs(tx: Sender<ProgramEvent>, repaint: Option<Arc<dyn Fn() + Send + Sync>>) {
    std::thread::Builder::new()
        .name("load-programs".into())
        .spawn(move || {
            let list = load_installed_programs();
            let _ = tx.send(ProgramEvent::Loaded(list));
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}

pub fn spawn_uninstall(
    name: String,
    cmd_line: String,
    tx: Sender<ProgramEvent>,
    repaint: Option<Arc<dyn Fn() + Send + Sync>>,
) {
    std::thread::Builder::new()
        .name("run-uninstall".into())
        .spawn(move || {
            let res = uninstall_program(&cmd_line);
            let _ = tx.send(ProgramEvent::UninstallFinished { name, result: res });
            let list = load_installed_programs();
            let _ = tx.send(ProgramEvent::Loaded(list));
            if let Some(r) = repaint {
                r();
            }
        })
        .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_reg_string_value_handles_expand_sz_vs_sz_and_nul() {
        let raw = r"%SystemRoot%\System32\uninst.exe";
        let wide = to_wide_null(raw);
        let expanded = decode_reg_string_value(&wide, REG_EXPAND_SZ).expect("should decode");
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            assert_eq!(expanded, format!(r"{sys_root}\System32\uninst.exe"));
        }

        // REG_SZ must NOT expand environment placeholders
        let literal = decode_reg_string_value(&wide, REG_SZ).expect("should decode");
        assert_eq!(literal, raw);

        // Embedded NUL truncates cleanly
        let mut with_nul: Vec<u16> = "  hello  ".encode_utf16().collect();
        with_nul.push(0);
        with_nul.extend("garbage".encode_utf16());
        assert_eq!(
            decode_reg_string_value(&with_nul, REG_SZ).as_deref(),
            Some("hello")
        );

        // Whitespace-only or unsupported reg_type returns None
        let ws = to_wide_null("   \t ");
        assert_eq!(decode_reg_string_value(&ws, REG_SZ), None);
        assert_eq!(decode_reg_string_value(&wide, REG_DWORD), None);
    }

    #[test]
    fn parse_uninstall_command_handles_quoted_unquoted_msiexec_and_malformed() {
        // Quoted exe with spaces + args
        let (exe, args) =
            parse_uninstall_command(r#""C:\Program Files\My App\uninst.exe" /S --quiet"#)
                .expect("quoted exe with args");
        assert_eq!(exe, r"C:\Program Files\My App\uninst.exe");
        assert_eq!(args, vec!["/S", "--quiet"]);

        // Quoted exe without args
        let (exe, args) = parse_uninstall_command(r#"  "C:\Program Files\App\uninst.exe"  "#)
            .expect("quoted exe only");
        assert_eq!(exe, r"C:\Program Files\App\uninst.exe");
        assert!(args.is_empty());

        // Unquoted path with spaces + args
        let (exe, args) = parse_uninstall_command(r"C:\Program Files\My App\uninst.exe /S")
            .expect("unquoted exe with spaces");
        assert_eq!(exe, r"C:\Program Files\My App\uninst.exe");
        assert_eq!(args, vec!["/S"]);

        // Unquoted .bat with spaces + hyphenated arg
        let (exe, args) =
            parse_uninstall_command(r"C:\Program Files (x86)\Vendor\clean.bat -silent")
                .expect("unquoted bat with spaces");
        assert_eq!(exe, r"C:\Program Files (x86)\Vendor\clean.bat");
        assert_eq!(args, vec!["-silent"]);

        // Unquoted path with UTF-8 multi-byte chars and spaces
        let (exe, args) = parse_uninstall_command(r"C:\Program Files\日本語\uninst.exe /S")
            .expect("utf8 unquoted path");
        assert_eq!(exe, r"C:\Program Files\日本語\uninst.exe");
        assert_eq!(args, vec!["/S"]);

        // msiexec variants (including unquoted .msi arg after msiexec!)
        let (exe, args) =
            parse_uninstall_command("msiexec.exe /I{12345678-ABCD-1234-ABCD-1234567890AB} /qn")
                .expect("msiexec.exe");
        assert_eq!(exe, "msiexec.exe");
        assert_eq!(
            args,
            vec!["/I{12345678-ABCD-1234-ABCD-1234567890AB}", "/qn"]
        );

        let (exe, args) = parse_uninstall_command(r"C:\Windows\System32\msiexec /X {GUID} /qn")
            .expect("full path msiexec without ext");
        assert_eq!(exe, r"C:\Windows\System32\msiexec");
        assert_eq!(args, vec!["/X", "{GUID}", "/qn"]);

        let (exe, args) =
            parse_uninstall_command(r"C:\Windows\System32\msiexec /i C:\My Folder\pkg.msi")
                .expect("msiexec with .msi argument must not capture .msi as exe");
        assert_eq!(exe, r"C:\Windows\System32\msiexec");
        assert_eq!(args, vec!["/i", r"C:\My", r"Folder\pkg.msi"]);

        let (exe, args) =
            parse_uninstall_command(r#"C:\Windows\System32\msiexec "C:\My Folder\pkg.msi" /qn"#)
                .expect("msiexec with quoted .msi argument");
        assert_eq!(exe, r"C:\Windows\System32\msiexec");
        assert_eq!(args, vec![r"C:\My Folder\pkg.msi", "/qn"]);

        // Embedded & escaped quotes in args (CommandLineToArgvW rules)
        let (exe, args) = parse_uninstall_command(
            r#""C:\App\uninst.exe" /DIR="C:\Program Files\My App" /MSG="say \"hi\"" /EMPTY="""#,
        )
        .expect("embedded and escaped quotes");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(
            args,
            vec![
                r"/DIR=C:\Program Files\My App",
                r#"/MSG=say "hi""#,
                "/EMPTY="
            ]
        );

        // Trailing backslash before closing quote
        let (exe, args) = parse_uninstall_command(r#""C:\App\uninst.exe" /P="C:\Dir\\" /S"#)
            .expect("escaped backslash before closing quote");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec![r"/P=C:\Dir\", "/S"]);

        // Malformed / empty / unclosed quote / directory paths
        assert_eq!(parse_uninstall_command(""), None);
        assert_eq!(parse_uninstall_command("   \t\n "), None);
        assert_eq!(parse_uninstall_command(r#""""#), None);
        assert_eq!(parse_uninstall_command(r#"""""#), None);
        assert_eq!(parse_uninstall_command(r#""  " /S"#), None);
        assert_eq!(
            parse_uninstall_command(r#""C:\Program Files\uninst.exe"#),
            None
        );
        assert_eq!(parse_uninstall_command(r#""C:\App\" /S"#), None);
        assert_eq!(parse_uninstall_command(r#""C:\App/" /S"#), None);
        assert_eq!(parse_uninstall_command(r"C:\App\ /S"), None);
        assert_eq!(parse_uninstall_command(r#"""C:\App\"" /S"#), None);
    }

    #[test]
    fn parse_uninstall_command_handles_doubled_quotes_and_unquoted_edge_cases() {
        // Win32 CommandLineToArgvW doubled-quote semantics inside quoted arguments
        let (exe, args) = parse_uninstall_command(r#""C:\App\uninst.exe" /A="foo""bar" /S"#)
            .expect("doubled quote inside quoted arg");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec![r#"/A=foo"bar /S"#]);

        let (exe, args) =
            parse_uninstall_command(r#""C:\App\uninst.exe" """ /S"#).expect("triple quote arg");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec![r#"""#, "/S"]);

        let (exe, args) = parse_uninstall_command(r#""C:\App\uninst.exe" /P="C:\Dir\\""more" /S"#)
            .expect("even backslashes before doubled quote");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec![r#"/P=C:\Dir\"more /S"#]);

        let (exe, args) = parse_uninstall_command(r#""C:\App\uninst.exe" /MSG="say ""hi""" /S"#)
            .expect("nested doubled quotes");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec![r#"/MSG=say "hi""#, "/S"]);

        let (exe, args) =
            parse_uninstall_command(r#""C:\App\uninst.exe" """#).expect("empty quoted arg");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec![""]);

        // Unquoted relative path with spaces
        let (exe, args) =
            parse_uninstall_command(r"my folder\uninst.exe /S").expect("relative path with spaces");
        assert_eq!(exe, r"my folder\uninst.exe");
        assert_eq!(args, vec!["/S"]);

        // Directory name containing ".exe " before actual executable
        let (exe, args) = parse_uninstall_command(r"C:\My.exe Folder\uninst.exe /S")
            .expect("dir name containing .exe before space");
        assert_eq!(exe, r"C:\My.exe Folder\uninst.exe");
        assert_eq!(args, vec!["/S"]);

        // Launcher executables split immediately even if .msi appears later
        let (exe, args) = parse_uninstall_command(r"msiexec /i C:\My Folder\pkg.msi")
            .expect("bare msiexec with unquoted .msi arg");
        assert_eq!(exe, "msiexec");
        assert_eq!(args, vec!["/i", r"C:\My", r"Folder\pkg.msi"]);

        let (exe, args) = parse_uninstall_command(
            r"C:\Windows\System32\rundll32.exe advpack.dll,LaunchINFSection C:\My Folder\x.inf",
        )
        .expect("rundll32 splits immediately");
        assert_eq!(exe, r"C:\Windows\System32\rundll32.exe");
        assert_eq!(
            args,
            vec!["advpack.dll,LaunchINFSection", r"C:\My", r"Folder\x.inf"]
        );

        // Doubled outer quotes wrapping executable path
        let (exe, args) =
            parse_uninstall_command(r#"""C:\App\uninst.exe"" /S"#).expect("doubled outer quotes");
        assert_eq!(exe, r"C:\App\uninst.exe");
        assert_eq!(args, vec!["/S"]);

        // Unquoted executable followed by unquoted drive-rooted or UNC path argument
        let (exe, args) =
            parse_uninstall_command(r"C:\Program Files\App\uninst.exe C:\Other\helper.exe")
                .expect("unquoted exe followed by unquoted exe arg");
        assert_eq!(exe, r"C:\Program Files\App\uninst.exe");
        assert_eq!(args, vec![r"C:\Other\helper.exe"]);

        let (exe, args) = parse_uninstall_command(r"C:\My Tools\msiexec.exe C:\MyApp\setup.msi")
            .expect("unquoted msiexec followed by unquoted msi arg");
        assert_eq!(exe, r"C:\My Tools\msiexec.exe");
        assert_eq!(args, vec![r"C:\MyApp\setup.msi"]);

        let (exe, args) = parse_uninstall_command(r"C:\My Tools\msiexec.exe my folder\setup.msi")
            .expect("unquoted msiexec followed by relative msi arg");
        assert_eq!(exe, r"C:\My Tools\msiexec.exe");
        assert_eq!(args, vec!["my", r"folder\setup.msi"]);

        let (exe, args) =
            parse_uninstall_command(r"C:\My Tools\uninst.exe \\server\share\helper.exe")
                .expect("unquoted exe followed by UNC exe arg");
        assert_eq!(exe, r"C:\My Tools\uninst.exe");
        assert_eq!(args, vec![r"\\server\share\helper.exe"]);

        let (exe, args) = parse_uninstall_command(r"C:\My Tools\uninst.exe D:/Other/helper.exe")
            .expect("unquoted exe followed by forward-slash drive arg");
        assert_eq!(exe, r"C:\My Tools\uninst.exe");
        assert_eq!(args, vec!["D:/Other/helper.exe"]);

        assert_eq!(parse_uninstall_command(r#""""""#), None);
    }

    #[test]
    fn format_install_date_normalizes_and_filters_invalid() {
        assert_eq!(
            format_install_date("20240315").as_deref(),
            Some("2024-03-15")
        );
        assert_eq!(
            format_install_date(" 2024-03-15 ").as_deref(),
            Some("2024-03-15")
        );
        assert_eq!(format_install_date(""), None);
        assert_eq!(format_install_date("   "), None);
        assert_eq!(format_install_date("00000000"), None);
        assert_eq!(format_install_date("20241301"), None);
        assert_eq!(format_install_date("19691231"), None);
    }

    #[test]
    fn uninstall_program_rejects_malformed_and_missing_executables() {
        let empty_err = uninstall_program("   ").unwrap_err();
        assert!(empty_err.contains("Invalid or empty"), "got: {empty_err}");

        let unclosed_err = uninstall_program(r#""C:\Program Files\uninst.exe"#).unwrap_err();
        assert!(
            unclosed_err.contains("Invalid or empty"),
            "got: {unclosed_err}"
        );

        let missing_err = uninstall_program(
            r#""C:\__nonexistent_uninstall_dir__\definitely_missing_uninstaller_xyz.exe" /S"#,
        )
        .unwrap_err();
        assert!(
            missing_err.starts_with("Failed to launch uninstaller:"),
            "got: {missing_err}"
        );
    }

    #[test]
    fn load_installed_programs_assigns_non_empty_unique_ids() {
        let programs = load_installed_programs();
        let mut ids = HashSet::with_capacity(programs.len());
        for p in &programs {
            assert!(!p.id.is_empty(), "program {} has empty id", p.name);
            assert!(
                p.id.contains(':'),
                "program {} id `{}` missing source separator",
                p.name,
                p.id
            );
            assert!(
                ids.insert(p.id.clone()),
                "duplicate program id found: {}",
                p.id
            );
        }
    }

    #[test]
    fn test_parse_uninstall_rejects_control_chars() {
        assert_eq!(parse_uninstall_command("C:\\app\\unins.exe\n/S"), None);
        assert_eq!(parse_uninstall_command("C:\\app\\unins.exe\r/S"), None);
        assert_eq!(parse_uninstall_command("C:\\app\\unins.exe\0/S"), None);
    }

    #[test]
    fn test_parse_uninstall_rejects_bare_dir_and_empty_exe() {
        assert_eq!(
            parse_uninstall_command("\"C:\\Program Files\\App\\\" /S"),
            None
        );
        assert_eq!(parse_uninstall_command("\"\" /S"), None);
        assert_eq!(
            parse_uninstall_command(r#""C:\Program Files\My App\unins.exe" /S"#),
            Some((
                r"C:\Program Files\My App\unins.exe".to_owned(),
                vec!["/S".to_owned()]
            ))
        );
        assert_eq!(
            parse_uninstall_command(r"C:\Program Files\My App\unins.exe /S"),
            Some((
                r"C:\Program Files\My App\unins.exe".to_owned(),
                vec!["/S".to_owned()]
            ))
        );
    }
}
