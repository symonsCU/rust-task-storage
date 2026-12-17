use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{FILETIME, HWND};
use windows_sys::Win32::Graphics::Dwm::{
    DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_ROUND,
};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Encodes a Rust `&str` as a NUL-terminated UTF-16 buffer for Win32 `*W` APIs.
pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a UTF-16 slice up to the first NUL terminator (or the end of the slice).
pub fn wide_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// Converts a Win32 `FILETIME` into a 64-bit count of 100-nanosecond intervals.
pub fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

/// Expands `%VAR%` environment placeholders using `std::env::var` (case-insensitive on Windows).
/// Undefined variables and unclosed `%` sequences are preserved verbatim.
pub fn expand_env_strings(input: &str) -> String {
    if !input.contains('%') {
        return input.to_owned();
    }

    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 1..];
        let Some(end) = after_open.find('%') else {
            out.push('%');
            out.push_str(after_open);
            rest = "";
            break;
        };

        let var_name = &after_open[..end];
        if !var_name.is_empty() {
            if let Ok(val) = std::env::var(var_name) {
                out.push_str(&val);
            } else {
                out.push('%');
                out.push_str(var_name);
                out.push('%');
            }
        } else {
            out.push_str("%%");
        }
        rest = &after_open[end + 1..];
    }

    out.push_str(rest);
    out
}

/// Pure, unit-testable NT device path -> DOS path mapper.
pub fn map_nt_path_with_devices(
    nt_path: &str,
    system_root: Option<&str>,
    devices: &[(String, String)],
) -> Option<String> {
    if nt_path.is_empty() {
        return None;
    }

    // \??\UNC\server\share\... -> \\server\share\...
    if nt_path.len() >= 8
        && nt_path.is_char_boundary(8)
        && nt_path[..8].eq_ignore_ascii_case(r"\??\UNC\")
    {
        return Some(format!(r"\\{}", &nt_path[8..]));
    }

    // \??\C:\... -> C:\...
    if nt_path.len() >= 6
        && nt_path.is_char_boundary(4)
        && nt_path[..4].eq_ignore_ascii_case(r"\??\")
    {
        let rest = &nt_path[4..];
        let bytes = rest.as_bytes();
        if bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] == b'\\')
        {
            return Some(rest.to_owned());
        }
    }

    // \SystemRoot\... -> C:\Windows\...
    const SYS_ROOT: &str = r"\SystemRoot";
    if nt_path.len() >= SYS_ROOT.len()
        && nt_path.is_char_boundary(SYS_ROOT.len())
        && nt_path[..SYS_ROOT.len()].eq_ignore_ascii_case(SYS_ROOT)
        && (nt_path.len() == SYS_ROOT.len() || nt_path.as_bytes()[SYS_ROOT.len()] == b'\\')
    {
        if let Some(root) = system_root.filter(|r| !r.is_empty()) {
            let trimmed = root.trim_end_matches('\\');
            return Some(format!("{trimmed}{}", &nt_path[SYS_ROOT.len()..]));
        }
    }

    // \Device\Mup\server\share\... -> \\server\share\...
    const MUP_PREFIX: &str = r"\Device\Mup\";
    if nt_path.len() >= MUP_PREFIX.len()
        && nt_path.is_char_boundary(MUP_PREFIX.len())
        && nt_path[..MUP_PREFIX.len()].eq_ignore_ascii_case(MUP_PREFIX)
    {
        return Some(format!(r"\\{}", &nt_path[MUP_PREFIX.len()..]));
    }

    // Match longest device prefix with an explicit `\` (or end-of-string) boundary so
    // `\Device\HarddiskVolume1` never falsely matches `\Device\HarddiskVolume10\...`.
    let mut best_match: Option<(&str, &str)> = None;
    for (drive_prefix, device_prefix) in devices {
        if device_prefix.is_empty() || nt_path.len() < device_prefix.len() {
            continue;
        }
        let plen = device_prefix.len();
        if !nt_path.is_char_boundary(plen) {
            continue;
        }
        if nt_path[..plen].eq_ignore_ascii_case(device_prefix)
            && (nt_path.len() == plen || nt_path.as_bytes()[plen] == b'\\')
        {
            let replace = best_match.is_none_or(|(_, prev_dev)| plen > prev_dev.len());
            if replace {
                best_match = Some((drive_prefix.as_str(), device_prefix.as_str()));
            }
        }
    }

    best_match.map(|(drive, dev)| format!("{drive}{}", &nt_path[dev.len()..]))
}

/// Converts an NT object path (e.g. `\Device\HarddiskVolume3\Windows\System32\svchost.exe`)
/// into a Win32 DOS path (`C:\Windows\System32\svchost.exe`), returning `None` if unmapped.
pub fn nt_path_to_dos_path(nt_path: &str) -> Option<String> {
    if nt_path.is_empty() {
        return None;
    }

    // SAFETY: `GetLogicalDrives` takes no pointers and returns a bitmask of available drive letters.
    let drive_mask = unsafe { GetLogicalDrives() };
    let mut devices = Vec::new();
    let mut buf = [0u16; 512];

    for bit in 0..26u32 {
        if (drive_mask & (1 << bit)) == 0 {
            continue;
        }
        let letter = (b'A' + bit as u8) as char;
        let drive_str = format!("{letter}:");
        let drive_w = to_wide_null(&drive_str);
        // SAFETY: `drive_w` is NUL-terminated UTF-16 and `buf` has length `buf.len()` in `u16` elements.
        let len = unsafe { QueryDosDeviceW(drive_w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 {
            let target = wide_slice_to_string(&buf[..len as usize]);
            if !target.is_empty() {
                devices.push((drive_str, target));
            }
        }
    }

    let sys_root = std::env::var("SystemRoot").ok();
    map_nt_path_with_devices(nt_path, sys_root.as_deref(), &devices)
}

/// Opens a file or folder in Windows Explorer, optionally highlighting the target item (`/select`).
pub fn open_in_explorer(path: &str, select_file: bool) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Cannot open empty path in Explorer.".to_owned());
    }

    let arg = if select_file {
        format!("/select,\"{trimmed}\"")
    } else {
        format!("\"{trimmed}\"")
    };

    let verb = to_wide_null("open");
    let file = to_wide_null("explorer.exe");
    let params = to_wide_null(&arg);

    // SAFETY: `verb`, `file`, and `params` are NUL-terminated UTF-16 strings valid for the call.
    let ret = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (ret as isize) > 32 {
        Ok(())
    } else {
        Err(format!("Failed to open Explorer (code {}).", ret as isize))
    }
}

/// Enables Windows 11 dark titlebar and rounded corners on the given Win32 `HWND`.
pub fn apply_win11_dwm_chrome(hwnd: isize) {
    if hwnd == 0 {
        return;
    }
    let dark: i32 = 1;
    let round: i32 = DWMWCP_ROUND;
    // SAFETY: `hwnd` is non-zero; `dark` and `round` are valid `i32` values matching `size_of::<i32>()`.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd as HWND,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&dark as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd as HWND,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&round as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_round_trip_and_nul_truncation() {
        let w = to_wide_null("C:\\Windows\\notepad.exe");
        assert_eq!(*w.last().unwrap(), 0);
        assert_eq!(wide_slice_to_string(&w), "C:\\Windows\\notepad.exe");

        let embedded = ['a' as u16, 'b' as u16, 0, 'c' as u16, 0];
        assert_eq!(wide_slice_to_string(&embedded), "ab");
        assert_eq!(wide_slice_to_string(&[]), "");
    }

    #[test]
    fn filetime_combines_high_and_low_words() {
        let ft = FILETIME {
            dwLowDateTime: 0x89AB_CDEF,
            dwHighDateTime: 0x0123_4567,
        };
        assert_eq!(filetime_to_u64(ft), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn expand_env_strings_handles_defined_missing_and_unclosed() {
        assert_eq!(expand_env_strings("plain\\path.exe"), "plain\\path.exe");
        assert_eq!(
            expand_env_strings("%MISSING_VAR_XYZ_123%\\app.exe"),
            "%MISSING_VAR_XYZ_123%\\app.exe"
        );
        assert_eq!(expand_env_strings("unclosed%TRAILING"), "unclosed%TRAILING");
        assert_eq!(expand_env_strings("%%"), "%%");

        if let Ok(sys_root) = std::env::var("SystemRoot") {
            assert_eq!(
                expand_env_strings(r"%systemroot%\System32\cmd.exe"),
                format!(r"{sys_root}\System32\cmd.exe")
            );
            assert_eq!(
                expand_env_strings(r"%MISSING_XYZ_987%%SystemRoot%\notepad.exe"),
                format!(r"%MISSING_XYZ_987%{sys_root}\notepad.exe")
            );
        }
    }

    #[test]
    fn open_in_explorer_rejects_empty_path() {
        assert!(open_in_explorer("", true).is_err());
        assert!(open_in_explorer("   ", false).is_err());
    }

    #[test]
    fn map_nt_path_handles_volumes_boundaries_system_root_and_unc() {
        let devices = vec![
            ("C:".to_owned(), r"\Device\HarddiskVolume1".to_owned()),
            ("D:".to_owned(), r"\Device\HarddiskVolume10".to_owned()),
            ("E:".to_owned(), r"\Device\HarddiskVolume3".to_owned()),
        ];

        assert_eq!(
            map_nt_path_with_devices(
                r"\Device\HarddiskVolume3\Windows\System32\svchost.exe",
                Some(r"C:\Windows"),
                &devices,
            ),
            Some(r"E:\Windows\System32\svchost.exe".to_owned())
        );

        // Must check `\` boundary so HarddiskVolume1 never corrupts HarddiskVolume10
        assert_eq!(
            map_nt_path_with_devices(
                r"\Device\HarddiskVolume10\Tools\app.exe",
                Some(r"C:\Windows"),
                &devices,
            ),
            Some(r"D:\Tools\app.exe".to_owned())
        );

        assert_eq!(
            map_nt_path_with_devices(
                r"\SystemRoot\System32\smss.exe",
                Some(r"C:\Windows"),
                &devices,
            ),
            Some(r"C:\Windows\System32\smss.exe".to_owned())
        );
        assert_eq!(
            map_nt_path_with_devices(r"\??\D:\Tools\app.exe", None, &devices),
            Some(r"D:\Tools\app.exe".to_owned())
        );
        assert_eq!(
            map_nt_path_with_devices(r"\??\UNC\srv\share\file.exe", None, &devices),
            Some(r"\\srv\share\file.exe".to_owned())
        );
        assert_eq!(
            map_nt_path_with_devices(r"\Device\Mup\srv\share\file.exe", None, &devices),
            Some(r"\\srv\share\file.exe".to_owned())
        );
        assert_eq!(map_nt_path_with_devices("", None, &devices), None);
        assert_eq!(
            map_nt_path_with_devices(r"\Device\UnknownVolume\foo.exe", None, &devices),
            None
        );
    }

    #[test]
    fn map_nt_path_handles_utf8_multibyte_boundaries_without_panicking() {
        let devices = vec![("C:".to_owned(), r"\Device\HarddiskVolume1".to_owned())];
        let sys_root = Some(r"C:\Windows");

        assert_eq!(
            map_nt_path_with_devices(r"C:\中文\app.exe", sys_root, &devices),
            None
        );
        assert_eq!(nt_path_to_dos_path(r"C:\中文\app.exe"), None);

        assert_eq!(
            map_nt_path_with_devices(r"C:\ユーザー\app.exe", sys_root, &devices),
            None
        );
        assert_eq!(nt_path_to_dos_path(r"C:\ユーザー\app.exe"), None);

        assert_eq!(
            map_nt_path_with_devices(r"C:\😀\app.exe", sys_root, &devices),
            None
        );
        assert_eq!(nt_path_to_dos_path(r"C:\😀\app.exe"), None);

        assert_eq!(
            map_nt_path_with_devices(r"\??\C:\中文\app.exe", sys_root, &devices),
            Some(r"C:\中文\app.exe".to_owned())
        );
        assert_eq!(
            nt_path_to_dos_path(r"\??\C:\中文\app.exe"),
            Some(r"C:\中文\app.exe".to_owned())
        );

        assert_eq!(map_nt_path_with_devices("日本語", sys_root, &devices), None);
        assert_eq!(nt_path_to_dos_path("日本語"), None);

        assert_eq!(map_nt_path_with_devices("abあc", sys_root, &devices), None);
        assert_eq!(nt_path_to_dos_path("abあc"), None);
    }

    #[test]
    fn live_nt_path_to_dos_path_resolves_current_process() {
        let nt = crate::telemetry::nt_sys::query_process_image_path_nt(std::process::id())
            .expect("query_process_image_path_nt should resolve self");
        let dos = nt_path_to_dos_path(&nt).expect("nt_path_to_dos_path should resolve self");
        let bytes = dos.as_bytes();
        assert!(
            bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\',
            "expected DOS drive path, got {dos}"
        );
    }
}
