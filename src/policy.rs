use crate::model::TerminationPolicy;

const KERNEL_MINIMAL_NAMES: &[&str] = &[
    "registry",
    "secure system",
    "memcompression",
    "memory compression",
    "smss.exe",
];

const SESSION0_CORE_NAMES: &[&str] = &[
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "fontdrvhost.exe",
];

const INTERACTIVE_CORE_NAMES: &[&str] = &["csrss.exe", "winlogon.exe", "fontdrvhost.exe"];

const WARN_STRONG_NAMES: &[&str] = &[
    "dwm.exe",
    "explorer.exe",
    "applicationframehost.exe",
    "svchost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
];

/// Checks whether a DOS (`C:\Windows\System32\...`) or NT (`\Device\HarddiskVolume3\Windows\System32\...`)
/// path points inside `\Windows\System32\`.
pub fn is_in_windows_system32(path: &str) -> bool {
    let normalized = path.replace('/', "\\").to_ascii_lowercase();
    normalized.contains("\\windows\\system32\\")
}

/// Evaluates the 3-tier safety guardrail for process throttling or termination.
pub fn evaluate_policy(
    pid: u32,
    ppid: u32,
    session_id: u32,
    self_pid: u32,
    name: &str,
    exe_path: Option<&str>,
    is_critical: Option<bool>,
) -> TerminationPolicy {
    if pid == self_pid || pid == 0 || pid == 4 || is_critical == Some(true) {
        return TerminationPolicy::Blocked;
    }

    let lower = name.to_ascii_lowercase();

    // Narrow kernel-minimal check so Hyper-V/WSL2 `vmmem` / `vmmemWSL` (ppid == 4) remain controllable.
    if ppid == 4 && session_id == 0 && KERNEL_MINIMAL_NAMES.contains(&lower.as_str()) {
        return TerminationPolicy::Blocked;
    }

    let is_core_name = if session_id == 0 {
        SESSION0_CORE_NAMES.contains(&lower.as_str())
    } else {
        INTERACTIVE_CORE_NAMES.contains(&lower.as_str())
    };

    if is_core_name {
        // Only unlock lookalikes if a readable path proves they reside outside \Windows\System32\.
        match exe_path {
            Some(path) if !is_in_windows_system32(path) => {}
            _ => return TerminationPolicy::Blocked,
        }
    }

    if WARN_STRONG_NAMES.contains(&lower.as_str()) {
        return TerminationPolicy::WarnStrong;
    }

    TerminationPolicy::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_self_idle_system_and_critical() {
        assert_eq!(
            evaluate_policy(1234, 500, 1, 1234, "perfmon-rs.exe", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(0, 0, 0, 1234, "System Idle Process", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(4, 0, 0, 1234, "System", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(999, 500, 1, 1234, "custom.exe", None, Some(true)),
            TerminationPolicy::Blocked
        );
    }

    #[test]
    fn blocks_kernel_minimal_but_allows_vmmem() {
        for name in [
            "Registry",
            "Secure System",
            "MemCompression",
            "Memory Compression",
            "smss.exe",
        ] {
            assert_eq!(
                evaluate_policy(100, 4, 0, 1234, name, None, None),
                TerminationPolicy::Blocked,
                "{name} should be blocked"
            );
        }
        assert_eq!(
            evaluate_policy(555, 4, 0, 1234, "vmmemWSL", None, None),
            TerminationPolicy::Allowed
        );
        assert_eq!(
            evaluate_policy(556, 4, 0, 1234, "vmmem", None, None),
            TerminationPolicy::Allowed
        );
    }

    #[test]
    fn blocks_core_os_without_path_and_unlocks_outside_system32() {
        assert_eq!(
            evaluate_policy(600, 4, 0, 1234, "lsass.exe", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(601, 500, 1, 1234, "winlogon.exe", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(
                602,
                500,
                1,
                1234,
                "csrss.exe",
                Some(r"\Device\HarddiskVolume3\Windows\System32\csrss.exe"),
                None
            ),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(
                603,
                500,
                1,
                1234,
                "csrss.exe",
                Some(r"C:\Users\DemoUser\Downloads\csrss.exe"),
                None
            ),
            TerminationPolicy::Allowed
        );
    }

    #[test]
    fn warns_strongly_on_shell_and_dwm() {
        assert_eq!(
            evaluate_policy(800, 500, 1, 1234, "dwm.exe", None, None),
            TerminationPolicy::WarnStrong
        );
        assert_eq!(
            evaluate_policy(801, 500, 1, 1234, "explorer.exe", None, None),
            TerminationPolicy::WarnStrong
        );
        assert_eq!(
            evaluate_policy(802, 500, 1, 1234, "ApplicationFrameHost.exe", None, None),
            TerminationPolicy::WarnStrong
        );
    }

    #[test]
    fn blocks_session0_core_services_regardless_of_path_presence() {
        for name in [
            "services.exe",
            "wininit.exe",
            "lsaiso.exe",
            "fontdrvhost.exe",
        ] {
            assert_eq!(
                evaluate_policy(700, 500, 0, 1234, name, None, None),
                TerminationPolicy::Blocked,
                "{name} in session 0 with no path should be blocked"
            );
            assert_eq!(
                evaluate_policy(
                    701,
                    500,
                    0,
                    1234,
                    name,
                    Some(r"C:\Windows\System32\svchost.exe"),
                    None
                ),
                TerminationPolicy::Blocked,
                "{name} in session 0 inside System32 should be blocked"
            );
        }
    }

    #[test]
    fn normalized_system_root_path_matches_system32_policy() {
        let dos = crate::platform::win_util::map_nt_path_with_devices(
            r"\SystemRoot\System32\smss.exe",
            Some(r"C:\Windows"),
            &[],
        )
        .expect("SystemRoot path should normalize");
        assert_eq!(dos, r"C:\Windows\System32\smss.exe");
        assert!(is_in_windows_system32(&dos));
        assert_eq!(
            evaluate_policy(702, 500, 0, 1234, "smss.exe", Some(&dos), None),
            TerminationPolicy::Blocked
        );
    }
}
