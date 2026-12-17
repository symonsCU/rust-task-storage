use std::collections::{HashMap, HashSet};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, HWND, LPARAM, LUID, TRUE};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    LUID_AND_ATTRIBUTES, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetPriorityClass, GetProcessTimes, IsProcessCritical,
    OpenProcess, OpenProcessToken, ProcessPowerThrottling, SetPriorityClass, SetProcessInformation,
    TerminateProcess, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS,
    PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION, PROCESS_TERMINATE,
};

const SYNCHRONIZE: u32 = 0x0010_0000;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassNameW, GetWindowThreadProcessId, PostMessageW, SW_SHOWNORMAL,
    WM_CLOSE,
};

use crate::model::{ActionOutcome, ProcessAction, ProcessKey, TerminationPolicy};
use crate::platform::win_util::{
    filetime_to_u64, nt_path_to_dos_path, open_in_explorer, to_wide_null, wide_slice_to_string,
};
use crate::policy::evaluate_policy;
use crate::telemetry::nt_sys::{
    query_all_processes, query_process_image_path_nt, RawProcessSample,
};

pub fn is_process_elevated() -> bool {
    let mut token = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle and `&mut token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    // SAFETY: `token` is a valid open token handle and `elev` matches `size_of::<TOKEN_ELEVATION>()`.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: `token` is an open handle owned by this function.
    unsafe { CloseHandle(token) };
    ok != 0 && elev.TokenIsElevated != 0
}

pub fn enable_debug_privilege_if_elevated() {
    let mut token = null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle and `&mut token` is a valid out-pointer.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    } == 0
    {
        return;
    }
    // SAFETY: `LUID` is a plain C struct where all-zeroes is a valid initial state.
    let mut luid: LUID = unsafe { zeroed() };
    // SAFETY: `SE_DEBUG_NAME` is a static NUL-terminated UTF-16 string and `&mut luid` is valid.
    if unsafe { LookupPrivilegeValueW(null(), SE_DEBUG_NAME, &mut luid) } != 0 {
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token` is an open token handle with `TOKEN_ADJUST_PRIVILEGES` and `tp` is valid.
        unsafe {
            AdjustTokenPrivileges(
                token,
                0,
                &tp,
                size_of::<TOKEN_PRIVILEGES>() as u32,
                null_mut(),
                null_mut(),
            );
        }
    }
    // SAFETY: `token` is an open handle owned by this function.
    unsafe { CloseHandle(token) };
}

fn resolve_effective_name<'a>(path: Option<&'a str>, fallback_name: &'a str) -> &'a str {
    path.and_then(|p| p.rsplit(['\\', '/']).next())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name)
}

fn verify_create_time(handle: windows_sys::Win32::Foundation::HANDLE, expected: u64) -> bool {
    // SAFETY: `FILETIME` is a plain C struct where all-zeroes is a valid initial state.
    let (mut create, mut exit, mut kernel, mut user) =
        unsafe { (zeroed(), zeroed(), zeroed(), zeroed()) };
    // SAFETY: `handle` is an open process handle and all four `FILETIME` out-pointers are valid.
    if unsafe { GetProcessTimes(handle, &mut create, &mut exit, &mut kernel, &mut user) } == 0 {
        return false;
    }
    let actual = filetime_to_u64(create);
    // Allow 0 fallback only if expected is 0; otherwise require exact 100ns match.
    expected == 0 || actual == expected
}

fn check_policy_and_toctou(
    key: ProcessKey,
    desired_access: u32,
    scratch: &mut Vec<u64>,
    is_elevated: bool,
) -> Result<windows_sys::Win32::Foundation::HANDLE, ActionOutcome> {
    // SAFETY: `GetCurrentProcessId` takes no pointers and always succeeds.
    let self_pid = unsafe { GetCurrentProcessId() };
    if key.pid == self_pid || key.pid == 0 || key.pid == 4 {
        return Err(ActionOutcome::Error(
            "Protected core system process cannot be modified.".to_owned(),
        ));
    }

    // SAFETY: `OpenProcess` returns a handle owned by this function or null on failure.
    let handle = unsafe {
        OpenProcess(
            desired_access | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            key.pid,
        )
    };
    if handle.is_null() {
        // SAFETY: `GetLastError` reads the calling thread's last-error code.
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Err(if is_elevated {
                ActionOutcome::ProtectedPpl(format!(
                    "PID {} is Protected (PPL) — cannot modify even as Administrator.",
                    key.pid
                ))
            } else {
                ActionOutcome::RequiresAdmin(format!(
                    "PID {} requires Administrator privileges.",
                    key.pid
                ))
            });
        }
        return Err(ActionOutcome::PidMismatch(format!(
            "Process PID {} has already exited (error {err}).",
            key.pid
        )));
    }

    if !verify_create_time(handle, key.create_time_100ns) {
        // SAFETY: `handle` is an open process handle owned by this function.
        unsafe { CloseHandle(handle) };
        return Err(ActionOutcome::PidMismatch(format!(
            "PID {} was recycled before action could run.",
            key.pid
        )));
    }

    let mut crit = 0i32;
    // SAFETY: `handle` is an open process handle and `&mut crit` is a valid `BOOL` out-pointer.
    let is_crit = if unsafe { IsProcessCritical(handle, &mut crit) } != 0 {
        Some(crit != 0)
    } else {
        None
    };

    let Ok(procs) = query_all_processes(scratch) else {
        // SAFETY: `handle` is an open process handle owned by this function.
        unsafe { CloseHandle(handle) };
        return Err(ActionOutcome::Error(
            "Failed to verify process policy metadata.".to_owned(),
        ));
    };
    let Some(sample) = procs.iter().find(|p| {
        p.pid == key.pid
            && (key.create_time_100ns == 0 || p.create_time_100ns == key.create_time_100ns)
    }) else {
        // SAFETY: `handle` is an open process handle owned by this function.
        unsafe { CloseHandle(handle) };
        return Err(ActionOutcome::PidMismatch(format!(
            "Process PID {} exited or was recycled before policy check.",
            key.pid
        )));
    };

    let path = query_process_image_path_nt(key.pid).map(|p| nt_path_to_dos_path(&p).unwrap_or(p));
    let effective_name = resolve_effective_name(path.as_deref(), &sample.name);
    if evaluate_policy(
        key.pid,
        sample.ppid,
        sample.session_id,
        self_pid,
        effective_name,
        path.as_deref(),
        is_crit,
    ) == TerminationPolicy::Blocked
    {
        // SAFETY: `handle` is an open process handle owned by this function.
        unsafe { CloseHandle(handle) };
        return Err(ActionOutcome::Error(
            "Critical Windows process cannot be modified (would cause system instability)."
                .to_owned(),
        ));
    }

    Ok(handle)
}

pub fn execute_action(
    action: ProcessAction,
    scratch: &mut Vec<u64>,
    is_elevated: bool,
) -> ActionOutcome {
    match action {
        ProcessAction::ToggleEcoMode { key, enable } => {
            set_eco_mode(key, enable, scratch, is_elevated)
        }
        ProcessAction::GracefulClose { key, hwnd } => {
            graceful_close(key, hwnd, scratch, is_elevated)
        }
        ProcessAction::ForceKill { key } => force_kill(key, scratch, is_elevated),
        ProcessAction::EndTree { key } => end_tree(key, scratch, is_elevated),
        ProcessAction::OpenFolder { path } => open_folder(&path),
        ProcessAction::RestartExplorer { key } => restart_explorer(key, scratch, is_elevated),
    }
}

fn set_eco_mode(
    key: ProcessKey,
    enable: bool,
    scratch: &mut Vec<u64>,
    is_elevated: bool,
) -> ActionOutcome {
    let handle = match check_policy_and_toctou(key, PROCESS_SET_INFORMATION, scratch, is_elevated) {
        Ok(h) => h,
        Err(e) => return e,
    };

    let target_prio = if enable {
        IDLE_PRIORITY_CLASS
    } else {
        // SAFETY: `handle` is an open process handle.
        let cur = unsafe { GetPriorityClass(handle) };
        if cur == IDLE_PRIORITY_CLASS || cur == 0 {
            NORMAL_PRIORITY_CLASS
        } else {
            cur
        }
    };

    // SAFETY: `handle` is an open process handle with `PROCESS_SET_INFORMATION`.
    let prio_ok = unsafe { SetPriorityClass(handle, target_prio) } != 0;
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: 1,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if enable {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    // SAFETY: `handle` is an open process handle and `state` matches `ProcessPowerThrottling` size.
    let eco_ok = unsafe {
        SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    } != 0;

    // SAFETY: `handle` is an open process handle owned by this function.
    unsafe { CloseHandle(handle) };

    match (prio_ok, eco_ok) {
        (true, true) => ActionOutcome::Success(if enable {
            format!("Enabled Efficiency Mode for PID {}.", key.pid)
        } else {
            format!("Disabled Efficiency Mode for PID {}.", key.pid)
        }),
        (true, false) => ActionOutcome::PartialEcoModeError(format!(
            "Updated priority for PID {}, but EcoQoS throttling was unsupported/denied.",
            key.pid
        )),
        (false, true) => ActionOutcome::PartialEcoModeError(format!(
            "Updated EcoQoS for PID {}, but priority change was denied.",
            key.pid
        )),
        (false, false) => ActionOutcome::Error(format!(
            "Failed to change Efficiency Mode for PID {}.",
            key.pid
        )),
    }
}

unsafe extern "system" fn check_core_window_pid(child: HWND, lparam: LPARAM) -> i32 {
    let target = &mut *(lparam as *mut (u32, bool));
    let mut class_buf = [0u16; 64];
    let len = GetClassNameW(child, class_buf.as_mut_ptr(), class_buf.len() as i32);
    if len > 0 {
        let class_name = wide_slice_to_string(&class_buf[..len as usize]);
        if class_name == "Windows.UI.Core.CoreWindow" {
            let mut child_pid = 0u32;
            GetWindowThreadProcessId(child, &mut child_pid);
            if child_pid == target.0 {
                target.1 = true;
                return 0;
            }
        }
    }
    1
}

fn hwnd_belongs_to_pid(hwnd: HWND, expected_pid: u32) -> bool {
    if hwnd.is_null() || expected_pid == 0 {
        return false;
    }
    let mut win_pid = 0u32;
    // SAFETY: `hwnd` is non-null and `&mut win_pid` is a valid out-pointer.
    unsafe { GetWindowThreadProcessId(hwnd, &mut win_pid) };
    if win_pid == 0 {
        return false;
    }
    if win_pid == expected_pid {
        return true;
    }
    let mut class_buf = [0u16; 64];
    // SAFETY: `hwnd` is non-null and `class_buf` has 64 `u16` elements.
    let len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
    if len > 0 && wide_slice_to_string(&class_buf[..len as usize]) == "ApplicationFrameWindow" {
        let mut state = (expected_pid, false);
        // SAFETY: `state` outlives `EnumChildWindows`, which synchronously invokes `check_core_window_pid`.
        unsafe {
            EnumChildWindows(
                hwnd,
                Some(check_core_window_pid),
                (&mut state as *mut (u32, bool)) as LPARAM,
            );
        }
        return state.1;
    }
    false
}

fn graceful_close(
    key: ProcessKey,
    hwnd: isize,
    scratch: &mut Vec<u64>,
    is_elevated: bool,
) -> ActionOutcome {
    if hwnd == 0 {
        return ActionOutcome::NoVisibleWindow(format!(
            "PID {} has no visible window for Graceful Close.",
            key.pid
        ));
    }
    let handle = match check_policy_and_toctou(key, SYNCHRONIZE, scratch, is_elevated) {
        Ok(h) => h,
        Err(e) => return e,
    };
    // SAFETY: `handle` is an open process handle owned by this function.
    unsafe { CloseHandle(handle) };

    if !hwnd_belongs_to_pid(hwnd as HWND, key.pid) {
        return ActionOutcome::PidMismatch(format!(
            "Window handle no longer belongs to PID {}.",
            key.pid
        ));
    }

    // SAFETY: `hwnd` was verified to belong to `key.pid` and `WM_CLOSE` takes no pointers.
    let ok = unsafe { PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0) } != 0;
    if ok {
        ActionOutcome::Success(format!("Sent close request to PID {}.", key.pid))
    } else {
        ActionOutcome::Error(format!("Failed to post WM_CLOSE to PID {}.", key.pid))
    }
}

fn force_kill(key: ProcessKey, scratch: &mut Vec<u64>, is_elevated: bool) -> ActionOutcome {
    let handle =
        match check_policy_and_toctou(key, PROCESS_TERMINATE | SYNCHRONIZE, scratch, is_elevated) {
            Ok(h) => h,
            Err(e) => return e,
        };
    // SAFETY: `handle` is an open process handle with `PROCESS_TERMINATE`.
    let ok = unsafe { TerminateProcess(handle, 1) } != 0;
    // SAFETY: `handle` is an open process handle owned by this function.
    unsafe { CloseHandle(handle) };

    if ok {
        ActionOutcome::Success(format!("Terminated PID {}.", key.pid))
    } else {
        ActionOutcome::Error(format!("TerminateProcess failed for PID {}.", key.pid))
    }
}

fn is_eligible_straggler(
    p: &RawProcessSample,
    tree_create_by_pid: &HashMap<u32, u64>,
    self_pid: u32,
) -> bool {
    let Some(&parent_ct) = tree_create_by_pid.get(&p.ppid) else {
        return false;
    };
    if tree_create_by_pid.contains_key(&p.pid) {
        return false;
    }
    if p.create_time_100ns < parent_ct {
        return false;
    }
    evaluate_policy(p.pid, p.ppid, p.session_id, self_pid, &p.name, None, None)
        != TerminationPolicy::Blocked
}

fn should_abort_tree_on_root_outcome(outcome: &ActionOutcome) -> bool {
    matches!(
        outcome,
        ActionOutcome::Error(_) | ActionOutcome::ProtectedPpl(_) | ActionOutcome::RequiresAdmin(_)
    )
}

/// Evaluates CreateTime-verified descendants at execution time, aborts if root or any descendant is Blocked,
/// and terminates top-down (parents before children) + straggler sweep.
fn end_tree(key: ProcessKey, scratch: &mut Vec<u64>, is_elevated: bool) -> ActionOutcome {
    let Ok(procs) = query_all_processes(scratch) else {
        return ActionOutcome::Error("Failed to snapshot process tree.".to_owned());
    };

    // SAFETY: `GetCurrentProcessId` takes no pointers and always succeeds.
    let self_pid = unsafe { GetCurrentProcessId() };
    let Some(root) = procs.iter().find(|p| p.pid == key.pid) else {
        return ActionOutcome::PidMismatch(format!("PID {} already exited.", key.pid));
    };
    if key.create_time_100ns != 0 && root.create_time_100ns != key.create_time_100ns {
        return ActionOutcome::PidMismatch(format!("PID {} was recycled.", key.pid));
    }

    let root_path =
        query_process_image_path_nt(root.pid).map(|p| nt_path_to_dos_path(&p).unwrap_or(p));
    let root_name = resolve_effective_name(root_path.as_deref(), &root.name);
    if evaluate_policy(
        root.pid,
        root.ppid,
        root.session_id,
        self_pid,
        root_name,
        root_path.as_deref(),
        None,
    ) == TerminationPolicy::Blocked
    {
        return ActionOutcome::Error(
            "Critical Windows process cannot be modified (would cause system instability)."
                .to_owned(),
        );
    }

    // BFS top-down order so parents are killed before children (prevents watchdog respawns).
    let root_key = ProcessKey {
        pid: root.pid,
        create_time_100ns: root.create_time_100ns,
    };
    let mut tree: Vec<ProcessKey> = vec![root_key];
    let mut seen: HashSet<u32> = HashSet::from([root.pid]);
    let mut cursor = 0;
    while cursor < tree.len() {
        let parent_key = tree[cursor];
        cursor += 1;
        for p in &procs {
            if p.ppid == parent_key.pid
                && p.create_time_100ns >= parent_key.create_time_100ns
                && seen.insert(p.pid)
            {
                if evaluate_policy(p.pid, p.ppid, p.session_id, self_pid, &p.name, None, None)
                    == TerminationPolicy::Blocked
                {
                    return ActionOutcome::Error(format!(
                        "Aborted End Tree: descendant {} (PID {}) is protected.",
                        p.name, p.pid
                    ));
                }
                tree.push(ProcessKey {
                    pid: p.pid,
                    create_time_100ns: p.create_time_100ns,
                });
            }
        }
    }
    drop(procs);

    let mut killed = 0usize;
    let mut denied_ppl = 0usize;
    let mut denied_admin = 0usize;
    let mut root_failure: Option<ActionOutcome> = None;
    for (idx, target) in tree.iter().enumerate() {
        let outcome = force_kill(*target, scratch, is_elevated);
        if idx == 0 && should_abort_tree_on_root_outcome(&outcome) {
            return outcome;
        }
        match outcome {
            ActionOutcome::Success(_) => killed += 1,
            ActionOutcome::ProtectedPpl(msg) => {
                denied_ppl += 1;
                if idx == 0 {
                    root_failure = Some(ActionOutcome::ProtectedPpl(msg));
                }
            }
            ActionOutcome::RequiresAdmin(msg) => {
                denied_admin += 1;
                if idx == 0 {
                    root_failure = Some(ActionOutcome::RequiresAdmin(msg));
                }
            }
            err @ (ActionOutcome::Error(_) | ActionOutcome::PidMismatch(_)) if idx == 0 => {
                root_failure = Some(err);
            }
            _ => {}
        }
    }

    // Immediate straggler sweep for any child spawned during parent termination.
    let tree_create_by_pid: HashMap<u32, u64> =
        tree.iter().map(|k| (k.pid, k.create_time_100ns)).collect();
    if let Ok(after) = query_all_processes(scratch) {
        let stragglers: Vec<ProcessKey> = after
            .into_iter()
            .filter(|p| is_eligible_straggler(p, &tree_create_by_pid, self_pid))
            .map(|p| ProcessKey {
                pid: p.pid,
                create_time_100ns: p.create_time_100ns,
            })
            .collect();
        for k in stragglers {
            match force_kill(k, scratch, is_elevated) {
                ActionOutcome::Success(_) => killed += 1,
                ActionOutcome::ProtectedPpl(_) => denied_ppl += 1,
                ActionOutcome::RequiresAdmin(_) => denied_admin += 1,
                _ => {}
            }
        }
    }

    if killed == 0 {
        if denied_ppl > 0 {
            return ActionOutcome::ProtectedPpl(
                "Protected (PPL) process tree could not be terminated.".to_owned(),
            );
        }
        if denied_admin > 0 {
            return ActionOutcome::RequiresAdmin(
                "Process tree requires Administrator privileges.".to_owned(),
            );
        }
        if let Some(err) = root_failure {
            return err;
        }
    }
    ActionOutcome::Success(format!(
        "Ended {killed} process(es) in tree (PID {}).",
        key.pid
    ))
}

fn open_folder(path: &str) -> ActionOutcome {
    let resolved = nt_path_to_dos_path(path).unwrap_or_else(|| path.to_owned());
    match open_in_explorer(&resolved, true) {
        Ok(()) => ActionOutcome::Success("Opened file location in Explorer.".to_owned()),
        Err(_) => ActionOutcome::Error("Failed to open Explorer for file location.".to_owned()),
    }
}

fn restart_explorer(key: ProcessKey, scratch: &mut Vec<u64>, is_elevated: bool) -> ActionOutcome {
    let res = force_kill(key, scratch, is_elevated);
    if matches!(res, ActionOutcome::Success(_)) {
        let verb = to_wide_null("open");
        let file = to_wide_null("explorer.exe");
        // SAFETY: `verb` and `file` are NUL-terminated UTF-16 strings valid for `ShellExecuteW`.
        let _ = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        ActionOutcome::Success("Restarted Windows Explorer.".to_owned())
    } else {
        res
    }
}

/// Runs UAC elevation off the UI thread so the UI never freezes while the UAC prompt is open.
pub fn restart_as_admin(hwnd: isize) -> ActionOutcome {
    let Ok(exe) = std::env::current_exe() else {
        return ActionOutcome::ElevationCanceledOrFailed(
            "Could not locate current executable.".to_owned(),
        );
    };
    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe.to_string_lossy());
    // SAFETY: `verb` and `file` are NUL-terminated UTF-16 strings valid for `ShellExecuteW`.
    let ret = unsafe {
        ShellExecuteW(
            hwnd as HWND,
            verb.as_ptr(),
            file.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if (ret as isize) > 32 {
        let _ = TRUE;
        ActionOutcome::ElevationLaunched
    } else {
        ActionOutcome::ElevationCanceledOrFailed(
            "Administrator elevation was canceled or failed.".to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proc(
        pid: u32,
        ppid: u32,
        session_id: u32,
        create_time_100ns: u64,
        name: &str,
    ) -> RawProcessSample {
        RawProcessSample {
            pid,
            ppid,
            session_id,
            create_time_100ns,
            cpu_time_100ns: 0,
            working_set_bytes: 0,
            private_ws_bytes: 0,
            commit_bytes: 0,
            hard_fault_count: 0,
            read_bytes: 0,
            write_bytes: 0,
            name: name.into(),
        }
    }

    #[test]
    fn resolve_effective_name_falls_back_to_snapshot_name() {
        assert_eq!(resolve_effective_name(None, "Registry"), "Registry");
        assert_eq!(resolve_effective_name(Some(""), "smss.exe"), "smss.exe");
        assert_eq!(
            resolve_effective_name(Some(r"C:\Windows\"), "app.exe"),
            "app.exe"
        );
        assert_eq!(
            resolve_effective_name(
                Some(r"\Device\HarddiskVolume3\Windows\System32\svchost.exe"),
                "fallback.exe"
            ),
            "svchost.exe"
        );
    }

    #[test]
    fn straggler_sweep_rejects_pid_reuse_and_blocked_processes() {
        let tree_create_by_pid = HashMap::from([(1000u32, 5000u64)]);
        let self_pid = 9999u32;

        // Valid child spawned after parent creation
        let valid_child = sample_proc(2000, 1000, 1, 5100, "worker.exe");
        assert!(is_eligible_straggler(
            &valid_child,
            &tree_create_by_pid,
            self_pid
        ));

        // Recycled PID lookalike: create_time < parent's create_time
        let older_recycled = sample_proc(2001, 1000, 1, 4999, "unrelated.exe");
        assert!(!is_eligible_straggler(
            &older_recycled,
            &tree_create_by_pid,
            self_pid
        ));

        // Protected core process must never be swept
        let blocked_child = sample_proc(2002, 1000, 0, 5200, "lsass.exe");
        assert!(!is_eligible_straggler(
            &blocked_child,
            &tree_create_by_pid,
            self_pid
        ));

        // Self PID must never be swept
        let self_child = sample_proc(self_pid, 1000, 1, 5200, "self.exe");
        assert!(!is_eligible_straggler(
            &self_child,
            &tree_create_by_pid,
            self_pid
        ));

        // Already in tree -> skip
        let already_in_tree = sample_proc(1000, 1000, 1, 5000, "parent.exe");
        assert!(!is_eligible_straggler(
            &already_in_tree,
            &tree_create_by_pid,
            self_pid
        ));
    }

    #[test]
    fn execute_action_blocks_protected_pids_and_bogus_hwnds() {
        let mut scratch = Vec::new();
        let elevated = is_process_elevated();

        for protected_pid in [0u32, 4u32, std::process::id()] {
            let outcome = execute_action(
                ProcessAction::ForceKill {
                    key: ProcessKey {
                        pid: protected_pid,
                        create_time_100ns: 0,
                    },
                },
                &mut scratch,
                elevated,
            );
            assert!(
                matches!(outcome, ActionOutcome::Error(_)),
                "PID {protected_pid} must be blocked, got {outcome:?}"
            );
        }

        let procs = query_all_processes(&mut scratch).unwrap();
        let self_sample = procs.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(!hwnd_belongs_to_pid(std::ptr::null_mut(), self_sample.pid));
        assert!(!hwnd_belongs_to_pid(
            0xDEAD_BEEFisize as HWND,
            self_sample.pid
        ));

        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping", "-n", "10", "127.0.0.1", ">nul"])
            .spawn()
            .expect("spawn benign child");
        let child_pid = child.id();
        let procs2 = query_all_processes(&mut scratch).unwrap();
        let child_sample = procs2.iter().find(|p| p.pid == child_pid).unwrap();
        let child_key = ProcessKey {
            pid: child_pid,
            create_time_100ns: child_sample.create_time_100ns,
        };

        let no_win = execute_action(
            ProcessAction::GracefulClose {
                key: child_key,
                hwnd: 0,
            },
            &mut scratch,
            elevated,
        );
        assert!(matches!(no_win, ActionOutcome::NoVisibleWindow(_)));

        let bad_hwnd = execute_action(
            ProcessAction::GracefulClose {
                key: child_key,
                hwnd: 0xDEAD_BEEFisize,
            },
            &mut scratch,
            elevated,
        );
        assert!(
            matches!(bad_hwnd, ActionOutcome::PidMismatch(_)),
            "expected PidMismatch for bogus HWND, got {bad_hwnd:?}"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn end_tree_aborts_on_root_failure_and_continues_on_pid_mismatch() {
        assert!(should_abort_tree_on_root_outcome(&ActionOutcome::Error(
            "critical".into()
        )));
        assert!(should_abort_tree_on_root_outcome(
            &ActionOutcome::ProtectedPpl("ppl".into())
        ));
        assert!(should_abort_tree_on_root_outcome(
            &ActionOutcome::RequiresAdmin("admin".into())
        ));
        assert!(!should_abort_tree_on_root_outcome(
            &ActionOutcome::PidMismatch("exited".into())
        ));
        assert!(!should_abort_tree_on_root_outcome(&ActionOutcome::Success(
            "ok".into()
        )));
    }
}
