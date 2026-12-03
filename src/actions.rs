use std::collections::{HashMap, HashSet};
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, FILETIME, HWND, LUID, TRUE,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    LUID_AND_ATTRIBUTES, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetPriorityClass, GetProcessTimes, IsProcessCritical,
    OpenProcess, OpenProcessToken, SetPriorityClass, SetProcessInformation, TerminateProcess,
    IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_INFORMATION,
    PROCESS_TERMINATE, ProcessPowerThrottling,
};

const SYNCHRONIZE: u32 = 0x0010_0000;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, SW_SHOWNORMAL, WM_CLOSE};

use crate::model::{ActionOutcome, ProcessAction, ProcessKey, TerminationPolicy};
use crate::policy::evaluate_policy;
use crate::telemetry::nt_sys::{query_all_processes, query_process_image_path_nt};

pub fn is_process_elevated() -> bool {
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe { CloseHandle(token) };
    ok != 0 && elev.TokenIsElevated != 0
}

pub fn enable_debug_privilege_if_elevated() {
    let mut token = null_mut();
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
    let mut luid: LUID = unsafe { zeroed() };
    if unsafe { LookupPrivilegeValueW(null(), SE_DEBUG_NAME, &mut luid) } != 0 {
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        unsafe {
            AdjustTokenPrivileges(token, 0, &tp, size_of::<TOKEN_PRIVILEGES>() as u32, null_mut(), null_mut());
        }
    }
    unsafe { CloseHandle(token) };
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

fn verify_create_time(handle: windows_sys::Win32::Foundation::HANDLE, expected: u64) -> bool {
    let (mut create, mut exit, mut kernel, mut user) = unsafe { (zeroed(), zeroed(), zeroed(), zeroed()) };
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
    is_elevated: bool,
) -> Result<windows_sys::Win32::Foundation::HANDLE, ActionOutcome> {
    let self_pid = unsafe { GetCurrentProcessId() };
    if key.pid == self_pid || key.pid == 0 || key.pid == 4 {
        return Err(ActionOutcome::Error("Protected core system process cannot be modified.".to_owned()));
    }

    let handle = unsafe { OpenProcess(desired_access | PROCESS_QUERY_LIMITED_INFORMATION, 0, key.pid) };
    if handle.is_null() {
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
        unsafe { CloseHandle(handle) };
        return Err(ActionOutcome::PidMismatch(format!(
            "PID {} was recycled before action could run.",
            key.pid
        )));
    }

    let mut crit = 0i32;
    let is_crit = if unsafe { IsProcessCritical(handle, &mut crit) } != 0 {
        Some(crit != 0)
    } else {
        None
    };

    let path = query_process_image_path_nt(key.pid);
    let name = path
        .as_deref()
        .and_then(|p| p.rsplit(['\\', '/']).next())
        .unwrap_or("");
    if evaluate_policy(key.pid, 0, 1, self_pid, name, path.as_deref(), is_crit)
        == TerminationPolicy::Blocked
    {
        unsafe { CloseHandle(handle) };
        return Err(ActionOutcome::Error(
            "Critical Windows process cannot be modified (would cause system instability).".to_owned(),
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
        ProcessAction::ToggleEcoMode { key, enable } => set_eco_mode(key, enable, is_elevated),
        ProcessAction::GracefulClose { key, hwnd } => graceful_close(key, hwnd, is_elevated),
        ProcessAction::ForceKill { key } => force_kill(key, is_elevated),
        ProcessAction::EndTree { key } => end_tree(key, scratch, is_elevated),
        ProcessAction::OpenFolder { path } => open_folder(&path),
        ProcessAction::RestartExplorer { key } => restart_explorer(key, is_elevated),
    }
}

fn set_eco_mode(key: ProcessKey, enable: bool, is_elevated: bool) -> ActionOutcome {
    let handle = match check_policy_and_toctou(key, PROCESS_SET_INFORMATION, is_elevated) {
        Ok(h) => h,
        Err(e) => return e,
    };

    let target_prio = if enable {
        IDLE_PRIORITY_CLASS
    } else {
        let cur = unsafe { GetPriorityClass(handle) };
        if cur == IDLE_PRIORITY_CLASS || cur == 0 {
            NORMAL_PRIORITY_CLASS
        } else {
            cur
        }
    };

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
    let eco_ok = unsafe {
        SetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&state as *const PROCESS_POWER_THROTTLING_STATE).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    } != 0;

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

fn graceful_close(key: ProcessKey, hwnd: isize, is_elevated: bool) -> ActionOutcome {
    if hwnd == 0 {
        return ActionOutcome::NoVisibleWindow(format!(
            "PID {} has no visible window for Graceful Close.",
            key.pid
        ));
    }
    let handle = match check_policy_and_toctou(key, SYNCHRONIZE, is_elevated) {
        Ok(h) => h,
        Err(e) => return e,
    };
    unsafe { CloseHandle(handle) };

    let ok = unsafe { PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0) } != 0;
    if ok {
        ActionOutcome::Success(format!("Sent close request to PID {}.", key.pid))
    } else {
        ActionOutcome::Error(format!("Failed to post WM_CLOSE to PID {}.", key.pid))
    }
}

fn force_kill(key: ProcessKey, is_elevated: bool) -> ActionOutcome {
    let handle = match check_policy_and_toctou(key, PROCESS_TERMINATE | SYNCHRONIZE, is_elevated) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let ok = unsafe { TerminateProcess(handle, 1) } != 0;
    unsafe { CloseHandle(handle) };

    if ok {
        ActionOutcome::Success(format!("Terminated PID {}.", key.pid))
    } else {
        ActionOutcome::Error(format!("TerminateProcess failed for PID {}.", key.pid))
    }
}

/// Evaluates CreateTime-verified descendants at execution time, aborts if any descendant is Blocked,
/// and terminates top-down (parents before children) + straggler sweep.
fn end_tree(key: ProcessKey, scratch: &mut Vec<u64>, is_elevated: bool) -> ActionOutcome {
    let Ok(procs) = query_all_processes(scratch) else {
        return ActionOutcome::Error("Failed to snapshot process tree.".to_owned());
    };

    let by_pid: HashMap<u32, _> = procs.iter().map(|p| (p.pid, p)).collect();
    let Some(root) = by_pid.get(&key.pid) else {
        return ActionOutcome::PidMismatch(format!("PID {} already exited.", key.pid));
    };
    if key.create_time_100ns != 0 && root.create_time_100ns != key.create_time_100ns {
        return ActionOutcome::PidMismatch(format!("PID {} was recycled.", key.pid));
    }

    // BFS top-down order so parents are killed before children (prevents watchdog respawns).
    let mut tree: Vec<ProcessKey> = vec![key];
    let mut seen: HashSet<u32> = HashSet::from([key.pid]);
    let mut cursor = 0;
    while cursor < tree.len() {
        let parent_key = tree[cursor];
        cursor += 1;
        for p in &procs {
            if p.ppid == parent_key.pid
                && p.create_time_100ns >= parent_key.create_time_100ns
                && seen.insert(p.pid)
            {
                let self_pid = unsafe { GetCurrentProcessId() };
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

    let mut killed = 0usize;
    let mut denied = 0usize;
    for target in &tree {
        match force_kill(*target, is_elevated) {
            ActionOutcome::Success(_) => killed += 1,
            ActionOutcome::RequiresAdmin(_) | ActionOutcome::ProtectedPpl(_) => denied += 1,
            _ => {}
        }
    }

    // Immediate straggler sweep for any child spawned during parent termination.
    if let Ok(after) = query_all_processes(scratch) {
        let tree_pids: HashSet<u32> = tree.iter().map(|k| k.pid).collect();
        for p in after {
            if tree_pids.contains(&p.ppid) && !tree_pids.contains(&p.pid) {
                let k = ProcessKey {
                    pid: p.pid,
                    create_time_100ns: p.create_time_100ns,
                };
                if let ActionOutcome::Success(_) = force_kill(k, is_elevated) {
                    killed += 1;
                }
            }
        }
    }

    if denied > 0 && killed == 0 {
        if is_elevated {
            ActionOutcome::ProtectedPpl("Protected (PPL) process tree could not be terminated.".to_owned())
        } else {
            ActionOutcome::RequiresAdmin("Process tree requires Administrator privileges.".to_owned())
        }
    } else {
        ActionOutcome::Success(format!("Ended {killed} process(es) in tree (PID {}).", key.pid))
    }
}

fn open_folder(path: &str) -> ActionOutcome {
    let arg = format!("/select,\"{path}\"");
    let verb = to_wide("open");
    let file = to_wide("explorer.exe");
    let params = to_wide(&arg);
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
        ActionOutcome::Success("Opened file location in Explorer.".to_owned())
    } else {
        ActionOutcome::Error("Failed to open Explorer for file location.".to_owned())
    }
}

fn restart_explorer(key: ProcessKey, is_elevated: bool) -> ActionOutcome {
    let res = force_kill(key, is_elevated);
    if matches!(res, ActionOutcome::Success(_)) {
        let verb = to_wide("open");
        let file = to_wide("explorer.exe");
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
        return ActionOutcome::ElevationCanceledOrFailed("Could not locate current executable.".to_owned());
    };
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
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

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
