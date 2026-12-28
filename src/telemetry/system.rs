use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::Graphics::Dwm::{
    DwmGetWindowAttribute, DWMWA_CLOAKED, DWM_CLOAKED_APP, DWM_CLOAKED_INHERITED,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfEntry2, GetIfTable2Ex, MibIfTableNormal, IF_TYPE_SOFTWARE_LOOPBACK,
    MIB_IF_ROW2, MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetForegroundWindow, GetWindow,
    GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsHungAppWindow,
    IsWindowVisible, GW_OWNER,
};

use crate::platform::win_util::wide_slice_to_string;

#[derive(Copy, Clone, Debug, Default)]
pub struct MemoryStats {
    pub phys_used_bytes: u64,
    pub phys_total_bytes: u64,
    pub phys_used_pct: f32,
    pub commit_used_bytes: u64,
    pub commit_limit_bytes: u64,
    pub commit_pct: f32,
}

pub fn query_memory_stats() -> MemoryStats {
    // SAFETY: `MEMORYSTATUSEX` is a plain C struct where all-zeroes is a valid initial state.
    let mut ms: MEMORYSTATUSEX = unsafe { zeroed() };
    ms.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
    let mut out = MemoryStats::default();
    // SAFETY: `ms.dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()` and `&mut ms` is valid.
    if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 {
        out.phys_total_bytes = ms.ullTotalPhys;
        out.phys_used_bytes = ms.ullTotalPhys.saturating_sub(ms.ullAvailPhys);
        if ms.ullTotalPhys > 0 {
            out.phys_used_pct = ((out.phys_used_bytes as f64 / ms.ullTotalPhys as f64) * 100.0)
                .clamp(0.0, 100.0) as f32;
        }
    }

    // SAFETY: `PERFORMANCE_INFORMATION` is a plain C struct where all-zeroes is a valid initial state.
    let mut pi: PERFORMANCE_INFORMATION = unsafe { zeroed() };
    pi.cb = size_of::<PERFORMANCE_INFORMATION>() as u32;
    // SAFETY: `pi.cb` is initialized to `size_of::<PERFORMANCE_INFORMATION>()` and `&mut pi` is valid.
    if unsafe { GetPerformanceInfo(&mut pi, pi.cb) } != 0 {
        let page = pi.PageSize as u64;
        out.commit_used_bytes = (pi.CommitTotal as u64).saturating_mul(page);
        out.commit_limit_bytes = (pi.CommitLimit as u64).saturating_mul(page);
        if out.commit_limit_bytes > 0 {
            out.commit_pct = ((out.commit_used_bytes as f64 / out.commit_limit_bytes as f64)
                * 100.0)
                .clamp(0.0, 100.0) as f32;
        }
    }
    out
}

/// Cached physical NIC LUID poller: avoids calling `GetIfTable2Ex` across all virtual/filter
/// interfaces on every 1 Hz tick, using `GetIfEntry2` on just the active hardware NICs instead.
#[derive(Default)]
pub struct PhysicalNetPoller {
    luids: Vec<u64>,
    ticks_since_refresh: u32,
}

impl PhysicalNetPoller {
    const REFRESH_INTERVAL_TICKS: u32 = 30;

    pub fn sample(&mut self) -> Option<(u64, u64)> {
        if self.luids.is_empty() || self.ticks_since_refresh >= Self::REFRESH_INTERVAL_TICKS {
            return self.refresh_and_sum();
        }
        self.ticks_since_refresh += 1;

        let mut rx = 0u64;
        let mut tx = 0u64;
        for &luid in &self.luids {
            // SAFETY: `MIB_IF_ROW2` is a plain C struct where all-zeroes is a valid initial state.
            let mut row: MIB_IF_ROW2 = unsafe { zeroed() };
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            // SAFETY: `row.InterfaceLuid` is initialized and `&mut row` is a valid out-pointer.
            if unsafe { GetIfEntry2(&mut row) } != 0 {
                return self.refresh_and_sum();
            }
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            let is_hardware = (flags & 0x01) != 0;
            let is_filter = (flags & 0x02) != 0;
            if row.OperStatus != IfOperStatusUp
                || row.Type == IF_TYPE_SOFTWARE_LOOPBACK
                || !is_hardware
                || is_filter
            {
                return self.refresh_and_sum();
            }
            rx = rx.saturating_add(row.InOctets);
            tx = tx.saturating_add(row.OutOctets);
        }
        Some((rx, tx))
    }

    fn refresh_and_sum(&mut self) -> Option<(u64, u64)> {
        self.luids.clear();
        self.ticks_since_refresh = 0;

        let mut table: *mut MIB_IF_TABLE2 = null_mut();
        // SAFETY: `&mut table` is a valid out-pointer for `GetIfTable2Ex`.
        if unsafe { GetIfTable2Ex(MibIfTableNormal, &mut table) } != 0 || table.is_null() {
            return None;
        }

        let mut rx = 0u64;
        let mut tx = 0u64;
        // SAFETY: `table` is non-null from `GetIfTable2Ex`, `NumEntries` bounds `Table`, and `FreeMibTable` frees it.
        unsafe {
            let count = (*table).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
            for row in rows {
                let flags = row.InterfaceAndOperStatusFlags._bitfield;
                let is_hardware = (flags & 0x01) != 0;
                let is_filter = (flags & 0x02) != 0;
                if row.OperStatus == IfOperStatusUp
                    && row.Type != IF_TYPE_SOFTWARE_LOOPBACK
                    && is_hardware
                    && !is_filter
                {
                    self.luids.push(row.InterfaceLuid.Value);
                    rx = rx.saturating_add(row.InOctets);
                    tx = tx.saturating_add(row.OutOctets);
                }
            }
            FreeMibTable(table.cast());
        }
        Some((rx, tx))
    }
}

/// Sums InOctets + OutOctets strictly across operational physical hardware NICs
/// (`HardwareInterface != 0 && FilterInterface == 0`), avoiding WSL vSwitch and WAN Miniport double-counting.
pub fn query_physical_net_octets() -> Option<(u64, u64)> {
    PhysicalNetPoller::default().sample()
}

#[derive(Clone, Debug, Default)]
pub struct PidWindowInfo {
    pub has_visible_window: bool,
    pub close_hwnd: Option<isize>,
    pub title: Option<Box<str>>,
    pub is_hung: bool,
}

#[derive(Clone, Debug, Default)]
pub struct WindowSnapshot {
    pub by_pid: HashMap<u32, PidWindowInfo>,
    pub foreground_pid: Option<u32>,
    pub hung_window_count: usize,
}

struct EnumState {
    by_pid: HashMap<u32, PidWindowInfo>,
    hung_window_count: usize,
    class_buf: [u16; 64],
}

fn utf16_eq_ascii(slice: &[u16], ascii: &str) -> bool {
    let bytes = ascii.as_bytes();
    slice.len() == bytes.len() && slice.iter().zip(bytes.iter()).all(|(&w, &b)| w == b as u16)
}

fn read_class_name_len(hwnd: HWND, buf: &mut [u16; 64]) -> usize {
    // SAFETY: `hwnd` is a valid window handle from `EnumWindows` and `buf` has 64 `u16` elements.
    let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if len > 0 {
        (len as usize).min(buf.len())
    } else {
        0
    }
}

fn read_window_title(hwnd: HWND) -> Option<Box<str>> {
    // SAFETY: `hwnd` is a valid window handle.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return None;
    }
    let mut buf = [0u16; 129];
    let want = ((len as usize).min(128) + 1) as i32;
    // SAFETY: `hwnd` is a valid window handle and `want <= buf.len()`.
    let read = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), want) };
    if read <= 0 {
        None
    } else {
        Some(wide_slice_to_string(&buf[..read as usize]).into_boxed_str())
    }
}

unsafe extern "system" fn find_core_window_pid(child: HWND, lparam: LPARAM) -> i32 {
    let mut class_buf = [0u16; 64];
    let len = GetClassNameW(child, class_buf.as_mut_ptr(), class_buf.len() as i32);
    if len > 0 && utf16_eq_ascii(&class_buf[..len as usize], "Windows.UI.Core.CoreWindow") {
        let mut child_pid = 0u32;
        GetWindowThreadProcessId(child, &mut child_pid);
        if child_pid != 0 {
            let target = &mut *(lparam as *mut u32);
            *target = child_pid;
            return 0; // stop enumerating
        }
    }
    1
}

unsafe extern "system" fn enum_top_window(hwnd: HWND, lparam: LPARAM) -> i32 {
    if IsWindowVisible(hwnd) == 0 || !GetWindow(hwnd, GW_OWNER).is_null() {
        return 1;
    }

    let state = &mut *(lparam as *mut EnumState);
    let class_len = read_class_name_len(hwnd, &mut state.class_buf);
    let class_slice = &state.class_buf[..class_len];

    // Skip DWM "Ghost" replacement windows so dwm.exe is never misblamed for another app's hang.
    if utf16_eq_ascii(class_slice, "Ghost") {
        return 1;
    }

    let mut cloaked = 0u32;
    let hr = DwmGetWindowAttribute(
        hwnd,
        DWMWA_CLOAKED as u32,
        (&mut cloaked as *mut u32).cast(),
        size_of::<u32>() as u32,
    );
    if hr == 0 {
        // Skip hidden UWP/virtual-desktop cloaked windows, but retain DWMWA_CLOAKED_SHELL (0x2)
        // because DWM cloaks frozen apps with DWMWA_CLOAKED_SHELL when spawning a Ghost window.
        if (cloaked & (DWM_CLOAKED_APP | DWM_CLOAKED_INHERITED)) != 0 {
            return 1;
        }
    }

    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == 0 {
        return 1;
    }

    // For UWP ApplicationFrameWindow, attribute visibility, Hung UI, and WM_CLOSE target
    // to the hosted CoreWindow child PID instead of ApplicationFrameHost.exe.
    if utf16_eq_ascii(class_slice, "ApplicationFrameWindow") {
        let mut core_pid = 0u32;
        EnumChildWindows(
            hwnd,
            Some(find_core_window_pid),
            (&mut core_pid as *mut u32) as LPARAM,
        );
        if core_pid != 0 {
            pid = core_pid;
        }
    }

    let hung = IsHungAppWindow(hwnd) != 0;
    if hung {
        state.hung_window_count += 1;
    }

    let entry = state.by_pid.entry(pid).or_default();
    entry.has_visible_window = true;
    if entry.close_hwnd.is_none() {
        entry.close_hwnd = Some(hwnd as isize);
    }
    if entry.title.is_none() {
        entry.title = read_window_title(hwnd);
    }
    entry.is_hung |= hung;

    1
}

/// Non-blocking visible top-level window & hang probe (<0.2ms).
pub fn query_window_snapshot() -> WindowSnapshot {
    let mut state = EnumState {
        by_pid: HashMap::with_capacity(64),
        hung_window_count: 0,
        class_buf: [0u16; 64],
    };

    // SAFETY: `state` outlives `EnumWindows`, which synchronously invokes `enum_top_window` with `&mut state`.
    unsafe {
        EnumWindows(
            Some(enum_top_window),
            (&mut state as *mut EnumState) as LPARAM,
        );
    }

    // SAFETY: `GetForegroundWindow` takes no pointers and returns the foreground `HWND` or null.
    let fg = unsafe { GetForegroundWindow() };
    let foreground_pid = if !fg.is_null() {
        let mut fg_pid = 0u32;
        // SAFETY: `fg` is non-null and `&mut fg_pid` is a valid out-pointer.
        unsafe { GetWindowThreadProcessId(fg, &mut fg_pid) };
        if fg_pid != 0 {
            Some(fg_pid)
        } else {
            None
        }
    } else {
        None
    };

    WindowSnapshot {
        by_pid: state.by_pid,
        foreground_pid,
        hung_window_count: state.hung_window_count,
    }
}
