use std::ffi::c_void;
use std::mem::{size_of, zeroed};

use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{NTSTATUS, UNICODE_STRING};
use windows_sys::Win32::System::Threading::{GetActiveProcessorGroupCount, GetSystemTimes};

use crate::platform::win_util::{filetime_to_u64, wide_slice_to_string};

const STATUS_SUCCESS: NTSTATUS = 0;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC0000004u32 as i32;

const SYSTEM_PROCESS_INFORMATION_CLASS: i32 = 5;
const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS: i32 = 8;
const SYSTEM_PROCESS_ID_INFORMATION_CLASS: i32 = 0x58;
const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_EX_CLASS: i32 = 0x8D;

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtQuerySystemInformationEx(
        system_information_class: i32,
        input_buffer: *const c_void,
        input_buffer_length: u32,
        system_information: *mut c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> NTSTATUS;
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Copy, Clone)]
struct SystemProcessInformationEx {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UNICODE_STRING,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<SystemProcessInformationEx>() == 256);

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct SystemProcessorPerformanceInfo {
    idle_time: i64,
    kernel_time: i64,
    user_time: i64,
    dpc_time: i64,
    interrupt_time: i64,
    interrupt_count: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<SystemProcessorPerformanceInfo>() == 48);

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct SystemProcessorPerformanceInfoEx {
    idle_time: i64,
    kernel_time: i64,
    user_time: i64,
    dpc_time: i64,
    interrupt_time: i64,
    interrupt_count: u32,
    _spare0: u32,
    _available_time: i64,
    _spare1: i64,
    _spare2: i64,
}

const _: () = assert!(size_of::<SystemProcessorPerformanceInfoEx>() == 72);

#[repr(C)]
struct SystemProcessIdInfo {
    process_id: usize,
    image_name: UNICODE_STRING,
}

#[derive(Clone, Debug)]
pub struct RawProcessSample {
    pub pid: u32,
    pub ppid: u32,
    pub session_id: u32,
    pub create_time_100ns: u64,
    pub cpu_time_100ns: u64,
    pub working_set_bytes: u64,
    pub private_ws_bytes: u64,
    pub commit_bytes: u64,
    pub hard_fault_count: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub name: Box<str>,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct SysCpuTimes {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
    pub dpc: u64,
    pub interrupt: u64,
    pub logical_cpus: u32,
}

/// Queries all running processes in one NT syscall using a reused 8-byte-aligned buffer.
pub fn query_all_processes(scratch: &mut Vec<u64>) -> Result<Vec<RawProcessSample>, i32> {
    if scratch.is_empty() {
        scratch.resize(256 * 1024 / 8, 0); // 256 KB initial
    }

    loop {
        let mut ret_len: u32 = 0;
        let byte_len = (scratch.len() * size_of::<u64>()) as u32;
        // SAFETY: `scratch` is an aligned `u64` buffer of `byte_len` bytes and `ret_len` is a valid out-pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                scratch.as_mut_ptr().cast(),
                byte_len,
                &mut ret_len,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            let needed_bytes = (ret_len as usize).max(byte_len as usize * 2) + 64 * 1024;
            scratch.resize(needed_bytes.div_ceil(8), 0);
            continue;
        }

        if status < 0 {
            return Err(status);
        }

        let valid_bytes = if ret_len > 0 && (ret_len as usize) <= scratch.len() * 8 {
            ret_len as usize
        } else {
            scratch.len() * 8
        };

        // SAFETY: `scratch` is valid for `valid_bytes <= scratch.len() * 8` bytes.
        let bytes =
            unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<u8>(), valid_bytes) };

        return Ok(parse_process_buffer(bytes));
    }
}

fn parse_process_buffer(bytes: &[u8]) -> Vec<RawProcessSample> {
    let mut out = Vec::with_capacity(256);
    let mut offset = 0usize;

    while offset + size_of::<SystemProcessInformationEx>() <= bytes.len() {
        // SAFETY: Loop condition guarantees `offset + size_of::<SystemProcessInformationEx>() <= bytes.len()`.
        let info = unsafe {
            std::ptr::read_unaligned(
                bytes
                    .as_ptr()
                    .add(offset)
                    .cast::<SystemProcessInformationEx>(),
            )
        };

        let pid = info.unique_process_id as u32;
        let ppid = info.inherited_from_unique_process_id as u32;

        let name: Box<str> = if pid == 0 {
            "System Idle Process".into()
        } else if info.image_name.Length > 0 && !info.image_name.Buffer.is_null() {
            let char_len = (info.image_name.Length as usize) / 2;
            let buf_ptr = info.image_name.Buffer as usize;
            let start = bytes.as_ptr() as usize;
            let end = start + bytes.len();
            if buf_ptr >= start && buf_ptr + char_len * 2 <= end {
                // SAFETY: Bounds check above guarantees `Buffer` lies within `bytes` for `char_len` UTF-16 code units.
                let slice = unsafe { std::slice::from_raw_parts(info.image_name.Buffer, char_len) };
                wide_slice_to_string(slice).into_boxed_str()
            } else {
                format!("PID {pid}").into_boxed_str()
            }
        } else if pid == 4 {
            "System".into()
        } else {
            format!("PID {pid}").into_boxed_str()
        };

        out.push(RawProcessSample {
            pid,
            ppid,
            session_id: info.session_id,
            create_time_100ns: info.create_time.max(0) as u64,
            cpu_time_100ns: (info.kernel_time.max(0) as u64)
                .saturating_add(info.user_time.max(0) as u64),
            working_set_bytes: info.working_set_size as u64,
            private_ws_bytes: info.working_set_private_size.max(0) as u64,
            commit_bytes: info.private_page_count as u64,
            hard_fault_count: info.hard_fault_count as u64,
            read_bytes: info.read_transfer_count.max(0) as u64,
            write_bytes: info.write_transfer_count.max(0) as u64,
            name,
        });

        if info.next_entry_offset == 0 {
            break;
        }
        let next = offset.saturating_add(info.next_entry_offset as usize);
        if next <= offset {
            break;
        }
        offset = next;
    }

    out
}

/// Handle-free NT image path lookup for processes that deny OpenProcess.
pub fn query_process_image_path_nt(pid: u32) -> Option<String> {
    let mut info = SystemProcessIdInfo {
        process_id: pid as usize,
        image_name: UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: std::ptr::null_mut(),
        },
    };
    let mut ret_len = 0u32;
    // SAFETY: `info` is a valid `SystemProcessIdInfo` and `ret_len` is a valid out-pointer.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION_CLASS,
            (&mut info as *mut SystemProcessIdInfo).cast(),
            size_of::<SystemProcessIdInfo>() as u32,
            &mut ret_len,
        )
    };
    if status != STATUS_INFO_LENGTH_MISMATCH || info.image_name.MaximumLength == 0 {
        return None;
    }

    let u16_cap = (info.image_name.MaximumLength as usize).div_ceil(2) + 1;
    let mut buf = vec![0u16; u16_cap];
    info.image_name.Buffer = buf.as_mut_ptr();
    info.image_name.MaximumLength = (u16_cap * 2) as u16;

    // SAFETY: `info.image_name.Buffer` points to `buf` which has capacity `u16_cap` `u16` elements.
    let status2 = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION_CLASS,
            (&mut info as *mut SystemProcessIdInfo).cast(),
            size_of::<SystemProcessIdInfo>() as u32,
            &mut ret_len,
        )
    };
    if status2 != STATUS_SUCCESS || info.image_name.Length == 0 {
        return None;
    }
    let len = ((info.image_name.Length as usize) / 2).min(buf.len());
    Some(wide_slice_to_string(&buf[..len]))
}

/// Queries system-wide CPU + DPC/IRQ counters across all processor groups, falling back
/// cleanly to single-group NT class 8 and then GetSystemTimes.
pub fn query_system_cpu_times() -> SysCpuTimes {
    if let Some(t) = query_cpu_times_ex() {
        return t;
    }
    if let Some(t) = query_cpu_times_legacy() {
        return t;
    }
    query_cpu_times_win32()
}

fn query_cpu_times_ex() -> Option<SysCpuTimes> {
    // SAFETY: `GetActiveProcessorGroupCount` takes no pointers and returns the active group count.
    let groups = unsafe { GetActiveProcessorGroupCount() }.max(1);
    let mut totals = SysCpuTimes::default();
    let mut stack_buf = [SystemProcessorPerformanceInfoEx::default(); 64];
    let mut heap_buf: Vec<SystemProcessorPerformanceInfoEx> = Vec::new();

    for group in 0..groups {
        let mut use_heap = false;
        let mut cap = 64usize;
        loop {
            let slice: &mut [SystemProcessorPerformanceInfoEx] = if use_heap {
                heap_buf.resize(cap, SystemProcessorPerformanceInfoEx::default());
                &mut heap_buf[..]
            } else {
                &mut stack_buf[..]
            };
            let mut ret_len = 0u32;
            // SAFETY: `group` is a valid `u16` input and `slice` is a writable `SystemProcessorPerformanceInfoEx` slice.
            let status = unsafe {
                NtQuerySystemInformationEx(
                    SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_EX_CLASS,
                    (&group as *const u16).cast(),
                    size_of::<u16>() as u32,
                    slice.as_mut_ptr().cast(),
                    std::mem::size_of_val(slice) as u32,
                    &mut ret_len,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH && cap < 1024 {
                cap *= 2;
                use_heap = true;
                continue;
            }
            if status < 0 {
                return None;
            }
            let count = (ret_len as usize) / size_of::<SystemProcessorPerformanceInfoEx>();
            for item in &slice[..count] {
                totals.idle = totals.idle.saturating_add(item.idle_time.max(0) as u64);
                totals.kernel = totals.kernel.saturating_add(item.kernel_time.max(0) as u64);
                totals.user = totals.user.saturating_add(item.user_time.max(0) as u64);
                totals.dpc = totals.dpc.saturating_add(item.dpc_time.max(0) as u64);
                totals.interrupt = totals
                    .interrupt
                    .saturating_add(item.interrupt_time.max(0) as u64);
            }
            totals.logical_cpus = totals.logical_cpus.saturating_add(count as u32);
            break;
        }
    }

    if totals.logical_cpus == 0 {
        None
    } else {
        Some(totals)
    }
}

fn query_cpu_times_legacy() -> Option<SysCpuTimes> {
    let mut buf = [SystemProcessorPerformanceInfo::default(); 64];
    let mut ret_len = 0u32;
    // SAFETY: `buf` is a writable slice of 64 `SystemProcessorPerformanceInfo` structs and `ret_len` is valid.
    let status = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS,
            buf.as_mut_ptr().cast(),
            (buf.len() * size_of::<SystemProcessorPerformanceInfo>()) as u32,
            &mut ret_len,
        )
    };
    if status < 0 {
        return None;
    }
    let count = (ret_len as usize) / size_of::<SystemProcessorPerformanceInfo>();
    if count == 0 {
        return None;
    }
    let mut totals = SysCpuTimes {
        logical_cpus: count as u32,
        ..Default::default()
    };
    for item in &buf[..count] {
        totals.idle = totals.idle.saturating_add(item.idle_time.max(0) as u64);
        totals.kernel = totals.kernel.saturating_add(item.kernel_time.max(0) as u64);
        totals.user = totals.user.saturating_add(item.user_time.max(0) as u64);
        totals.dpc = totals.dpc.saturating_add(item.dpc_time.max(0) as u64);
        totals.interrupt = totals
            .interrupt
            .saturating_add(item.interrupt_time.max(0) as u64);
    }
    Some(totals)
}

fn query_cpu_times_win32() -> SysCpuTimes {
    // SAFETY: `FILETIME` is a plain C struct where all-zeroes is a valid initial state.
    let (mut idle, mut kernel, mut user) = unsafe { (zeroed(), zeroed(), zeroed()) };
    // SAFETY: `idle`, `kernel`, and `user` are valid `FILETIME` out-pointers.
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok == 0 {
        return SysCpuTimes {
            logical_cpus: 1,
            ..Default::default()
        };
    }
    SysCpuTimes {
        idle: filetime_to_u64(idle),
        kernel: filetime_to_u64(kernel),
        user: filetime_to_u64(user),
        dpc: 0,
        interrupt: 0,
        logical_cpus: std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1),
    }
}
