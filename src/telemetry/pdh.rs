use std::collections::HashMap;
use std::mem::zeroed;
use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhGetFormattedCounterValue, PdhOpenQueryW, PDH_FMT_COUNTERVALUE,
    PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
};

use crate::scoring::clamp_pdh_active_from_idle;

const PDH_MORE_DATA: u32 = 0x8000_07D2;

#[derive(Clone, Debug, Default)]
pub struct PdhSample {
    pub disk_active_pct: Option<f32>,
    pub disk_avg_ms: Option<f32>,
    pub disk_queue_len: Option<f32>,
    pub disk_read_bps: Option<u64>,
    pub disk_write_bps: Option<u64>,
    pub pages_per_sec: Option<f32>,
    pub gpu_pct: Option<f32>,
    pub gpu_vram_used_bytes: Option<u64>,
    pub gpu_shared_used_bytes: Option<u64>,
    pub gpu_proc_pct: HashMap<u32, f32>,
    pub gpu_proc_vram: HashMap<u32, u64>,
}

/// Persistent thread-local PDH query using English counter names.
/// Owned exclusively by the sampler thread (`PDH_HQUERY` is `*mut c_void`, `!Send`).
pub struct PdhCollector {
    query: PDH_HQUERY,
    c_disk_idle: PDH_HCOUNTER,
    c_disk_avg_sec: PDH_HCOUNTER,
    c_disk_queue: PDH_HCOUNTER,
    c_disk_read: PDH_HCOUNTER,
    c_disk_write: PDH_HCOUNTER,
    c_pages_sec: PDH_HCOUNTER,
    c_gpu_engine: PDH_HCOUNTER,
    c_gpu_adapter_ded: PDH_HCOUNTER,
    c_gpu_adapter_shared: PDH_HCOUNTER,
    c_gpu_proc_ded: PDH_HCOUNTER,
    array_buf: Vec<u8>,
    primed: bool,
}

impl Drop for PdhCollector {
    fn drop(&mut self) {
        if !self.query.is_null() {
            unsafe {
                PdhCloseQuery(self.query);
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn add_counter(query: PDH_HQUERY, path: &str) -> Option<PDH_HCOUNTER> {
    let w = to_wide(path);
    let mut counter: PDH_HCOUNTER = null_mut();
    let status = unsafe { PdhAddEnglishCounterW(query, w.as_ptr(), 0, &mut counter) };
    if status == 0 {
        Some(counter)
    } else {
        None
    }
}

fn read_double(counter: PDH_HCOUNTER) -> Option<f64> {
    if counter.is_null() {
        return None;
    }
    let mut val: PDH_FMT_COUNTERVALUE = unsafe { zeroed() };
    let status = unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, null_mut(), &mut val) };
    if status == 0 {
        let d = unsafe { val.Anonymous.doubleValue };
        if d.is_finite() {
            Some(d)
        } else {
            None
        }
    } else {
        None
    }
}

fn read_wide_cstr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Parses `pid_<N>_luid_<LUID>_..._engtype_<TYPE>` returning `(pid, luid, engtype)`.
pub fn parse_gpu_instance_pid_and_bucket(instance: &str) -> Option<(u32, &str, &str)> {
    let pid_rest = instance.strip_prefix("pid_")?;
    let underscore = pid_rest.find('_')?;
    let pid: u32 = pid_rest[..underscore].parse().ok()?;
    let luid = instance
        .find("luid_")
        .and_then(|idx| {
            let s = &instance[idx + 5..];
            s.find("_phys_").map(|end| &s[..end])
        })
        .unwrap_or("0");
    let engtype = instance
        .rfind("engtype_")
        .map(|idx| &instance[idx + 8..])
        .unwrap_or("3D");
    Some((pid, luid, engtype))
}

fn parse_pid_prefix(instance: &str) -> Option<u32> {
    let rest = instance.strip_prefix("pid_")?;
    let end = rest.find('_')?;
    rest[..end].parse().ok()
}

fn read_counter_array<F>(counter: PDH_HCOUNTER, buf: &mut Vec<u8>, mut visit: F) -> bool
where
    F: FnMut(&str, f64),
{
    if counter.is_null() {
        return false;
    }
    if buf.len() < 32 * 1024 {
        buf.resize(32 * 1024, 0);
    }

    let mut buf_size = buf.len() as u32;
    let mut item_count = 0u32;
    let mut status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            buf.as_mut_ptr().cast(),
        )
    };

    if status == PDH_MORE_DATA && buf_size > 0 {
        buf.resize(buf_size as usize, 0);
        status = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                buf.as_mut_ptr().cast(),
            )
        };
    }

    if status != 0 || item_count == 0 {
        return false;
    }

    let items = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
            item_count as usize,
        )
    };
    for item in items {
        let d = unsafe { item.FmtValue.Anonymous.doubleValue };
        if d.is_finite() {
            let name = read_wide_cstr(item.szName);
            visit(&name, d);
        }
    }
    true
}

impl PdhCollector {
    pub fn new() -> Option<Self> {
        let mut query: PDH_HQUERY = null_mut();
        if unsafe { PdhOpenQueryW(null(), 0, &mut query) } != 0 || query.is_null() {
            return None;
        }

        let c_disk_idle = add_counter(query, r"\PhysicalDisk(_Total)\% Idle Time");
        let c_disk_avg_sec = add_counter(query, r"\PhysicalDisk(_Total)\Avg. Disk sec/Transfer");
        let c_disk_queue = add_counter(query, r"\PhysicalDisk(_Total)\Current Disk Queue Length");
        let c_disk_read = add_counter(query, r"\PhysicalDisk(_Total)\Disk Read Bytes/sec");
        let c_disk_write = add_counter(query, r"\PhysicalDisk(_Total)\Disk Write Bytes/sec");
        let c_pages_sec = add_counter(query, r"\Memory\Pages/sec");
        let c_gpu_engine = add_counter(query, r"\GPU Engine(*)\Utilization Percentage");
        let c_gpu_adapter_ded = add_counter(query, r"\GPU Adapter Memory(*)\Dedicated Usage");
        let c_gpu_adapter_shared = add_counter(query, r"\GPU Adapter Memory(*)\Shared Usage");
        let c_gpu_proc_ded = add_counter(query, r"\GPU Process Memory(*)\Dedicated Usage");

        if c_disk_idle.is_none()
            && c_disk_read.is_none()
            && c_pages_sec.is_none()
            && c_gpu_engine.is_none()
        {
            unsafe { PdhCloseQuery(query) };
            return None;
        }

        // Prime sample 0 so rate counters have a baseline on the first UI tick.
        let primed = unsafe { PdhCollectQueryData(query) } == 0;

        Some(Self {
            query,
            c_disk_idle: c_disk_idle.unwrap_or(null_mut()),
            c_disk_avg_sec: c_disk_avg_sec.unwrap_or(null_mut()),
            c_disk_queue: c_disk_queue.unwrap_or(null_mut()),
            c_disk_read: c_disk_read.unwrap_or(null_mut()),
            c_disk_write: c_disk_write.unwrap_or(null_mut()),
            c_pages_sec: c_pages_sec.unwrap_or(null_mut()),
            c_gpu_engine: c_gpu_engine.unwrap_or(null_mut()),
            c_gpu_adapter_ded: c_gpu_adapter_ded.unwrap_or(null_mut()),
            c_gpu_adapter_shared: c_gpu_adapter_shared.unwrap_or(null_mut()),
            c_gpu_proc_ded: c_gpu_proc_ded.unwrap_or(null_mut()),
            array_buf: Vec::with_capacity(64 * 1024),
            primed,
        })
    }

    /// Collects the current tick. Transient post-sleep/disconnect PDH errors return `None`
    /// for individual fields rather than tearing down the query.
    pub fn sample(&mut self) -> PdhSample {
        if unsafe { PdhCollectQueryData(self.query) } != 0 {
            return PdhSample::default();
        }
        if !self.primed {
            self.primed = true;
            return PdhSample::default();
        }

        let mut sys_buckets: HashMap<(String, String), f64> = HashMap::new();
        let mut proc_buckets: HashMap<(u32, String, String), f64> = HashMap::new();
        let has_gpu_engine = read_counter_array(self.c_gpu_engine, &mut self.array_buf, |name, val| {
            if let Some((pid, luid, engtype)) = parse_gpu_instance_pid_and_bucket(name) {
                let v = val.max(0.0);
                *sys_buckets
                    .entry((luid.to_owned(), engtype.to_owned()))
                    .or_insert(0.0) += v;
                *proc_buckets
                    .entry((pid, luid.to_owned(), engtype.to_owned()))
                    .or_insert(0.0) += v;
            }
        });

        let gpu_pct = if has_gpu_engine {
            Some(
                sys_buckets
                    .into_values()
                    .fold(0.0f64, f64::max)
                    .clamp(0.0, 100.0) as f32,
            )
        } else {
            None
        };

        let mut gpu_proc_pct: HashMap<u32, f32> = HashMap::new();
        for ((pid, _, _), val) in proc_buckets {
            let v = val.clamp(0.0, 100.0) as f32;
            let cur = gpu_proc_pct.entry(pid).or_insert(0.0);
            *cur = cur.max(v);
        }

        let mut ded_sum = 0.0f64;
        let has_ded = read_counter_array(self.c_gpu_adapter_ded, &mut self.array_buf, |_, val| {
            ded_sum += val.max(0.0);
        });

        let mut shared_sum = 0.0f64;
        let has_shared = read_counter_array(self.c_gpu_adapter_shared, &mut self.array_buf, |_, val| {
            shared_sum += val.max(0.0);
        });

        let mut gpu_proc_vram: HashMap<u32, u64> = HashMap::new();
        read_counter_array(self.c_gpu_proc_ded, &mut self.array_buf, |name, val| {
            if let Some(pid) = parse_pid_prefix(name) {
                *gpu_proc_vram.entry(pid).or_insert(0) += val.max(0.0) as u64;
            }
        });

        PdhSample {
            disk_active_pct: read_double(self.c_disk_idle).map(clamp_pdh_active_from_idle),
            disk_avg_ms: read_double(self.c_disk_avg_sec).map(|s| (s * 1000.0).max(0.0) as f32),
            disk_queue_len: read_double(self.c_disk_queue).map(|q| q.max(0.0) as f32),
            disk_read_bps: read_double(self.c_disk_read).map(|b| b.max(0.0) as u64),
            disk_write_bps: read_double(self.c_disk_write).map(|b| b.max(0.0) as u64),
            pages_per_sec: read_double(self.c_pages_sec).map(|p| p.max(0.0) as f32),
            gpu_pct,
            gpu_vram_used_bytes: has_ded.then_some(ded_sum as u64),
            gpu_shared_used_bytes: has_shared.then_some(shared_sum as u64),
            gpu_proc_pct,
            gpu_proc_vram,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gpu_engine_instance_name() {
        let s = "pid_4812_luid_0x00000000_0x00012A40_phys_0_eng_0_engtype_3D";
        let parsed = parse_gpu_instance_pid_and_bucket(s).unwrap();
        assert_eq!(parsed.0, 4812);
        assert_eq!(parsed.1, "0x00000000_0x00012A40");
        assert_eq!(parsed.2, "3D");
    }
}
