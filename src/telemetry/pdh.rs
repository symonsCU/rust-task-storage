use std::collections::HashMap;
use std::mem::zeroed;
use std::ptr::{null, null_mut};

use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhGetFormattedCounterValue, PdhOpenQueryW, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_NO_INSTANCE,
    PDH_CSTATUS_VALID_DATA, PDH_FMT_COUNTERVALUE, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE,
    PDH_HCOUNTER, PDH_HQUERY, PDH_INVALID_DATA, PDH_MORE_DATA, PDH_NO_DATA,
};

use crate::platform::win_util::to_wide_null;
use crate::scoring::clamp_pdh_active_from_idle;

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

#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
struct GpuBucketKey {
    luid: u64,
    eng: [u8; 32],
    eng_len: u8,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn parse_luid_key(luid: &str) -> u64 {
    if let Some((hi_s, lo_s)) = luid.split_once('_') {
        let hi_clean = hi_s.trim_start_matches("0x").trim_start_matches("0X");
        let lo_clean = lo_s.trim_start_matches("0x").trim_start_matches("0X");
        if let (Ok(hi), Ok(lo)) = (
            u32::from_str_radix(hi_clean, 16),
            u32::from_str_radix(lo_clean, 16),
        ) {
            return ((hi as u64) << 32) | (lo as u64);
        }
    }
    fnv1a_64(luid.as_bytes())
}

impl GpuBucketKey {
    fn from_parts(luid: &str, engtype: &str) -> Self {
        let luid_u64 = parse_luid_key(luid);
        let mut eng = [0u8; 32];
        let bytes = engtype.as_bytes();
        let eng_len = if bytes.len() <= 32 {
            eng[..bytes.len()].copy_from_slice(bytes);
            bytes.len() as u8
        } else {
            eng[..24].copy_from_slice(&bytes[..24]);
            eng[24..32].copy_from_slice(&fnv1a_64(bytes).to_le_bytes());
            u8::MAX
        };
        Self {
            luid: luid_u64,
            eng,
            eng_len,
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum CounterArrayState {
    Unavailable,
    EmptyActive,
    ItemsReady,
    Failed,
}

fn is_valid_cstatus(cstatus: u32) -> bool {
    cstatus == PDH_CSTATUS_VALID_DATA || cstatus == PDH_CSTATUS_NEW_DATA
}

fn classify_counter_array_status(
    counter_present: bool,
    status: u32,
    item_count: u32,
) -> CounterArrayState {
    if !counter_present {
        return CounterArrayState::Unavailable;
    }
    if status == 0 {
        if item_count > 0 {
            CounterArrayState::ItemsReady
        } else {
            CounterArrayState::EmptyActive
        }
    } else if status == PDH_NO_DATA
        || status == PDH_CSTATUS_NO_INSTANCE
        || status == PDH_INVALID_DATA
    {
        CounterArrayState::EmptyActive
    } else {
        CounterArrayState::Failed
    }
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
    array_buf: Vec<u64>,
    name_scratch: String,
    sys_buckets: HashMap<GpuBucketKey, f64>,
    proc_buckets: HashMap<(u32, GpuBucketKey), f64>,
    primed: bool,
}

impl Drop for PdhCollector {
    fn drop(&mut self) {
        if !self.query.is_null() {
            // SAFETY: `self.query` is a non-null PDH query handle owned by `PdhCollector`.
            unsafe {
                PdhCloseQuery(self.query);
            }
        }
    }
}

fn add_counter(query: PDH_HQUERY, path: &str) -> Option<PDH_HCOUNTER> {
    let w = to_wide_null(path);
    let mut counter: PDH_HCOUNTER = null_mut();
    // SAFETY: `query` is a valid PDH query handle and `w` is NUL-terminated UTF-16.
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
    // SAFETY: `PDH_FMT_COUNTERVALUE` is a plain C union/struct where all-zeroes is a valid initial state.
    let mut val: PDH_FMT_COUNTERVALUE = unsafe { zeroed() };
    // SAFETY: `counter` is a non-null PDH counter handle and `&mut val` is a valid out-pointer.
    let status =
        unsafe { PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, null_mut(), &mut val) };
    if status == 0 && is_valid_cstatus(val.CStatus) {
        // SAFETY: `PdhGetFormattedCounterValue` succeeded with `PDH_FMT_DOUBLE`, so `doubleValue` is active.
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

fn read_wide_cstr_into(ptr: *const u16, out: &mut String) {
    out.clear();
    if ptr.is_null() {
        return;
    }
    let mut len = 0usize;
    // SAFETY: `ptr` is non-null and points to a NUL-terminated UTF-16 string from PDH.
    unsafe {
        while *ptr.add(len) != 0 && len < 512 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        for r in std::char::decode_utf16(slice.iter().copied()) {
            out.push(r.unwrap_or(char::REPLACEMENT_CHARACTER));
        }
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

fn read_counter_array<F>(
    counter: PDH_HCOUNTER,
    buf: &mut Vec<u64>,
    name_buf: &mut String,
    mut visit: F,
) -> CounterArrayState
where
    F: FnMut(&str, f64),
{
    const _: () =
        assert!(std::mem::align_of::<u64>() >= std::mem::align_of::<PDH_FMT_COUNTERVALUE_ITEM_W>());
    const MIN_BUF_BYTES: usize = 32 * 1024;
    if counter.is_null() {
        return CounterArrayState::Unavailable;
    }
    if buf.len() * 8 < MIN_BUF_BYTES {
        buf.resize(MIN_BUF_BYTES.div_ceil(8), 0);
    }

    let mut status = 0u32;
    let mut item_count = 0u32;
    for _ in 0..3 {
        let mut buf_size = (buf.len() * 8) as u32;
        item_count = 0;
        // SAFETY: `counter` is a non-null PDH counter handle and `buf` is an aligned `u64` buffer of `buf_size` bytes.
        status = unsafe {
            PdhGetFormattedCounterArrayW(
                counter,
                PDH_FMT_DOUBLE,
                &mut buf_size,
                &mut item_count,
                buf.as_mut_ptr().cast::<u8>().cast(),
            )
        };
        if status == PDH_MORE_DATA && (buf_size as usize) > buf.len() * 8 {
            buf.resize((buf_size as usize).div_ceil(8), 0);
            continue;
        }
        break;
    }

    let state = classify_counter_array_status(true, status, item_count);
    if state != CounterArrayState::ItemsReady {
        return state;
    }

    // SAFETY: `PdhGetFormattedCounterArrayW` succeeded and populated `item_count` items in `buf`.
    let items = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
            item_count as usize,
        )
    };
    for item in items {
        if !is_valid_cstatus(item.FmtValue.CStatus) {
            continue;
        }
        // SAFETY: `PdhGetFormattedCounterArrayW` was called with `PDH_FMT_DOUBLE`, so `doubleValue` is active.
        let d = unsafe { item.FmtValue.Anonymous.doubleValue };
        if d.is_finite() {
            read_wide_cstr_into(item.szName, name_buf);
            visit(name_buf.as_str(), d);
        }
    }
    CounterArrayState::ItemsReady
}

impl PdhCollector {
    pub fn new() -> Option<Self> {
        let mut query: PDH_HQUERY = null_mut();
        // SAFETY: `&mut query` is a valid out-pointer for `PdhOpenQueryW`.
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
            // SAFETY: `query` is a valid PDH query handle owned by this function.
            unsafe { PdhCloseQuery(query) };
            return None;
        }

        // Prime sample 0 so rate counters have a baseline on the first UI tick.
        // SAFETY: `query` is a valid open PDH query handle.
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
            array_buf: Vec::with_capacity((64 * 1024usize).div_ceil(8)),
            name_scratch: String::with_capacity(256),
            sys_buckets: HashMap::with_capacity(16),
            proc_buckets: HashMap::with_capacity(64),
            primed,
        })
    }

    /// Re-primes PDH baseline counters without emitting a sample (used after minimize/pause).
    pub(crate) fn reprime(&mut self) {
        // SAFETY: `self.query` is a valid open PDH query handle.
        self.primed = unsafe { PdhCollectQueryData(self.query) } == 0;
    }

    /// Collects the current tick. Transient post-sleep/disconnect PDH errors return `None`
    /// for individual fields rather than tearing down the query.
    pub fn sample(&mut self) -> PdhSample {
        // SAFETY: `self.query` is a valid open PDH query handle.
        if unsafe { PdhCollectQueryData(self.query) } != 0 {
            return PdhSample::default();
        }
        if !self.primed {
            self.primed = true;
            return PdhSample::default();
        }

        self.sys_buckets.clear();
        self.proc_buckets.clear();
        let sys_buckets = &mut self.sys_buckets;
        let proc_buckets = &mut self.proc_buckets;
        let array_buf = &mut self.array_buf;
        let name_scratch = &mut self.name_scratch;

        let gpu_state =
            read_counter_array(self.c_gpu_engine, array_buf, name_scratch, |name, val| {
                if let Some((pid, luid, engtype)) = parse_gpu_instance_pid_and_bucket(name) {
                    let v = val.max(0.0);
                    let bucket_key = GpuBucketKey::from_parts(luid, engtype);
                    *sys_buckets.entry(bucket_key).or_insert(0.0) += v;
                    *proc_buckets.entry((pid, bucket_key)).or_insert(0.0) += v;
                }
            });

        let gpu_pct = match gpu_state {
            CounterArrayState::ItemsReady => Some(
                sys_buckets
                    .values()
                    .copied()
                    .fold(0.0f64, f64::max)
                    .clamp(0.0, 100.0) as f32,
            ),
            CounterArrayState::EmptyActive => Some(0.0),
            CounterArrayState::Unavailable | CounterArrayState::Failed => None,
        };

        let mut gpu_proc_pct: HashMap<u32, f32> = HashMap::with_capacity(proc_buckets.len());
        for (&(pid, _), &val) in proc_buckets.iter() {
            let v = val.clamp(0.0, 100.0) as f32;
            let cur = gpu_proc_pct.entry(pid).or_insert(0.0);
            *cur = cur.max(v);
        }

        let mut ded_sum = 0.0f64;
        let ded_state =
            read_counter_array(self.c_gpu_adapter_ded, array_buf, name_scratch, |_, val| {
                ded_sum += val.max(0.0);
            });
        let gpu_vram_used_bytes = match ded_state {
            CounterArrayState::ItemsReady | CounterArrayState::EmptyActive => Some(ded_sum as u64),
            CounterArrayState::Unavailable | CounterArrayState::Failed => None,
        };

        let mut shared_sum = 0.0f64;
        let shared_state = read_counter_array(
            self.c_gpu_adapter_shared,
            array_buf,
            name_scratch,
            |_, val| {
                shared_sum += val.max(0.0);
            },
        );
        let gpu_shared_used_bytes = match shared_state {
            CounterArrayState::ItemsReady | CounterArrayState::EmptyActive => {
                Some(shared_sum as u64)
            }
            CounterArrayState::Unavailable | CounterArrayState::Failed => None,
        };

        let mut gpu_proc_vram: HashMap<u32, u64> = HashMap::new();
        let _ = read_counter_array(self.c_gpu_proc_ded, array_buf, name_scratch, |name, val| {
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
            gpu_vram_used_bytes,
            gpu_shared_used_bytes,
            gpu_proc_pct,
            gpu_proc_vram,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Performance::{
        PDH_CALC_NEGATIVE_VALUE, PDH_CSTATUS_INVALID_DATA,
    };

    #[test]
    fn parses_gpu_engine_instance_name() {
        let s = "pid_4812_luid_0x00000000_0x00012A40_phys_0_eng_0_engtype_3D";
        let parsed = parse_gpu_instance_pid_and_bucket(s).unwrap();
        assert_eq!(parsed.0, 4812);
        assert_eq!(parsed.1, "0x00000000_0x00012A40");
        assert_eq!(parsed.2, "3D");
    }

    #[test]
    fn classify_counter_array_status_distinguishes_idle_vs_unavailable() {
        assert_eq!(
            classify_counter_array_status(false, 0, 0),
            CounterArrayState::Unavailable
        );
        assert_eq!(
            classify_counter_array_status(true, 0, 0),
            CounterArrayState::EmptyActive
        );
        assert_eq!(
            classify_counter_array_status(true, PDH_NO_DATA, 0),
            CounterArrayState::EmptyActive
        );
        assert_eq!(
            classify_counter_array_status(true, PDH_CSTATUS_NO_INSTANCE, 0),
            CounterArrayState::EmptyActive
        );
        assert_eq!(
            classify_counter_array_status(true, PDH_INVALID_DATA, 0),
            CounterArrayState::EmptyActive
        );
        assert_eq!(
            classify_counter_array_status(true, 0, 3),
            CounterArrayState::ItemsReady
        );
        assert_eq!(
            classify_counter_array_status(true, 0xC000_0BB8, 0),
            CounterArrayState::Failed
        );
    }

    #[test]
    fn cstatus_validation_accepts_valid_and_new_only() {
        assert!(is_valid_cstatus(PDH_CSTATUS_VALID_DATA));
        assert!(is_valid_cstatus(PDH_CSTATUS_NEW_DATA));
        assert!(!is_valid_cstatus(PDH_CSTATUS_INVALID_DATA));
        assert!(!is_valid_cstatus(PDH_CALC_NEGATIVE_VALUE));
    }

    #[test]
    fn gpu_bucket_key_parses_luid_and_long_engtype_without_alloc() {
        let k1 = GpuBucketKey::from_parts("0x00000000_0x00012A40", "3D");
        let k2 = GpuBucketKey::from_parts("0x00000000_0x00012A40", "3D");
        let k3 = GpuBucketKey::from_parts("0x00000000_0x00012A41", "3D");
        let k4 = GpuBucketKey::from_parts("0x00000000_0x00012A40", "Copy");
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);

        let long_a = "VeryLongCustomVendorVideoDecodeEngine_0123456789_A";
        let long_b = "VeryLongCustomVendorVideoDecodeEngine_0123456789_B";
        assert_ne!(
            GpuBucketKey::from_parts("0x0_0x1", long_a),
            GpuBucketKey::from_parts("0x0_0x1", long_b)
        );
    }

    #[test]
    fn array_buf_is_eight_byte_aligned_for_pdh_items() {
        let mut buf: Vec<u64> = Vec::with_capacity((64 * 1024usize).div_ceil(8));
        buf.resize((32 * 1024usize).div_ceil(8), 0);
        let ptr = buf.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
        assert!(ptr.is_aligned());
        assert_eq!(std::mem::align_of::<u64>(), 8);
        assert!(std::mem::align_of::<PDH_FMT_COUNTERVALUE_ITEM_W>() <= 8);
        assert_eq!(buf.len() * std::mem::size_of::<u64>(), 32 * 1024);
    }
}
