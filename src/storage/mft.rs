use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Ioctl::{FSCTL_GET_NTFS_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::actions::is_process_elevated;
use crate::platform::win_util::{to_wide_null, wide_slice_to_string};

use super::model::{ScanEvent, ScanProgress, ScanSource, StorageTree};

const WINDOWS_TO_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
const MFT_RECORD_MAGIC: [u8; 4] = *b"FILE";
const ATTR_STANDARD_INFO: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_END_MARKER: u32 = 0xFFFF_FFFF;
const ROOT_MFT_REF: u64 = 5;
const FIRST_USER_MFT_REF: u64 = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMftRecord {
    pub record_index: u64,
    pub parent_index: u64,
    pub name: String,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub size: u64,
    pub modified_unix_secs: i64,
    pub data_runs: Vec<(u64, i64)>,
    pub has_attribute_list: bool,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_volume_at(
    file: &mut std::fs::File,
    byte_offset: u64,
    buf: &mut [u8],
) -> Result<(), String> {
    file.seek(SeekFrom::Start(byte_offset))
        .map_err(|e| format!("seek failed at {byte_offset}: {e}"))?;
    file.read_exact(buf)
        .map_err(|e| format!("read_exact failed at {byte_offset}: {e}"))
}

pub fn apply_usa_fixup(record: &mut [u8], sector_size: usize) -> Result<(), String> {
    if sector_size < 512 || record.len() < 48 {
        return Err("MFT record or sector size too small".into());
    }
    if record.get(0..4) != Some(&MFT_RECORD_MAGIC) {
        return Err("Invalid MFT record signature".into());
    }

    let usa_offset = read_u16_le(record, 4).ok_or("Missing USA offset")? as usize;
    let usa_count = read_u16_le(record, 6).ok_or("Missing USA count")? as usize;
    if usa_count < 2 {
        return Err("Invalid USA count".into());
    }
    let usa_end = usa_offset
        .checked_add(usa_count * 2)
        .ok_or("USA offset overflow")?;
    if usa_end > record.len() {
        return Err("USA array extends past record length".into());
    }

    let sectors = usa_count - 1;
    if sectors * sector_size > record.len() {
        return Err("USA sector count exceeds record length".into());
    }

    let usn = [record[usa_offset], record[usa_offset + 1]];
    for i in 0..sectors {
        let sector_tail = (i + 1) * sector_size - 2;
        if record[sector_tail] != usn[0] || record[sector_tail + 1] != usn[1] {
            return Err(format!("USA mismatch at sector {i}"));
        }
        let orig_off = usa_offset + 2 + i * 2;
        record[sector_tail] = record[orig_off];
        record[sector_tail + 1] = record[orig_off + 1];
    }

    Ok(())
}

/// Decodes NTFS mapping-pair runs into `(cluster_count, absolute_lcn)`.
/// Sparse runs (offset byte count == 0) advance VCN without emitting a physical extent.
pub fn decode_data_runs(bytes: &[u8]) -> Result<Vec<(u64, i64)>, String> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut prev_lcn: i64 = 0;

    while pos < bytes.len() {
        let header = bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }

        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = ((header >> 4) & 0x0F) as usize;
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            return Err("Invalid NTFS data run header".into());
        }
        if pos + len_bytes + off_bytes > bytes.len() {
            return Err("Truncated NTFS data run".into());
        }

        let mut len_buf = [0u8; 8];
        len_buf[..len_bytes].copy_from_slice(&bytes[pos..pos + len_bytes]);
        let cluster_len = u64::from_le_bytes(len_buf);
        pos += len_bytes;

        if off_bytes == 0 {
            // Sparse run — skip without updating prev_lcn
            continue;
        }

        let sign_bit = (bytes[pos + off_bytes - 1] & 0x80) != 0;
        let mut off_buf = [if sign_bit { 0xFFu8 } else { 0u8 }; 8];
        off_buf[..off_bytes].copy_from_slice(&bytes[pos..pos + off_bytes]);
        let delta = i64::from_le_bytes(off_buf);
        pos += off_bytes;

        let lcn = prev_lcn.checked_add(delta).ok_or("LCN delta overflow")?;
        if lcn < 0 {
            return Err("Negative LCN computed from data run".into());
        }
        prev_lcn = lcn;
        runs.push((cluster_len, lcn));
    }

    Ok(runs)
}

struct RawMftRecord<'a> {
    record_index: u64,
    parent_index: u64,
    name_utf16_le: &'a [u8],
    is_dir: bool,
    is_reparse: bool,
    size: u64,
    modified_unix_secs: i64,
    data_runs: Vec<(u64, i64)>,
    has_attribute_list: bool,
}

fn decode_utf16_le_into(bytes: &[u8], out: &mut String) {
    let iter = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]));
    for ch in std::char::decode_utf16(iter) {
        out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
}

fn parse_mft_record_raw<'a>(
    record: &'a [u8],
    record_index: u64,
) -> Result<Option<RawMftRecord<'a>>, String> {
    if record.len() < 48 {
        return Err("Record shorter than MFT header".into());
    }
    if record.get(0..4) != Some(&MFT_RECORD_MAGIC) {
        return Ok(None);
    }

    let flags = read_u16_le(record, 22).unwrap_or(0);
    let in_use = (flags & 0x0001) != 0;
    if !in_use {
        return Ok(None);
    }
    let is_dir = (flags & 0x0002) != 0;

    let first_attr = read_u16_le(record, 20).ok_or("Missing attribute offset")? as usize;
    if first_attr >= record.len() {
        return Err("First attribute offset past record bounds".into());
    }

    let mut pos = first_attr;
    let mut modified_unix_secs: i64 = 0;
    let mut best_name: Option<(u8, u64, &'a [u8])> = None; // (priority, parent_idx, utf16_le_bytes)
    let mut is_reparse = false;
    let mut size = 0u64;
    let mut data_runs = Vec::new();
    let mut has_attribute_list = false;

    while pos + 8 <= record.len() {
        let attr_type = read_u32_le(record, pos).unwrap_or(ATTR_END_MARKER);
        if attr_type == ATTR_END_MARKER {
            break;
        }
        let attr_len = read_u32_le(record, pos + 4).unwrap_or(0) as usize;
        if attr_len < 16 || pos + attr_len > record.len() {
            break;
        }

        let non_resident = record[pos + 8] != 0;
        let name_len = record[pos + 9] as usize;
        let attr = &record[pos..pos + attr_len];

        match attr_type {
            ATTR_ATTRIBUTE_LIST => {
                has_attribute_list = true;
            }
            ATTR_STANDARD_INFO if !non_resident => {
                if let Some(val_off) = read_u16_le(attr, 20).map(|v| v as usize) {
                    if let Some(ft) = read_u64_le(attr, val_off + 8) {
                        modified_unix_secs = (ft / 10_000_000) as i64 - WINDOWS_TO_UNIX_EPOCH_SECS;
                    }
                    if let Some(attrs) = read_u32_le(attr, val_off + 32) {
                        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                            is_reparse = true;
                        }
                    }
                }
            }
            ATTR_FILE_NAME if !non_resident => {
                if let (Some(val_len), Some(val_off)) = (
                    read_u32_le(attr, 16).map(|v| v as usize),
                    read_u16_le(attr, 20).map(|v| v as usize),
                ) {
                    if val_off + val_len <= attr.len() && val_len >= 66 {
                        let body = &attr[val_off..val_off + val_len];
                        let parent_raw = read_u64_le(body, 0).unwrap_or(0);
                        let parent_idx = parent_raw & 0x0000_FFFF_FFFF_FFFF;
                        let fn_flags = read_u32_le(body, 56).unwrap_or(0);
                        if (fn_flags & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                            is_reparse = true;
                        }
                        let ch_len = body[64] as usize;
                        let ns = body[65];
                        let byte_len = ch_len * 2;
                        if 66 + byte_len <= body.len() {
                            // Prefer Win32(1) / Win32AndDos(3) / POSIX(0) over DOS-only(2)
                            let prio = match ns {
                                1 => 3,
                                3 => 2,
                                0 => 1,
                                _ => 0,
                            };
                            let replace = match &best_name {
                                None => true,
                                Some((cur_prio, _, _)) => prio > *cur_prio,
                            };
                            if replace {
                                best_name = Some((prio, parent_idx, &body[66..66 + byte_len]));
                            }
                        }
                    }
                }
            }
            ATTR_DATA if name_len == 0 => {
                if non_resident {
                    if let Some(real_sz) = read_u64_le(attr, 48) {
                        size = real_sz;
                    }
                    if record_index == 0 {
                        if let Some(run_off) = read_u16_le(attr, 32).map(|v| v as usize) {
                            if run_off < attr.len() {
                                if let Ok(runs) = decode_data_runs(&attr[run_off..]) {
                                    data_runs = runs;
                                }
                            }
                        }
                    }
                } else if let Some(val_len) = read_u32_le(attr, 16) {
                    size = val_len as u64;
                }
            }
            _ => {}
        }

        pos += attr_len;
    }

    let Some((_, parent_index, name_utf16_le)) = best_name else {
        return Ok(None);
    };

    Ok(Some(RawMftRecord {
        record_index,
        parent_index,
        name_utf16_le,
        is_dir,
        is_reparse,
        size,
        modified_unix_secs,
        data_runs,
        has_attribute_list,
    }))
}

pub fn parse_mft_record(
    record: &[u8],
    record_index: u64,
) -> Result<Option<ParsedMftRecord>, String> {
    let Some(raw) = parse_mft_record_raw(record, record_index)? else {
        return Ok(None);
    };
    let mut name = String::with_capacity(raw.name_utf16_le.len() / 2);
    decode_utf16_le_into(raw.name_utf16_le, &mut name);
    Ok(Some(ParsedMftRecord {
        record_index: raw.record_index,
        parent_index: raw.parent_index,
        name,
        is_dir: raw.is_dir,
        is_reparse: raw.is_reparse,
        size: raw.size,
        modified_unix_secs: raw.modified_unix_secs,
        data_runs: raw.data_runs,
        has_attribute_list: raw.has_attribute_list,
    }))
}

pub fn try_scan_ntfs_mft(
    drive_root: &str,
    cancel: &AtomicBool,
    tx: &Sender<ScanEvent>,
    started: Instant,
) -> Result<StorageTree, String> {
    if !is_process_elevated() {
        return Err("NTFS MFT scan requires Administrator privileges".into());
    }

    let trimmed = drive_root.trim().trim_end_matches(['\\', '/']);
    if trimmed.len() != 2 || !trimmed.ends_with(':') {
        return Err("MFT fast-path applies only to drive roots".into());
    }
    let root_slash = format!("{trimmed}\\");
    let wroot = to_wide_null(&root_slash);
    let mut fs_name = [0u16; 32];
    // SAFETY: `wroot` is NUL-terminated UTF-16 and `fs_name` is a 32-element writable `u16` buffer.
    let vol_ok = unsafe {
        GetVolumeInformationW(
            wroot.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if vol_ok == 0 || !wide_slice_to_string(&fs_name).eq_ignore_ascii_case("NTFS") {
        return Err("Drive is not NTFS".into());
    }

    let dev_path = format!(r"\\.\{trimmed}");
    let wdev = to_wide_null(&dev_path);
    // SAFETY: `wdev` is a NUL-terminated UTF-16 volume path; `CreateFileW` returns a handle or `INVALID_HANDLE_VALUE`.
    let raw_handle = unsafe {
        CreateFileW(
            wdev.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
        return Err(format!("Failed to open raw volume {dev_path}"));
    }
    // SAFETY: `raw_handle` was just verified non-null and not `INVALID_HANDLE_VALUE`, transferring ownership to `File`.
    let mut vol_file = unsafe { std::fs::File::from_raw_handle(raw_handle as RawHandle) };

    // SAFETY: `NTFS_VOLUME_DATA_BUFFER` is a plain C struct where all-zeroes is a valid initial state.
    let mut vol_data: NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
    let mut returned = 0u32;
    // SAFETY: `vol_file` is an open volume handle and `vol_data` / `returned` are valid writable buffers.
    let ioctl_ok = unsafe {
        DeviceIoControl(
            vol_file.as_raw_handle() as _,
            FSCTL_GET_NTFS_VOLUME_DATA,
            std::ptr::null(),
            0,
            (&mut vol_data as *mut NTFS_VOLUME_DATA_BUFFER).cast(),
            std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ioctl_ok == 0 {
        return Err("FSCTL_GET_NTFS_VOLUME_DATA failed".into());
    }

    let sector_size = vol_data.BytesPerSector as usize;
    let cluster_size = vol_data.BytesPerCluster as u64;
    let rec_size = vol_data.BytesPerFileRecordSegment as usize;
    let mft_start_lcn = vol_data.MftStartLcn;
    let mft_valid_len = vol_data.MftValidDataLength.max(0) as u64;
    if sector_size < 512 || cluster_size == 0 || rec_size < 512 || mft_start_lcn < 0 {
        return Err("Invalid NTFS geometry".into());
    }

    // Read record 0 ($MFT itself) aligned to sector_size
    let rec0_len = rec_size.max(sector_size);
    let mut rec0 = vec![0u8; rec0_len];
    read_volume_at(
        &mut vol_file,
        (mft_start_lcn as u64) * cluster_size,
        &mut rec0,
    )?;
    apply_usa_fixup(&mut rec0[..rec_size], sector_size)?;
    let parsed0 = parse_mft_record(&rec0[..rec_size], 0)?.ok_or("Missing record 0 in $MFT")?;
    if parsed0.has_attribute_list || parsed0.data_runs.is_empty() {
        return Err("$MFT record 0 uses attribute list or has no data runs".into());
    }

    let max_records = (mft_valid_len / rec_size as u64) as usize;
    let est_entries = max_records.min(1_000_000);
    let mut tree = StorageTree {
        root_path: root_slash.clone(),
        nodes: Vec::with_capacity(est_entries + 1),
        name_arena: String::with_capacity(est_entries.saturating_mul(16) + root_slash.len()),
        ext_stats: Vec::new(),
        top_files: Vec::new(),
        scan_duration: Duration::ZERO,
        scan_source: ScanSource::NtfsMft,
    };
    tree.push_node(None, &root_slash, true, 0, 0);
    let mut ref_to_node: HashMap<u64, u32> = HashMap::with_capacity(est_entries);
    ref_to_node.insert(ROOT_MFT_REF, 0);
    let mut pending_parents: Vec<(u32, u64)> = Vec::with_capacity(est_entries);

    let mut files_scanned = 0u64;
    let mut folders_scanned = 0u64;
    let mut bytes_scanned = 0u64;
    let mut last_report = Instant::now();

    let chunk_bytes_target = (4 * 1024 * 1024usize / rec_size).max(1) * rec_size;
    let mut buf = vec![0u8; chunk_bytes_target];
    let mut cur_record_idx = 0u64;
    let mut valid_remaining = mft_valid_len;

    for (cluster_cnt, start_lcn) in parsed0.data_runs {
        if valid_remaining == 0 || cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut run_bytes = cluster_cnt
            .saturating_mul(cluster_size)
            .min(valid_remaining);
        let mut offset = (start_lcn as u64).saturating_mul(cluster_size);

        while run_bytes >= rec_size as u64 {
            if cancel.load(Ordering::Relaxed) {
                return Err("Cancelled".into());
            }
            let to_read = (run_bytes as usize).min(buf.len()) / sector_size * sector_size;
            if to_read < rec_size {
                break;
            }
            read_volume_at(&mut vol_file, offset, &mut buf[..to_read])?;

            let mut off = 0usize;
            while off + rec_size <= to_read {
                let rec_slice = &mut buf[off..off + rec_size];
                if rec_slice.get(0..4) == Some(&MFT_RECORD_MAGIC)
                    && apply_usa_fixup(rec_slice, sector_size).is_ok()
                {
                    if let Ok(Some(rec)) = parse_mft_record_raw(rec_slice, cur_record_idx) {
                        let keep = (rec.record_index == ROOT_MFT_REF
                            || rec.record_index >= FIRST_USER_MFT_REF)
                            && !rec.is_reparse;
                        if keep {
                            if rec.is_dir {
                                folders_scanned += 1;
                            } else {
                                files_scanned += 1;
                                bytes_scanned = bytes_scanned.saturating_add(rec.size);
                            }
                            if rec.record_index == ROOT_MFT_REF {
                                tree.nodes[0].modified_unix_secs = rec.modified_unix_secs;
                            } else {
                                let name_off = tree.name_arena.len() as u32;
                                decode_utf16_le_into(rec.name_utf16_le, &mut tree.name_arena);
                                let name_len = (tree.name_arena.len() as u32 - name_off)
                                    .min(u16::MAX as u32)
                                    as u16;
                                let nid = tree.nodes.len() as u32;
                                tree.nodes.push(super::model::StorageNode::new(
                                    super::model::NONE_NODE,
                                    name_off,
                                    name_len,
                                    rec.is_dir,
                                    if rec.is_dir { 0 } else { rec.size },
                                    rec.modified_unix_secs,
                                ));
                                ref_to_node.insert(rec.record_index, nid);
                                pending_parents.push((nid, rec.parent_index));
                            }
                        }
                    }
                }
                cur_record_idx += 1;
                off += rec_size;
            }

            offset += to_read as u64;
            run_bytes -= to_read as u64;
            valid_remaining = valid_remaining.saturating_sub(to_read as u64);

            if last_report.elapsed() >= Duration::from_millis(120) {
                let _ = tx.send(ScanEvent::Progress(ScanProgress {
                    files_scanned,
                    folders_scanned,
                    bytes_scanned,
                    elapsed: started.elapsed(),
                }));
                last_report = Instant::now();
            }
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err("Cancelled".into());
    }

    for (nid, parent_ref) in pending_parents {
        if let Some(&pid) = ref_to_node.get(&parent_ref) {
            if pid != nid && tree.nodes[pid as usize].is_dir() {
                tree.link_child(pid as usize, nid as usize);
                continue;
            }
        }
        tree.nodes[nid as usize].set_removed();
    }

    tree.finalize();
    tree.scan_duration = started.elapsed();
    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_record(
        in_use: bool,
        is_dir: bool,
        names: &[(&str, u8, u64)],
        data_size: u64,
    ) -> Vec<u8> {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        let usa_off: u16 = 48;
        let usa_cnt: u16 = 3;
        rec[4..6].copy_from_slice(&usa_off.to_le_bytes());
        rec[6..8].copy_from_slice(&usa_cnt.to_le_bytes());
        let attr_off: u16 = 56;
        rec[20..22].copy_from_slice(&attr_off.to_le_bytes());
        let mut flags: u16 = if in_use { 0x0001 } else { 0x0000 };
        if is_dir {
            flags |= 0x0002;
        }
        rec[22..24].copy_from_slice(&flags.to_le_bytes());

        let usn: u16 = 0xAA55;
        rec[48..50].copy_from_slice(&usn.to_le_bytes());
        rec[510..512].copy_from_slice(&usn.to_le_bytes());
        rec[1022..1024].copy_from_slice(&usn.to_le_bytes());

        let mut pos = attr_off as usize;

        let si_len = 24 + 40;
        rec[pos..pos + 4].copy_from_slice(&0x10u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&(si_len as u32).to_le_bytes());
        rec[pos + 8] = 0;
        rec[pos + 16..pos + 20].copy_from_slice(&40u32.to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        let ft_epoch: u64 = 11_644_473_600 * 10_000_000;
        rec[pos + 24 + 8..pos + 24 + 16].copy_from_slice(&ft_epoch.to_le_bytes());
        pos += si_len;

        for (name, ns, parent) in names {
            let utf16: Vec<u16> = name.encode_utf16().collect();
            let body_len = 66 + utf16.len() * 2;
            let aligned_body = (body_len + 7) & !7;
            let total_len = 24 + aligned_body;
            rec[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
            rec[pos + 4..pos + 8].copy_from_slice(&(total_len as u32).to_le_bytes());
            rec[pos + 8] = 0;
            rec[pos + 16..pos + 20].copy_from_slice(&(body_len as u32).to_le_bytes());
            rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
            let b = pos + 24;
            rec[b..b + 8].copy_from_slice(&parent.to_le_bytes());
            rec[b + 64] = utf16.len() as u8;
            rec[b + 65] = *ns;
            for (i, ch) in utf16.iter().enumerate() {
                rec[b + 66 + i * 2..b + 68 + i * 2].copy_from_slice(&ch.to_le_bytes());
            }
            pos += total_len;
        }

        if !is_dir {
            let total_len = 72;
            rec[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
            rec[pos + 4..pos + 8].copy_from_slice(&(total_len as u32).to_le_bytes());
            rec[pos + 8] = 1;
            rec[pos + 9] = 0;
            rec[pos + 48..pos + 56].copy_from_slice(&data_size.to_le_bytes());
            pos += total_len;
        }

        rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        rec
    }

    #[test]
    fn usa_fixup_validates_signature_and_restores_sector_tails() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[50..52].copy_from_slice(&0xABCDu16.to_le_bytes());
        rec[52..54].copy_from_slice(&0xEF01u16.to_le_bytes());
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x1234u16.to_le_bytes());

        apply_usa_fixup(&mut rec, 512).expect("valid fixup");
        assert_eq!(&rec[510..512], &0xABCDu16.to_le_bytes());
        assert_eq!(&rec[1022..1024], &0xEF01u16.to_le_bytes());

        rec[510] ^= 0xFF;
        assert!(apply_usa_fixup(&mut rec, 512).is_err());
    }

    #[test]
    fn data_runs_decode_multi_extent_negative_delta_and_sparse() {
        let raw = [0x11u8, 0x02, 0x64, 0x01, 0x04, 0x11, 0x03, 0xEC, 0x00];
        let runs = decode_data_runs(&raw).expect("valid runs");
        assert_eq!(runs, vec![(2, 100), (3, 80)]);
    }

    #[test]
    fn parse_mft_record_prefers_win32_name_over_dos_and_ignores_unused() {
        let mut unused = build_synthetic_record(false, false, &[("old.txt", 1, 5)], 123);
        apply_usa_fixup(&mut unused, 512).unwrap();
        assert_eq!(parse_mft_record(&unused, 30).unwrap(), None);

        let mut file = build_synthetic_record(
            true,
            false,
            &[("LONGFI~1.TXT", 2, 5), ("LongFileName.txt", 1, 5)],
            42_000,
        );
        apply_usa_fixup(&mut file, 512).unwrap();
        let parsed = parse_mft_record(&file, 42)
            .expect("parse ok")
            .expect("in use");
        assert_eq!(parsed.name, "LongFileName.txt");
        assert_eq!(parsed.parent_index, 5);
        assert_eq!(parsed.size, 42_000);
        assert!(!parsed.is_dir);
        assert_eq!(parsed.modified_unix_secs, 0);
    }
}
