use std::collections::{HashMap, HashSet};

use crate::model::{
    CulpritFilter, CulpritFlags, ProcessEntry, ProcessGroup, ProcessKey, PulseDiagnosis,
    PulseSeverity, SystemVitals,
};

pub const CULPRIT_SCORE_THRESHOLD: f32 = 5.0;
pub const CULPRIT_CPU_PCT_THRESHOLD: f32 = 5.0;
pub const CULPRIT_GPU_PCT_THRESHOLD: f32 = 15.0;
pub const CULPRIT_PRIVATE_BYTES_THRESHOLD: u64 = 250 * 1024 * 1024;
pub const CULPRIT_IO_BPS_THRESHOLD: u64 = 2 * 1024 * 1024;

pub fn is_culprit_process(p: &ProcessEntry) -> bool {
    p.sluggish_score >= CULPRIT_SCORE_THRESHOLD
        || p.is_hung
        || p.flags.any_culprit()
        || p.cpu_pct >= CULPRIT_CPU_PCT_THRESHOLD
        || p.gpu_pct >= CULPRIT_GPU_PCT_THRESHOLD
        || p.private_ws_bytes >= CULPRIT_PRIVATE_BYTES_THRESHOLD
        || p.io_read_bps.saturating_add(p.io_write_bps) >= CULPRIT_IO_BPS_THRESHOLD
}

pub fn is_culprit_group(g: &ProcessGroup, procs: &HashMap<ProcessKey, ProcessEntry>) -> bool {
    g.max_score >= CULPRIT_SCORE_THRESHOLD
        || g.any_hung
        || g.combined_flags.any_culprit()
        || g.total_cpu_pct >= CULPRIT_CPU_PCT_THRESHOLD
        || g.total_gpu_pct >= CULPRIT_GPU_PCT_THRESHOLD
        || g.total_private_ws >= CULPRIT_PRIVATE_BYTES_THRESHOLD
        || g.total_io_bps >= CULPRIT_IO_BPS_THRESHOLD
        || g.children
            .iter()
            .any(|k| procs.get(k).is_some_and(is_culprit_process))
}

const SPLIT_BOUNDARIES: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "services.exe",
    "wininit.exe",
    "cmd.exe",
    "pwsh.exe",
    "powershell.exe",
    "windowsterminal.exe",
];

/// Computes (cpu_pct, dpc_irq_pct) from Win32/NT processor performance deltas.
/// Note: Win32 KernelTime includes IdleTime.
pub fn compute_cpu_dpc(
    d_kernel: u64,
    d_user: u64,
    d_idle: u64,
    d_dpc: u64,
    d_interrupt: u64,
) -> (f32, f32) {
    let total = d_kernel.saturating_add(d_user);
    if total == 0 {
        return (0.0, 0.0);
    }
    let active_kernel = d_kernel.saturating_sub(d_idle);
    let busy = active_kernel.saturating_add(d_user);
    let cpu_pct = ((busy as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
    let dpc_irq = d_dpc.saturating_add(d_interrupt);
    let dpc_irq_pct = ((dpc_irq as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
    (cpu_pct, dpc_irq_pct)
}

/// Converts PDH `% Idle Time` into clamped `[0.0, 100.0]` disk active %.
pub fn clamp_pdh_active_from_idle(idle_pct: f64) -> f32 {
    if !idle_pct.is_finite() {
        return 0.0;
    }
    (100.0 - idle_pct).clamp(0.0, 100.0) as f32
}

pub fn ema(prev: f32, current: f32, alpha: f32) -> f32 {
    if !prev.is_finite() {
        return current;
    }
    prev * (1.0 - alpha) + current * alpha
}

/// Computes transparent 0-100 sluggishness score, flags, and human-readable reasons.
pub fn score_process(entry: &mut ProcessEntry, vitals: &SystemVitals, is_foreground: bool) {
    let mut flags = CulpritFlags::default();
    let mut reasons = Vec::new();
    let mut score = 0.0f32;

    if entry.eco_mode == Some(true) {
        flags.set(CulpritFlags::ECO_MODE, true);
    }

    // 1. UI Hang (+45)
    if entry.is_hung {
        flags.set(CulpritFlags::HUNG_UI, true);
        score += 45.0;
        reasons.push("Window is not responding to Windows".to_owned());
    }

    // 2. CPU Contention (0..=30) with >=4/5 sample burst hysteresis
    let sys_cpu_pressure = ((vitals.cpu_pct - 50.0) / 40.0).clamp(0.35, 1.0);
    let single_core_sat = (entry.single_core_pct / 95.0).clamp(0.0, 1.0);
    if entry.cpu_sustained_streak >= 4 && (entry.cpu_pct >= 18.0 || entry.single_core_pct >= 90.0) {
        flags.set(CulpritFlags::SUSTAINED_CPU, true);
        let cpu_pts = ((entry.cpu_pct / 40.0 * 20.0 + single_core_sat * 10.0) * sys_cpu_pressure)
            .clamp(0.0, 30.0);
        score += cpu_pts;
        reasons.push(format!(
            "Sustained CPU ({:.1}% total, {:.0}% of 1 core)",
            entry.cpu_pct, entry.single_core_pct
        ));
    }

    // 3. Memory & Paging Thrash (0..=25)
    let mem_pct = vitals.phys_used_pct.max(vitals.commit_pct);
    let mem_pressure = ((mem_pct - 70.0) / 25.0).clamp(0.15, 1.0);
    let phys_share = if vitals.phys_total_bytes > 0 {
        (entry.private_ws_bytes as f64 / vitals.phys_total_bytes as f64) as f32 * 100.0
    } else {
        0.0
    };
    let fault_pts = (entry.hard_faults_per_sec / 50.0).clamp(0.0, 1.0) * 15.0;
    let ram_pts = (phys_share * 0.8 * mem_pressure).clamp(0.0, 15.0);
    if entry.hard_faults_per_sec >= 25.0 || (phys_share >= 10.0 && mem_pct >= 78.0) {
        flags.set(CulpritFlags::RAM_PRESSURE, true);
        score += (fault_pts + ram_pts).clamp(0.0, 25.0);
        if entry.hard_faults_per_sec >= 25.0 {
            reasons.push(format!(
                "Page thrashing ({:.0} hard faults/s, {:.0} MB private)",
                entry.hard_faults_per_sec,
                entry.private_ws_bytes as f64 / (1024.0 * 1024.0)
            ));
        } else {
            reasons.push(format!(
                "High RAM share ({:.1}% of physical RAM while system at {:.0}%)",
                phys_share, mem_pct
            ));
        }
    }

    // 4. Disk/I/O Contention (0..=25), weighted by physical disk pressure
    let proc_io_bps = entry.io_read_bps.saturating_add(entry.io_write_bps);
    let disk_active = vitals.disk_active_pct.unwrap_or(0.0);
    let disk_ms = vitals.disk_avg_ms.unwrap_or(0.0);
    let disk_pressure = (disk_active / 80.0).max(disk_ms / 20.0).clamp(0.15, 1.0);
    let sys_disk_bps = vitals
        .disk_read_bps
        .unwrap_or(0)
        .saturating_add(vitals.disk_write_bps.unwrap_or(0))
        .max(20 * 1024 * 1024);
    let io_mb_s = proc_io_bps as f64 / (1024.0 * 1024.0);
    if proc_io_bps >= 20 * 1024 * 1024
        || (disk_active >= 65.0 && proc_io_bps as f64 >= sys_disk_bps as f64 * 0.30)
    {
        flags.set(CulpritFlags::DISK_SPIKE, true);
        let share = (proc_io_bps as f32 / sys_disk_bps as f32).clamp(0.0, 1.0);
        score += (share * 25.0 * disk_pressure).clamp(5.0, 25.0);
        reasons.push(format!(
            "Heavy I/O ({io_mb_s:.1} MB/s, disk active {disk_active:.0}%)"
        ));
    }

    // 5. Priority Inversion (+10)
    // ABOVE_NORMAL_PRIORITY_CLASS = 0x8000, HIGH_PRIORITY_CLASS = 0x80
    let elevated_prio = matches!(entry.priority_class, Some(0x8000 | 0x80));
    if !is_foreground && elevated_prio && entry.cpu_pct > 5.0 && vitals.cpu_pct > 65.0 {
        flags.set(CulpritFlags::PRIORITY_INVERSION, true);
        score += 10.0;
        reasons.push("High-priority background task competing with foreground".to_owned());
    }

    // 6. GPU Contention (0..=20)
    let sys_gpu = vitals.gpu_pct.unwrap_or(0.0);
    if entry.gpu_pct >= 45.0 || (sys_gpu >= 80.0 && entry.gpu_pct >= 18.0) {
        flags.set(CulpritFlags::HIGH_GPU, true);
        let gpu_pts = ((entry.gpu_pct / 100.0) * 20.0).clamp(4.0, 20.0);
        score += gpu_pts;
        reasons.push(format!(
            "Heavy GPU ({:.1}% GPU, {:.0} MB VRAM)",
            entry.gpu_pct,
            entry.gpu_vram_bytes as f64 / (1024.0 * 1024.0)
        ));
    }

    entry.flags = flags;
    entry.sluggish_score = score.clamp(0.0, 100.0);
    entry.reasons = reasons;
}

/// Synthesizes plain-English system health diagnosis from current vitals and top culprits.
pub fn diagnose_pulse(vitals: &SystemVitals, processes: &[ProcessEntry]) -> PulseDiagnosis {
    if vitals.hung_window_count > 0 {
        let hung_names: Vec<&str> = processes
            .iter()
            .filter(|p| p.is_hung)
            .take(2)
            .map(|p| p.name.as_ref())
            .collect();
        let who = if hung_names.is_empty() {
            "an application".to_owned()
        } else {
            hung_names.join(", ")
        };
        return PulseDiagnosis {
            severity: PulseSeverity::Sluggish,
            headline: format!(
                "{} window(s) not responding ({who})",
                vitals.hung_window_count
            ),
            jump_filter: Some(CulpritFilter::Hung),
        };
    }

    let disk_active = vitals.disk_active_pct.unwrap_or(0.0);
    let disk_ms = vitals.disk_avg_ms.unwrap_or(0.0);
    if disk_active >= 85.0 || disk_ms >= 25.0 {
        let top = vitals.top_disk_name.as_deref().unwrap_or("background I/O");
        return PulseDiagnosis {
            severity: PulseSeverity::Sluggish,
            headline: format!(
                "Disk bottleneck ({disk_active:.0}% active, {disk_ms:.1} ms latency) — top: {top}"
            ),
            jump_filter: Some(CulpritFilter::Disk),
        };
    }

    let mem_pressure = vitals.phys_used_pct.max(vitals.commit_pct);
    if mem_pressure >= 88.0 || vitals.pages_per_sec.unwrap_or(0.0) >= 500.0 {
        return PulseDiagnosis {
            severity: PulseSeverity::Sluggish,
            headline: format!(
                "Memory pressure (RAM {:.0}%, Commit {:.0}%)",
                vitals.phys_used_pct, vitals.commit_pct
            ),
            jump_filter: Some(CulpritFilter::Ram),
        };
    }

    if vitals.cpu_pct >= 80.0 || vitals.dpc_irq_pct >= 12.0 {
        let top = vitals.top_cpu_name.as_deref().unwrap_or("active tasks");
        return PulseDiagnosis {
            severity: PulseSeverity::Sluggish,
            headline: format!(
                "CPU contention ({:.0}% total, {:.1}% DPC/IRQ) — top: {top}",
                vitals.cpu_pct, vitals.dpc_irq_pct
            ),
            jump_filter: Some(CulpritFilter::Cpu),
        };
    }

    if vitals.gpu_pct.unwrap_or(0.0) >= 88.0 {
        let top = vitals.top_gpu_name.as_deref().unwrap_or("GPU workload");
        return PulseDiagnosis {
            severity: PulseSeverity::Sluggish,
            headline: format!(
                "GPU saturation ({:.0}%) — top: {top}",
                vitals.gpu_pct.unwrap_or(0.0)
            ),
            jump_filter: Some(CulpritFilter::Gpu),
        };
    }

    if disk_active >= 65.0
        || mem_pressure >= 78.0
        || vitals.cpu_pct >= 60.0
        || vitals.gpu_pct.unwrap_or(0.0) >= 70.0
    {
        return PulseDiagnosis {
            severity: PulseSeverity::Elevated,
            headline: format!(
                "Elevated load — CPU {:.0}%, RAM {:.0}%, Disk {:.0}%",
                vitals.cpu_pct, vitals.phys_used_pct, disk_active
            ),
            jump_filter: None,
        };
    }

    PulseDiagnosis {
        severity: PulseSeverity::Healthy,
        headline: format!(
            "Healthy — CPU {:.0}%, RAM {:.0}%, Disk {:.0}%",
            vitals.cpu_pct, vitals.phys_used_pct, disk_active
        ),
        jump_filter: None,
    }
}

fn fnv1a_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn stable_group_id_root(root_key: ProcessKey) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    h = fnv1a_update(h, &[0u8]);
    h = fnv1a_update(h, &root_key.pid.to_le_bytes());
    fnv1a_update(h, &root_key.create_time_100ns.to_le_bytes())
}

fn stable_group_id_orphan(session_id: u32, lower_name: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    h = fnv1a_update(h, &[1u8]);
    h = fnv1a_update(h, &session_id.to_le_bytes());
    fnv1a_update(h, lower_name.as_bytes())
}

/// Groups processes via CreateTime-validated parent links (stopping at split boundaries)
/// and aggregates orphan multi-process siblings by (session_id, normalized_exe_name).
pub fn build_process_groups(processes: &[ProcessEntry]) -> Vec<ProcessGroup> {
    let by_pid: HashMap<u32, usize> = processes
        .iter()
        .enumerate()
        .map(|(idx, p)| (p.key.pid, idx))
        .collect();

    // Find valid root ancestor for each process without crossing split boundaries.
    let mut root_of: Vec<usize> = Vec::with_capacity(processes.len());
    for (idx, p) in processes.iter().enumerate() {
        let mut cur = idx;
        let mut seen = HashSet::new();
        seen.insert(cur);
        while let Some(&parent_idx) = by_pid.get(&processes[cur].ppid) {
            if !seen.insert(parent_idx) {
                break;
            }
            let parent = &processes[parent_idx];
            if parent.key.create_time_100ns > processes[cur].key.create_time_100ns {
                break;
            }
            let parent_lower = parent.name.to_ascii_lowercase();
            if SPLIT_BOUNDARIES.contains(&parent_lower.as_str()) {
                break;
            }
            cur = parent_idx;
        }
        // Only treat `cur` as parent group if it isn't a split boundary itself or is the process itself.
        let _ = p;
        root_of.push(cur);
    }

    let mut tree_buckets: HashMap<ProcessKey, Vec<usize>> = HashMap::new();
    for (idx, &root_idx) in root_of.iter().enumerate() {
        tree_buckets
            .entry(processes[root_idx].key)
            .or_default()
            .push(idx);
    }

    // Any singleton root whose exe name appears in multiple orphan roots gets grouped by (session_id, exe_name).
    let mut singleton_by_name: HashMap<(u32, String), Vec<usize>> = HashMap::new();
    let mut final_groups: Vec<ProcessGroup> = Vec::new();

    for (root_key, mut members) in tree_buckets {
        if members.len() == 1 {
            let idx = members[0];
            let p = &processes[idx];
            singleton_by_name
                .entry((p.session_id, p.name.to_ascii_lowercase()))
                .or_default()
                .push(idx);
        } else {
            members.sort_by_key(|&i| (processes[i].key.create_time_100ns, processes[i].key.pid));
            final_groups.push(summarize_group(
                stable_group_id_root(root_key),
                Some(root_key),
                &members,
                processes,
            ));
        }
    }

    for ((session_id, lower_name), mut members) in singleton_by_name {
        members.sort_by_key(|&i| (processes[i].key.create_time_100ns, processes[i].key.pid));
        if members.len() > 1 {
            let root_key = members
                .iter()
                .find(|&&i| processes[i].has_visible_window)
                .map(|&i| processes[i].key);
            final_groups.push(summarize_group(
                stable_group_id_orphan(session_id, &lower_name),
                root_key,
                &members,
                processes,
            ));
        } else {
            let idx = members[0];
            let p = &processes[idx];
            final_groups.push(summarize_group(
                stable_group_id_root(p.key),
                Some(p.key),
                &[idx],
                processes,
            ));
        }
    }

    final_groups.sort_by(|a, b| {
        b.max_score
            .total_cmp(&a.max_score)
            .then_with(|| b.total_cpu_pct.total_cmp(&a.total_cpu_pct))
            .then_with(|| a.display_name.cmp(&b.display_name))
            .then_with(|| a.group_id.cmp(&b.group_id))
    });
    final_groups
}

fn summarize_group(
    group_id: u64,
    root_key: Option<ProcessKey>,
    member_indices: &[usize],
    processes: &[ProcessEntry],
) -> ProcessGroup {
    let lead_idx = root_key
        .and_then(|rk| {
            member_indices
                .iter()
                .copied()
                .find(|&i| processes[i].key == rk)
        })
        .unwrap_or(member_indices[0]);
    let display_name = processes[lead_idx].name.clone();

    let mut total_cpu_pct = 0.0f32;
    let mut total_private_ws = 0u64;
    let mut total_io_bps = 0u64;
    let mut total_gpu_pct = 0.0f32;
    let mut total_gpu_vram = 0u64;
    let mut max_score = 0.0f32;
    let mut any_hung = false;
    let mut combined_flags = CulpritFlags::default();
    let mut children = Vec::with_capacity(member_indices.len());

    for &idx in member_indices {
        let p = &processes[idx];
        children.push(p.key);
        total_cpu_pct += p.cpu_pct;
        total_private_ws = total_private_ws.saturating_add(p.private_ws_bytes);
        total_io_bps = total_io_bps
            .saturating_add(p.io_read_bps)
            .saturating_add(p.io_write_bps);
        total_gpu_pct += p.gpu_pct;
        total_gpu_vram = total_gpu_vram.saturating_add(p.gpu_vram_bytes);
        max_score = max_score.max(p.sluggish_score);
        any_hung |= p.is_hung;
        combined_flags.0 |= p.flags.0;
    }

    ProcessGroup {
        group_id,
        display_name,
        root_key,
        children,
        total_cpu_pct,
        total_private_ws,
        total_io_bps,
        total_gpu_pct: total_gpu_pct.clamp(0.0, 100.0),
        total_gpu_vram,
        max_score,
        any_hung,
        combined_flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccessState, TerminationPolicy};

    fn dummy_proc(pid: u32, ppid: u32, create_time: u64, name: &str) -> ProcessEntry {
        ProcessEntry {
            key: ProcessKey {
                pid,
                create_time_100ns: create_time,
            },
            ppid,
            session_id: 1,
            name: name.into(),
            exe_path: None,
            cpu_pct: 1.0,
            single_core_pct: 4.0,
            cpu_sustained_streak: 0,
            private_ws_bytes: 10 * 1024 * 1024,
            working_set_bytes: 12 * 1024 * 1024,
            commit_bytes: 10 * 1024 * 1024,
            hard_faults_per_sec: 0.0,
            io_read_bps: 0,
            io_write_bps: 0,
            gpu_pct: 0.0,
            gpu_vram_bytes: 0,
            has_visible_window: false,
            close_hwnd: None,
            window_title: None,
            is_hung: false,
            eco_mode: None,
            priority_class: None,
            is_critical: None,
            policy: TerminationPolicy::Allowed,
            access: AccessState::Accessible,
            flags: CulpritFlags::default(),
            sluggish_score: 0.0,
            reasons: Vec::new(),
            alive: true,
        }
    }

    #[test]
    fn cpu_dpc_handles_idle_included_and_zero_dt() {
        assert_eq!(compute_cpu_dpc(0, 0, 0, 0, 0), (0.0, 0.0));
        // kernel=100 (includes idle=80), user=20 => total=120, busy=40 => 33.33%
        let (cpu, dpc) = compute_cpu_dpc(100, 20, 80, 6, 6);
        assert!((cpu - 33.3333).abs() < 0.05);
        assert!((dpc - 10.0).abs() < 0.05);
        // Underflow protection when idle > kernel
        let (cpu2, _) = compute_cpu_dpc(50, 50, 999, 0, 0);
        assert!(cpu2.is_finite() && (0.0..=100.0).contains(&cpu2));
    }

    #[test]
    fn pdh_idle_clamps_cleanly() {
        assert_eq!(clamp_pdh_active_from_idle(-12.0), 100.0);
        assert_eq!(clamp_pdh_active_from_idle(115.0), 0.0);
        assert_eq!(clamp_pdh_active_from_idle(f64::NAN), 0.0);
        assert!((clamp_pdh_active_from_idle(25.0) - 75.0).abs() < 0.01);
    }

    #[test]
    fn tree_respects_split_boundaries_and_create_time() {
        let mut explorer = dummy_proc(100, 50, 10, "explorer.exe");
        explorer.has_visible_window = true;
        let app_a = dummy_proc(200, 100, 20, "app_a.exe");
        // Recycled PID 200 lookalike: child claims ppid 200, but child create_time < parent
        let stale_child = dummy_proc(300, 200, 15, "stale.exe");
        let mut hung_child = dummy_proc(400, 200, 25, "worker.exe");
        hung_child.is_hung = true;

        let groups = build_process_groups(&[explorer, app_a, stale_child, hung_child]);
        // explorer stays separate from app_a; stale_child stays separate; app_a + hung_child group together
        assert_eq!(groups.len(), 3);
        let app_group = groups
            .iter()
            .find(|g| g.display_name.as_ref() == "app_a.exe")
            .unwrap();
        assert_eq!(app_group.children.len(), 2);
        assert!(app_group.any_hung);
    }

    #[test]
    fn stable_group_id_invariant_across_order_members_and_transitions() {
        let root = dummy_proc(200, 1, 1000, "app.exe");
        let child1 = dummy_proc(201, 200, 1100, "helper1.exe");
        let child2 = dummy_proc(202, 200, 1200, "helper2.exe");

        let g_single = build_process_groups(std::slice::from_ref(&root));
        assert_eq!(g_single.len(), 1);

        let g_pair = build_process_groups(&[root.clone(), child1.clone()]);
        assert_eq!(g_pair.len(), 1);
        assert_eq!(g_single[0].group_id, g_pair[0].group_id);
        assert_eq!(g_single[0].display_name, g_pair[0].display_name);

        let g_rev = build_process_groups(&[child2.clone(), child1.clone(), root.clone()]);
        assert_eq!(g_rev.len(), 1);
        assert_eq!(g_rev[0].group_id, g_single[0].group_id);
        assert_eq!(g_rev[0].display_name.as_ref(), "app.exe");
        assert_eq!(g_rev[0].children, vec![root.key, child1.key, child2.key]);

        // Distinct PIDs sharing identical create_time_100ns and name in different sessions must not collide
        let mut s0 = dummy_proc(300, 1, 1000, "svc.exe");
        s0.session_id = 0;
        let mut s1 = dummy_proc(301, 1, 1000, "svc.exe");
        s1.session_id = 1;
        let g_distinct = build_process_groups(&[s0, s1]);
        assert_eq!(g_distinct.len(), 2);
        assert_ne!(g_distinct[0].group_id, g_distinct[1].group_id);
    }

    #[test]
    fn orphan_group_id_and_lead_deterministic() {
        let mut a1 = dummy_proc(401, 1, 100, "worker.exe");
        a1.session_id = 1;
        let mut a2 = dummy_proc(402, 1, 200, "worker.exe");
        a2.session_id = 1;
        a2.has_visible_window = true;
        let mut a3 = dummy_proc(403, 1, 300, "worker.exe");
        a3.session_id = 1;

        let g_fwd = build_process_groups(&[a1.clone(), a2.clone(), a3.clone()]);
        let g_rev = build_process_groups(&[a3, a2.clone(), a1.clone()]);
        assert_eq!(g_fwd.len(), 1);
        assert_eq!(g_rev.len(), 1);
        assert_eq!(g_fwd[0].group_id, g_rev[0].group_id);
        assert_eq!(g_fwd[0].root_key, Some(a2.key));
        assert_eq!(g_fwd[0].children, g_rev[0].children);

        let mut b1 = dummy_proc(501, 1, 100, "worker.exe");
        b1.session_id = 2;
        let mut b2 = dummy_proc(502, 1, 200, "worker.exe");
        b2.session_id = 2;
        let g_other_session = build_process_groups(&[b1, b2]);
        assert_ne!(g_other_session[0].group_id, g_fwd[0].group_id);
    }

    #[test]
    fn culprit_thresholds_unified_250mb() {
        let mut p = dummy_proc(100, 1, 10, "idle.exe");
        p.cpu_pct = 0.0;
        p.private_ws_bytes = CULPRIT_PRIVATE_BYTES_THRESHOLD - 1;
        p.io_read_bps = CULPRIT_IO_BPS_THRESHOLD - 1;
        assert!(!is_culprit_process(&p));

        let procs = HashMap::from([(p.key, p.clone())]);
        let g = build_process_groups(&[p.clone()])[0].clone();
        assert!(!is_culprit_group(&g, &procs));

        p.private_ws_bytes = CULPRIT_PRIVATE_BYTES_THRESHOLD;
        assert!(is_culprit_process(&p));
        let g_ram = build_process_groups(&[p.clone()])[0].clone();
        assert!(is_culprit_group(&g_ram, &procs));

        p.private_ws_bytes = 1024;
        p.io_read_bps = CULPRIT_IO_BPS_THRESHOLD / 2;
        p.io_write_bps = CULPRIT_IO_BPS_THRESHOLD - p.io_read_bps;
        assert!(is_culprit_process(&p));

        p.io_read_bps = 0;
        p.io_write_bps = 0;
        p.cpu_pct = CULPRIT_CPU_PCT_THRESHOLD;
        assert!(is_culprit_process(&p));

        p.cpu_pct = 0.0;
        p.gpu_pct = CULPRIT_GPU_PCT_THRESHOLD;
        assert!(is_culprit_process(&p));

        p.gpu_pct = 0.0;
        p.sluggish_score = CULPRIT_SCORE_THRESHOLD;
        assert!(is_culprit_process(&p));

        // Group with low totals should still match if a child in `procs` is a culprit
        let mut child = dummy_proc(101, 100, 20, "child.exe");
        child.cpu_pct = 0.0;
        child.is_hung = true;
        let child_map = HashMap::from([(child.key, child.clone())]);
        let mut quiet_group = g;
        quiet_group.children = vec![child.key];
        assert!(is_culprit_group(&quiet_group, &child_map));
    }

    #[test]
    fn build_process_groups_tie_order_is_deterministic_across_permutations() {
        // Multiple distinct groups sharing identical (max_score, total_cpu_pct, display_name)
        // must still sort identically regardless of input slice order / HashMap iteration.
        let mut p1 = dummy_proc(101, 1, 1000, "svchost.exe");
        p1.session_id = 0;
        p1.cpu_pct = 0.0;

        let mut p2 = dummy_proc(102, 1, 2000, "svchost.exe");
        p2.session_id = 1;
        p2.cpu_pct = 0.0;

        let mut p3 = dummy_proc(103, 1, 3000, "svchost.exe");
        p3.session_id = 2;
        p3.cpu_pct = 0.0;

        let mut p4 = dummy_proc(104, 1, 4000, "svchost.exe");
        p4.session_id = 3;
        p4.cpu_pct = 0.0;

        let base = vec![p1.clone(), p2.clone(), p3.clone(), p4.clone()];
        let expected_ids: Vec<u64> = build_process_groups(&base)
            .into_iter()
            .map(|g| g.group_id)
            .collect();
        assert_eq!(expected_ids.len(), 4);

        let permutations = [
            vec![p4.clone(), p3.clone(), p2.clone(), p1.clone()],
            vec![p2.clone(), p4.clone(), p1.clone(), p3.clone()],
            vec![p3.clone(), p1.clone(), p4.clone(), p2.clone()],
            vec![p4.clone(), p1.clone(), p3.clone(), p2.clone()],
            vec![p3.clone(), p2.clone(), p4.clone(), p1.clone()],
        ];
        for (idx, perm) in permutations.iter().enumerate() {
            let ids: Vec<u64> = build_process_groups(perm)
                .into_iter()
                .map(|g| g.group_id)
                .collect();
            assert_eq!(ids, expected_ids, "permutation {idx} differed in tie order");
        }
    }
}
