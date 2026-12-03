pub mod nt_sys;
pub mod pdh;
pub mod system;

use std::collections::{HashMap, HashSet};
use std::mem::size_of;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetPriorityClass, GetProcessInformation, IsProcessCritical, OpenProcess,
    ProcessPowerThrottling, QueryFullProcessImageNameW, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::actions::{enable_debug_privilege_if_elevated, execute_action, is_process_elevated, restart_as_admin};
use crate::model::{
    AccessState, ActionOutcome, ProcessAction, ProcessEntry, ProcessKey, SamplerCmd, SystemVitals,
    TelemetrySnapshot,
};
use crate::platform::win_util::nt_path_to_dos_path;
use crate::policy::evaluate_policy;
use crate::scoring::{build_process_groups, compute_cpu_dpc, diagnose_pulse, ema, score_process};
use nt_sys::{query_all_processes, query_process_image_path_nt, query_system_cpu_times, SysCpuTimes};
use pdh::PdhCollector;
use system::{query_memory_stats, query_physical_net_octets, query_window_snapshot};

#[derive(Copy, Clone, Default)]
struct PrevProcSample {
    cpu_time_100ns: u64,
    hard_fault_count: u64,
    read_bytes: u64,
    write_bytes: u64,
    ema_cpu: f32,
    ema_read_bps: f32,
    ema_write_bps: f32,
    ema_faults: f32,
    ema_gpu: f32,
    sustained_cpu_streak: u8,
}

#[derive(Clone)]
struct CachedMeta {
    exe_path: Option<Box<str>>,
    priority_class: Option<u32>,
    eco_mode: Option<bool>,
    is_critical: Option<bool>,
    access_denied_limited: bool,
    refreshed_at: Instant,
}

pub struct SamplerHandle {
    pub cmd_tx: Sender<SamplerCmd>,
    pub latest_snapshot: Arc<Mutex<Option<TelemetrySnapshot>>>,
    pub outcome_rx: Receiver<ActionOutcome>,
}

/// Spawns the dedicated telemetry & action sampler thread (no async runtime).
pub fn start_sampler(repaint_cb: Option<Box<dyn Fn() + Send + 'static>>) -> SamplerHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel::<SamplerCmd>();
    let (outcome_tx, outcome_rx) = mpsc::channel::<ActionOutcome>();
    let latest_snapshot = Arc::new(Mutex::new(None));
    let snapshot_slot = Arc::clone(&latest_snapshot);

    std::thread::Builder::new()
        .name("perfmon-sampler".to_owned())
        .spawn(move || {
            sampler_loop(cmd_rx, snapshot_slot, outcome_tx, repaint_cb);
        })
        .expect("failed to spawn telemetry sampler thread");

    SamplerHandle {
        cmd_tx,
        latest_snapshot,
        outcome_rx,
    }
}

struct SamplerState {
    self_pid: u32,
    is_elevated: bool,
    nt_scratch: Vec<u64>,
    pdh: Option<PdhCollector>,
    prev_sys_cpu: Option<SysCpuTimes>,
    prev_net: Option<(u64, u64)>,
    prev_tick_at: Option<Instant>,
    prev_procs: HashMap<ProcessKey, PrevProcSample>,
    meta_cache: HashMap<ProcessKey, CachedMeta>,
    selected_key: Option<ProcessKey>,
    force_meta_keys: HashSet<ProcessKey>,
    vitals: SystemVitals,
}

impl SamplerState {
    fn new() -> Self {
        let is_elevated = is_process_elevated();
        if is_elevated {
            enable_debug_privilege_if_elevated();
        }
        Self {
            self_pid: unsafe { GetCurrentProcessId() },
            is_elevated,
            nt_scratch: Vec::new(),
            pdh: PdhCollector::new(),
            prev_sys_cpu: None,
            prev_net: None,
            prev_tick_at: None,
            prev_procs: HashMap::with_capacity(300),
            meta_cache: HashMap::with_capacity(300),
            selected_key: None,
            force_meta_keys: HashSet::new(),
            vitals: SystemVitals::default(),
        }
    }

    fn collect_tick(&mut self) -> TelemetrySnapshot {
        let now = Instant::now();
        let dt_secs = self
            .prev_tick_at
            .map(|t| (now - t).as_secs_f64().max(0.05))
            .unwrap_or(1.0);
        self.prev_tick_at = Some(now);

        let sys_cpu = query_system_cpu_times();
        let (cpu_pct, dpc_irq_pct) = if let Some(prev) = self.prev_sys_cpu {
            compute_cpu_dpc(
                sys_cpu.kernel.saturating_sub(prev.kernel),
                sys_cpu.user.saturating_sub(prev.user),
                sys_cpu.idle.saturating_sub(prev.idle),
                sys_cpu.dpc.saturating_sub(prev.dpc),
                sys_cpu.interrupt.saturating_sub(prev.interrupt),
            )
        } else {
            (0.0, 0.0)
        };
        self.prev_sys_cpu = Some(sys_cpu);

        let mem = query_memory_stats();
        let pdh_sample = self.pdh.as_mut().map(|p| p.sample()).unwrap_or_default();

        let (net_rx_bps, net_tx_bps) = match query_physical_net_octets() {
            Some(cur) => {
                let rates = if let Some(prev) = self.prev_net {
                    let rx = (cur.0.saturating_sub(prev.0) as f64 / dt_secs) as u64;
                    let tx = (cur.1.saturating_sub(prev.1) as f64 / dt_secs) as u64;
                    (rx, tx)
                } else {
                    (0, 0)
                };
                self.prev_net = Some(cur);
                rates
            }
            None => (0, 0),
        };

        let win_snap = query_window_snapshot();
        let raw_procs = query_all_processes(&mut self.nt_scratch).unwrap_or_default();

        let logical_cpus = sys_cpu.logical_cpus.max(1);
        let wall_100ns = dt_secs * 10_000_000.0;
        let total_cpu_capacity_100ns = wall_100ns * logical_cpus as f64;

        self.vitals.cpu_pct = cpu_pct;
        self.vitals.dpc_irq_pct = dpc_irq_pct;
        self.vitals.logical_cpus = logical_cpus;
        self.vitals.phys_used_bytes = mem.phys_used_bytes;
        self.vitals.phys_total_bytes = mem.phys_total_bytes;
        self.vitals.phys_used_pct = mem.phys_used_pct;
        self.vitals.commit_used_bytes = mem.commit_used_bytes;
        self.vitals.commit_limit_bytes = mem.commit_limit_bytes;
        self.vitals.commit_pct = mem.commit_pct;
        self.vitals.pages_per_sec = pdh_sample.pages_per_sec;
        self.vitals.disk_active_pct = pdh_sample.disk_active_pct;
        self.vitals.disk_avg_ms = pdh_sample.disk_avg_ms;
        self.vitals.disk_queue_len = pdh_sample.disk_queue_len;
        self.vitals.disk_read_bps = pdh_sample.disk_read_bps;
        self.vitals.disk_write_bps = pdh_sample.disk_write_bps;
        self.vitals.gpu_pct = pdh_sample.gpu_pct;
        self.vitals.gpu_vram_used_bytes = pdh_sample.gpu_vram_used_bytes;
        self.vitals.gpu_shared_used_bytes = pdh_sample.gpu_shared_used_bytes;
        self.vitals.net_rx_bps = net_rx_bps;
        self.vitals.net_tx_bps = net_tx_bps;
        self.vitals.hung_window_count = win_snap.hung_window_count;

        let mut next_prev_procs = HashMap::with_capacity(raw_procs.len());
        let mut entries = Vec::with_capacity(raw_procs.len());
        let mut top_cpu: Option<(Box<str>, f32)> = None;
        let mut top_disk: Option<(Box<str>, u64)> = None;
        let mut top_gpu: Option<(Box<str>, f32)> = None;

        for raw in raw_procs {
            if raw.pid == 0 {
                continue;
            }
            let key = ProcessKey {
                pid: raw.pid,
                create_time_100ns: raw.create_time_100ns,
            };

            let prev = self.prev_procs.get(&key).copied();
            let (raw_cpu, raw_faults, raw_read, raw_write) = if let Some(p) = prev {
                let d_cpu = raw.cpu_time_100ns.saturating_sub(p.cpu_time_100ns) as f64;
                let cpu = ((d_cpu / total_cpu_capacity_100ns) * 100.0).clamp(0.0, 100.0) as f32;
                let faults = (raw.hard_fault_count.saturating_sub(p.hard_fault_count) as f64 / dt_secs) as f32;
                let read = (raw.read_bytes.saturating_sub(p.read_bytes) as f64 / dt_secs) as f32;
                let write = (raw.write_bytes.saturating_sub(p.write_bytes) as f64 / dt_secs) as f32;
                (cpu, faults, read, write)
            } else {
                (0.0, 0.0, 0.0, 0.0)
            };

            let ema_cpu = prev.map(|p| ema(p.ema_cpu, raw_cpu, 0.4)).unwrap_or(raw_cpu);
            let ema_faults = prev.map(|p| ema(p.ema_faults, raw_faults, 0.4)).unwrap_or(raw_faults);
            let ema_read = prev.map(|p| ema(p.ema_read_bps, raw_read, 0.4)).unwrap_or(raw_read);
            let ema_write = prev.map(|p| ema(p.ema_write_bps, raw_write, 0.4)).unwrap_or(raw_write);
            let raw_gpu = pdh_sample.gpu_proc_pct.get(&raw.pid).copied().unwrap_or(0.0);
            let ema_gpu = prev.map(|p| ema(p.ema_gpu, raw_gpu, 0.4)).unwrap_or(raw_gpu);
            let gpu_vram_bytes = pdh_sample.gpu_proc_vram.get(&raw.pid).copied().unwrap_or(0);
            let single_core_pct = (ema_cpu * logical_cpus as f32).clamp(0.0, 100.0);

            let prev_streak = prev.map(|p| p.sustained_cpu_streak).unwrap_or(0);
            let sustained_cpu_streak = if ema_cpu >= 18.0 || single_core_pct >= 90.0 {
                prev_streak.saturating_add(1).min(10)
            } else {
                prev_streak.saturating_sub(1)
            };

            next_prev_procs.insert(
                key,
                PrevProcSample {
                    cpu_time_100ns: raw.cpu_time_100ns,
                    hard_fault_count: raw.hard_fault_count,
                    read_bytes: raw.read_bytes,
                    write_bytes: raw.write_bytes,
                    ema_cpu,
                    ema_read_bps: ema_read,
                    ema_write_bps: ema_write,
                    ema_faults,
                    ema_gpu,
                    sustained_cpu_streak,
                },
            );

            let win_info = win_snap.by_pid.get(&raw.pid);
            let is_hung = win_info.is_some_and(|w| w.is_hung);
            let io_read_bps = ema_read.max(0.0) as u64;
            let io_write_bps = ema_write.max(0.0) as u64;
            let io_total = io_read_bps.saturating_add(io_write_bps);

            if ema_cpu > top_cpu.as_ref().map(|x| x.1).unwrap_or(1.0) {
                top_cpu = Some((raw.name.clone(), ema_cpu));
            }
            if io_total > top_disk.as_ref().map(|x| x.1).unwrap_or(1024 * 1024) {
                top_disk = Some((raw.name.clone(), io_total));
            }
            if ema_gpu > top_gpu.as_ref().map(|x| x.1).unwrap_or(1.0) {
                top_gpu = Some((raw.name.clone(), ema_gpu));
            }

            // Lazily query metadata for visible/active/hung/expensive/selected processes to avoid OpenProcess churn on all 250+ idle tasks.
            let forced_meta = self.force_meta_keys.remove(&key);
            let should_query_meta = forced_meta
                || self.selected_key == Some(key)
                || is_hung
                || win_info.is_some()
                || ema_cpu >= 2.0
                || raw.private_ws_bytes >= 100 * 1024 * 1024
                || io_total >= 1024 * 1024;

            let meta = if should_query_meta {
                self.get_or_refresh_meta(key, raw.pid, now)
            } else {
                self.meta_cache.get(&key).cloned()
            };

            let exe_path = meta.as_ref().and_then(|m| m.exe_path.clone());
            let is_critical = meta.as_ref().and_then(|m| m.is_critical);
            let policy = evaluate_policy(
                raw.pid,
                raw.ppid,
                raw.session_id,
                self.self_pid,
                &raw.name,
                exe_path.as_deref(),
                is_critical,
            );

            let access = match meta.as_ref() {
                Some(m) if m.access_denied_limited => {
                    if self.is_elevated {
                        AccessState::ProtectedPpl
                    } else {
                        AccessState::NeedsElevation
                    }
                }
                _ => AccessState::Accessible,
            };

            let mut entry = ProcessEntry {
                key,
                ppid: raw.ppid,
                session_id: raw.session_id,
                name: raw.name,
                exe_path,
                cpu_pct: ema_cpu,
                single_core_pct,
                cpu_sustained_streak: sustained_cpu_streak,
                private_ws_bytes: raw.private_ws_bytes,
                working_set_bytes: raw.working_set_bytes,
                commit_bytes: raw.commit_bytes,
                hard_faults_per_sec: ema_faults,
                io_read_bps,
                io_write_bps,
                gpu_pct: ema_gpu,
                gpu_vram_bytes,
                has_visible_window: win_info.is_some_and(|w| w.has_visible_window),
                close_hwnd: win_info.and_then(|w| w.close_hwnd),
                window_title: win_info.and_then(|w| w.title.clone()),
                is_hung,
                eco_mode: meta.as_ref().and_then(|m| m.eco_mode),
                priority_class: meta.as_ref().and_then(|m| m.priority_class),
                is_critical,
                policy,
                access,
                flags: Default::default(),
                sluggish_score: 0.0,
                reasons: Vec::new(),
                alive: true,
            };

            let is_fg = win_snap.foreground_pid == Some(raw.pid);
            score_process(&mut entry, &self.vitals, is_fg);
            entries.push(entry);
        }

        self.prev_procs = next_prev_procs;
        self.meta_cache.retain(|k, _| self.prev_procs.contains_key(k));

        self.vitals.top_cpu_name = top_cpu.as_ref().map(|x| x.0.clone());
        self.vitals.top_cpu_pct = top_cpu.map(|x| x.1).unwrap_or(0.0);
        self.vitals.top_disk_name = top_disk.as_ref().map(|x| x.0.clone());
        self.vitals.top_disk_bps = top_disk.map(|x| x.1).unwrap_or(0);
        self.vitals.top_gpu_name = top_gpu.as_ref().map(|x| x.0.clone());
        self.vitals.top_gpu_pct = top_gpu.map(|x| x.1).unwrap_or(0.0);

        self.vitals.cpu_history.push(self.vitals.cpu_pct);
        self.vitals.mem_history.push(self.vitals.phys_used_pct);
        self.vitals
            .disk_history
            .push(self.vitals.disk_active_pct.unwrap_or(0.0));
        self.vitals
            .gpu_history
            .push(self.vitals.gpu_pct.unwrap_or(0.0));
        let mbps = ((net_rx_bps + net_tx_bps) as f64 * 8.0 / 1_000_000.0) as f32;
        self.vitals.net_history.push(mbps);
        self.vitals.hung_ticks.push(self.vitals.hung_window_count > 0);

        let pulse = diagnose_pulse(&self.vitals, &entries);
        let groups = build_process_groups(&entries);

        TelemetrySnapshot {
            vitals: self.vitals.clone(),
            pulse,
            processes: entries,
            groups,
            is_elevated: self.is_elevated,
            pdh_available: self.pdh.is_some(),
        }
    }

    fn get_or_refresh_meta(&mut self, key: ProcessKey, pid: u32, now: Instant) -> Option<CachedMeta> {
        if let Some(existing) = self.meta_cache.get(&key) {
            if now.duration_since(existing.refreshed_at) < Duration::from_secs(4) {
                return Some(existing.clone());
            }
        }
        let fresh = query_process_meta(pid, now);
        self.meta_cache.insert(key, fresh.clone());
        Some(fresh)
    }
}

fn query_process_meta(pid: u32, now: Instant) -> CachedMeta {
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        let err = unsafe { GetLastError() };
        let nt_path = query_process_image_path_nt(pid)
            .map(|p| nt_path_to_dos_path(&p).unwrap_or(p).into_boxed_str());
        return CachedMeta {
            exe_path: nt_path,
            priority_class: None,
            eco_mode: None,
            is_critical: None,
            access_denied_limited: err == ERROR_ACCESS_DENIED,
            refreshed_at: now,
        };
    }

    let mut path_buf = [0u16; 512];
    let mut path_len = path_buf.len() as u32;
    let exe_path = if unsafe {
        QueryFullProcessImageNameW(handle, 0, path_buf.as_mut_ptr(), &mut path_len)
    } != 0
        && path_len > 0
    {
        Some(String::from_utf16_lossy(&path_buf[..path_len as usize]).into_boxed_str())
    } else {
        query_process_image_path_nt(pid)
            .map(|p| nt_path_to_dos_path(&p).unwrap_or(p).into_boxed_str())
    };

    let prio = unsafe { GetPriorityClass(handle) };
    let priority_class = if prio != 0 { Some(prio) } else { None };

    let mut crit = 0i32;
    let is_critical = if unsafe { IsProcessCritical(handle, &mut crit) } != 0 {
        Some(crit != 0)
    } else {
        None
    };

    let mut throttle = PROCESS_POWER_THROTTLING_STATE {
        Version: 1,
        ControlMask: 0,
        StateMask: 0,
    };
    let eco_mode = if unsafe {
        GetProcessInformation(
            handle,
            ProcessPowerThrottling,
            (&mut throttle as *mut PROCESS_POWER_THROTTLING_STATE).cast(),
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    } != 0
    {
        Some(
            (throttle.ControlMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0
                && (throttle.StateMask & PROCESS_POWER_THROTTLING_EXECUTION_SPEED) != 0,
        )
    } else {
        None
    };

    unsafe { CloseHandle(handle) };

    CachedMeta {
        exe_path,
        priority_class,
        eco_mode,
        is_critical,
        access_denied_limited: false,
        refreshed_at: now,
    }
}

fn sampler_loop(
    cmd_rx: Receiver<SamplerCmd>,
    snapshot_slot: Arc<Mutex<Option<TelemetrySnapshot>>>,
    outcome_tx: Sender<ActionOutcome>,
    repaint_cb: Option<Box<dyn Fn() + Send + 'static>>,
) {
    let mut state = SamplerState::new();
    let mut interval = Duration::from_millis(1000);
    let mut paused = false;
    let mut minimized = false;

    // Initial baseline + first visible sample
    let _ = state.collect_tick();
    std::thread::sleep(Duration::from_millis(150));
    publish_snapshot(&mut state, &snapshot_slot, &repaint_cb);

    loop {
        let cmd = if paused || minimized {
            // Sleep completely with 0.0% CPU when paused or minimized.
            match cmd_rx.recv() {
                Ok(c) => Some(c),
                Err(_) => break,
            }
        } else {
            match cmd_rx.recv_timeout(interval) {
                Ok(c) => Some(c),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        };

        let mut should_sample = cmd.is_none();
        if let Some(c) = cmd {
            match c {
                SamplerCmd::Shutdown => break,
                SamplerCmd::ForceRefresh => should_sample = true,
                SamplerCmd::SetIntervalMs(ms) => {
                    interval = Duration::from_millis(ms.max(250));
                }
                SamplerCmd::SetPaused(p) => {
                    paused = p;
                }
                SamplerCmd::SetMinimized(m) => {
                    let restored = minimized && !m;
                    minimized = m;
                    if restored && !paused {
                        should_sample = true;
                    }
                }
                SamplerCmd::SelectProcess(k) => {
                    let changed = state.selected_key != k;
                    state.selected_key = k;
                    if changed {
                        if let Some(sel) = k {
                            if !state.meta_cache.contains_key(&sel) {
                                state.force_meta_keys.insert(sel);
                                should_sample = true;
                            }
                        }
                    }
                }
                SamplerCmd::ExecuteAction(action) => {
                    let target_key = match &action {
                        ProcessAction::ToggleEcoMode { key, .. }
                        | ProcessAction::GracefulClose { key, .. }
                        | ProcessAction::ForceKill { key }
                        | ProcessAction::EndTree { key }
                        | ProcessAction::RestartExplorer { key } => Some(*key),
                        ProcessAction::OpenFolder { .. } => None,
                    };
                    let outcome = execute_action(action, &mut state.nt_scratch, state.is_elevated);
                    if let Some(k) = target_key {
                        state.meta_cache.remove(&k);
                        state.force_meta_keys.insert(k);
                    }
                    let _ = outcome_tx.send(outcome);
                    should_sample = true;
                }
                SamplerCmd::RestartAsAdmin(hwnd) => {
                    let outcome = restart_as_admin(hwnd);
                    let _ = outcome_tx.send(outcome);
                    if let Some(cb) = &repaint_cb {
                        cb();
                    }
                }
            }
        }

        if should_sample && !minimized {
            publish_snapshot(&mut state, &snapshot_slot, &repaint_cb);
        }
    }
}

fn publish_snapshot(
    state: &mut SamplerState,
    snapshot_slot: &Arc<Mutex<Option<TelemetrySnapshot>>>,
    repaint_cb: &Option<Box<dyn Fn() + Send + 'static>>,
) {
    let snap = state.collect_tick();
    if let Ok(mut guard) = snapshot_slot.lock() {
        *guard = Some(snap);
    }
    if let Some(cb) = repaint_cb {
        cb();
    }
}
