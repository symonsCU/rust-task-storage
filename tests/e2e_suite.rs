//! Opaque-box E2E test suite for `rust-task-storage` (Stage 1: Tiers 1–4).
//!
//! Uses only stable public APIs so it compiles and passes cleanly throughout
//! parallel M1–M4 refactoring.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::time::{Duration, Instant};

use eframe::egui::{vec2, Pos2, Rect};
use egui_kittest::kittest::Queryable;
use egui_kittest::Harness;

use rust_task_storage::actions::{execute_action, is_process_elevated};
use rust_task_storage::model::{
    AccessState, ActionOutcome, CulpritFilter, CulpritFlags, ProcessAction, ProcessEntry,
    ProcessKey, PulseSeverity, RingBuffer, SamplerCmd, SystemVitals, TerminationPolicy,
};
use rust_task_storage::policy::evaluate_policy;
use rust_task_storage::scoring::{
    build_process_groups, clamp_pdh_active_from_idle, compute_cpu_dpc, diagnose_pulse, ema,
    score_process,
};
use rust_task_storage::storage::model::{ext_color_and_desc, ProgramEvent, ScanEvent, StorageTree};
use rust_task_storage::storage::programs::{load_installed_programs, spawn_load_programs};
use rust_task_storage::storage::scanner::{
    delete_permanently, enumerate_drives, is_critical_windows_path, move_to_recycle_bin, spawn_scan,
};
use rust_task_storage::telemetry::nt_sys::{query_all_processes, query_system_cpu_times};
use rust_task_storage::telemetry::system::{
    query_memory_stats, query_physical_net_octets, query_window_snapshot,
};
use rust_task_storage::telemetry::{start_sampler, SamplerHandle};
use rust_task_storage::ui::storage::StorageTabController;
use rust_task_storage::ui::treemap::{build_treemap_leaves, squarify};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static BASELINE_PROC: OnceLock<ProcessEntry> = OnceLock::new();

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rts_e2e_{prefix}_{}_{}", std::process::id(), id));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("failed to create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn mkdir(&self, rel: &str) -> PathBuf {
        let p = self.path.join(rel);
        std::fs::create_dir_all(&p).expect("failed to create nested temp dir");
        p
    }

    fn write_sized_file(&self, rel: &str, size: usize) -> PathBuf {
        let p = self.path.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("failed to create parent dir");
        }
        let data = vec![b'x'; size];
        std::fs::write(&p, &data).expect("failed to write temp fixture file");
        p
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn_benign_ping(seconds: u32) -> Self {
        let child = Command::new("cmd.exe")
            .args([
                "/c",
                "ping",
                "-n",
                &seconds.to_string(),
                "127.0.0.1",
                ">nul",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn benign child process");
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().expect("child already consumed").id()
    }

    fn wait_exit(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let pid = c.id();
            if matches!(c.try_wait(), Ok(None)) {
                // Best-effort tree cleanup so ping.exe doesn't linger on panic.
                let _ = Command::new("taskkill")
                    .args(["/F", "/T", "/PID", &pid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = c.kill();
            }
            let _ = c.wait();
        }
    }
}

struct SamplerGuard {
    handle: Option<SamplerHandle>,
}

impl SamplerGuard {
    fn start() -> Self {
        Self {
            handle: Some(start_sampler(None)),
        }
    }

    fn get(&self) -> &SamplerHandle {
        self.handle.as_ref().expect("sampler already shut down")
    }

    fn wait_for_snapshot(
        &self,
        timeout: Duration,
    ) -> Option<rust_task_storage::model::TelemetrySnapshot> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(mut guard) = self.get().latest_snapshot.lock() {
                if let Some(snap) = guard.take() {
                    return Some(snap);
                }
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        None
    }

    fn clear_snapshot(&self) {
        if let Ok(mut guard) = self.get().latest_snapshot.lock() {
            *guard = None;
        }
    }
}

impl Drop for SamplerGuard {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = h.cmd_tx.send(SamplerCmd::Shutdown);
        }
    }
}

fn baseline_proc() -> &'static ProcessEntry {
    BASELINE_PROC.get_or_init(|| {
        let sampler = SamplerGuard::start();
        let snap = sampler
            .wait_for_snapshot(Duration::from_secs(5))
            .expect("sampler failed to emit baseline snapshot for ProcessEntry fixture");
        snap.processes
            .into_iter()
            .next()
            .expect("baseline snapshot contained zero processes")
    })
}

fn make_proc(pid: u32, ppid: u32, create_time_100ns: u64, name: &str) -> ProcessEntry {
    let mut p = baseline_proc().clone();
    p.key = ProcessKey {
        pid,
        create_time_100ns,
    };
    p.ppid = ppid;
    p.session_id = 1;
    p.name = name.into();
    p.exe_path = None;
    p.cpu_pct = 0.0;
    p.single_core_pct = 0.0;
    p.cpu_sustained_streak = 0;
    p.private_ws_bytes = 10 * 1024 * 1024;
    p.working_set_bytes = 12 * 1024 * 1024;
    p.commit_bytes = 10 * 1024 * 1024;
    p.hard_faults_per_sec = 0.0;
    p.io_read_bps = 0;
    p.io_write_bps = 0;
    p.gpu_pct = 0.0;
    p.gpu_vram_bytes = 0;
    p.has_visible_window = false;
    p.close_hwnd = None;
    p.window_title = None;
    p.is_hung = false;
    p.eco_mode = None;
    p.priority_class = None;
    p.is_critical = None;
    p.policy = TerminationPolicy::Allowed;
    p.access = AccessState::Accessible;
    p.flags = CulpritFlags::default();
    p.sluggish_score = 0.0;
    p.reasons.clear();
    p.alive = true;
    p
}

fn scan_dir_sync(root: &Path) -> Result<StorageTree, String> {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    spawn_scan(root.to_string_lossy().into_owned(), tx, cancel, None);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("scan timed out".to_owned());
        }
        #[allow(unreachable_patterns)]
        match rx.recv_timeout(rem) {
            Ok(ScanEvent::Progress(_)) => {}
            Ok(ScanEvent::Completed(tree)) => return Ok(tree),
            Ok(ScanEvent::Cancelled) => return Err("scan cancelled".to_owned()),
            Ok(ScanEvent::Error(e)) => return Err(e),
            Ok(_) => {}
            Err(e) => return Err(format!("scan channel error: {e}")),
        }
    }
}

// ============================================================================
// Tier 1 — Feature Coverage (Stage 1)
// ============================================================================
mod tier1_feature_coverage {
    use super::*;

    #[test]
    fn t1_f1_04_minimized_sampler_sleep_and_restore() {
        let sampler = SamplerGuard::start();
        let initial = sampler.wait_for_snapshot(Duration::from_secs(4));
        assert!(initial.is_some(), "sampler should emit initial snapshot");

        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetMinimized(true));
        std::thread::sleep(Duration::from_millis(150));
        sampler.clear_snapshot();

        // Default interval is 1000ms; waiting 1300ms while minimized must emit 0 ticks.
        std::thread::sleep(Duration::from_millis(1300));
        let while_min = sampler.get().latest_snapshot.lock().unwrap().take();
        assert!(
            while_min.is_none(),
            "sampler must sleep without publishing snapshots while minimized"
        );

        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetMinimized(false));
        let restored = sampler.wait_for_snapshot(Duration::from_secs(2));
        let snap = restored.expect("sampler must wake and emit snapshot on restore");
        assert!(snap.vitals.logical_cpus >= 1);
        assert!(!snap.processes.is_empty());
    }

    #[test]
    fn t1_f2_01_diagnose_pulse_precedence_and_jump_filter() {
        let mut hung_proc = make_proc(101, 1, 10, "hang_app.exe");
        hung_proc.is_hung = true;

        // 1. Hung beats all other overloaded metrics.
        let mut v_all = SystemVitals {
            hung_window_count: 1,
            disk_active_pct: Some(95.0),
            disk_avg_ms: Some(40.0),
            phys_used_pct: 95.0,
            cpu_pct: 95.0,
            gpu_pct: Some(95.0),
            top_disk_name: Some("disk_hog.exe".into()),
            top_cpu_name: Some("cpu_hog.exe".into()),
            top_gpu_name: Some("gpu_hog.exe".into()),
            ..SystemVitals::default()
        };
        let p1 = diagnose_pulse(&v_all, std::slice::from_ref(&hung_proc));
        assert_eq!(p1.severity, PulseSeverity::Sluggish);
        assert_eq!(p1.jump_filter, Some(CulpritFilter::Hung));
        assert!(p1.headline.contains("hang_app.exe"));

        // 2. Disk beats RAM/CPU/GPU.
        v_all.hung_window_count = 0;
        let p2 = diagnose_pulse(&v_all, &[]);
        assert_eq!(p2.severity, PulseSeverity::Sluggish);
        assert_eq!(p2.jump_filter, Some(CulpritFilter::Disk));
        assert!(p2.headline.contains("disk_hog.exe"));

        // 3. RAM beats CPU/GPU.
        v_all.disk_active_pct = Some(10.0);
        v_all.disk_avg_ms = Some(1.0);
        let p3 = diagnose_pulse(&v_all, &[]);
        assert_eq!(p3.severity, PulseSeverity::Sluggish);
        assert_eq!(p3.jump_filter, Some(CulpritFilter::Ram));

        // 4. CPU beats GPU.
        v_all.phys_used_pct = 40.0;
        v_all.commit_pct = 40.0;
        let p4 = diagnose_pulse(&v_all, &[]);
        assert_eq!(p4.severity, PulseSeverity::Sluggish);
        assert_eq!(p4.jump_filter, Some(CulpritFilter::Cpu));
        assert!(p4.headline.contains("cpu_hog.exe"));

        // 5. GPU sluggish.
        v_all.cpu_pct = 20.0;
        let p5 = diagnose_pulse(&v_all, &[]);
        assert_eq!(p5.severity, PulseSeverity::Sluggish);
        assert_eq!(p5.jump_filter, Some(CulpritFilter::Gpu));
        assert!(p5.headline.contains("gpu_hog.exe"));

        // 6. Elevated (CPU >= 60, below 80).
        let v_elev = SystemVitals {
            cpu_pct: 65.0,
            phys_used_pct: 50.0,
            disk_active_pct: Some(20.0),
            ..SystemVitals::default()
        };
        let p6 = diagnose_pulse(&v_elev, &[]);
        assert_eq!(p6.severity, PulseSeverity::Elevated);
        assert_eq!(p6.jump_filter, None);

        // 7. Healthy.
        let v_ok = SystemVitals {
            cpu_pct: 12.0,
            phys_used_pct: 40.0,
            disk_active_pct: Some(5.0),
            gpu_pct: Some(3.0),
            ..SystemVitals::default()
        };
        let p7 = diagnose_pulse(&v_ok, &[]);
        assert_eq!(p7.severity, PulseSeverity::Healthy);
        assert_eq!(p7.jump_filter, None);
    }

    #[test]
    fn t1_f3_01_compute_cpu_dpc_arithmetic() {
        // kernel = 1000 (includes idle = 800), user = 200 -> total = 1200, busy = 400 => 33.3333%
        // dpc = 60, irq = 60 -> 120 / 1200 => 10.0%
        let (cpu, dpc) = compute_cpu_dpc(1000, 200, 800, 60, 60);
        assert!((cpu - 33.3333).abs() < 0.01, "cpu={cpu}");
        assert!((dpc - 10.0).abs() < 0.01, "dpc={dpc}");

        let (full_cpu, zero_dpc) = compute_cpu_dpc(500, 500, 0, 0, 0);
        assert!((full_cpu - 100.0).abs() < 0.01);
        assert!((zero_dpc - 0.0).abs() < 0.01);

        let (idle_cpu, _) = compute_cpu_dpc(500, 0, 500, 0, 0);
        assert!((idle_cpu - 0.0).abs() < 0.01);
    }

    #[test]
    fn t1_f3_02_live_os_telemetry_queries() {
        let cpu = query_system_cpu_times();
        assert!(cpu.logical_cpus >= 1);
        assert!(cpu.kernel > 0 || cpu.user > 0);

        let mem = query_memory_stats();
        assert!(mem.phys_total_bytes > 0);
        assert!(mem.phys_used_bytes <= mem.phys_total_bytes);
        assert!(mem.commit_limit_bytes > 0);
        assert!((0.0..=100.0).contains(&mem.phys_used_pct));

        let net = query_physical_net_octets();
        assert!(net.is_some(), "GetIfTable2Ex should return Some");

        let win = query_window_snapshot();
        // Verify window snapshot query returns cleanly and foreground_pid (if any) is nonzero.
        if let Some(fg) = win.foreground_pid {
            assert_ne!(fg, 0);
        }

        let mut scratch = Vec::new();
        let procs = query_all_processes(&mut scratch).expect("query_all_processes failed");
        let self_pid = std::process::id();
        assert!(procs.iter().any(|p| p.pid == self_pid));
    }

    #[test]
    fn t1_f3_03_clamp_pdh_active_from_idle_and_ema() {
        assert!((clamp_pdh_active_from_idle(25.0) - 75.0).abs() < 0.01);
        assert!((clamp_pdh_active_from_idle(0.0) - 100.0).abs() < 0.01);
        assert!((clamp_pdh_active_from_idle(100.0) - 0.0).abs() < 0.01);

        let mut val = 0.0f32;
        for _ in 0..20 {
            let next = ema(val, 100.0, 0.4);
            assert!(next > val && next <= 100.0);
            val = next;
        }
        assert!(val > 99.9);
    }

    #[test]
    fn t1_f4_01_score_process_all_six_signals() {
        let high_vitals = SystemVitals {
            cpu_pct: 80.0,
            phys_total_bytes: 16 * 1024 * 1024 * 1024,
            phys_used_pct: 85.0,
            disk_active_pct: Some(80.0),
            disk_avg_ms: Some(15.0),
            disk_read_bps: Some(30 * 1024 * 1024),
            gpu_pct: Some(85.0),
            ..SystemVitals::default()
        };

        // 1. HUNG_UI
        let mut p1 = make_proc(10, 1, 1, "hung.exe");
        p1.is_hung = true;
        score_process(&mut p1, &high_vitals, false);
        assert!(p1.flags.contains(CulpritFlags::HUNG_UI));
        assert!(p1.sluggish_score >= 45.0);
        assert!(!p1.reasons.is_empty());

        // 2. SUSTAINED_CPU
        let mut p2 = make_proc(11, 1, 2, "cpu.exe");
        p2.cpu_sustained_streak = 4;
        p2.cpu_pct = 35.0;
        p2.single_core_pct = 95.0;
        score_process(&mut p2, &high_vitals, false);
        assert!(p2.flags.contains(CulpritFlags::SUSTAINED_CPU));
        assert!(p2.sluggish_score > 0.0 && p2.sluggish_score <= 30.0);

        // 3. RAM_PRESSURE
        let mut p3 = make_proc(12, 1, 3, "ram.exe");
        p3.hard_faults_per_sec = 40.0;
        p3.private_ws_bytes = 2 * 1024 * 1024 * 1024;
        score_process(&mut p3, &high_vitals, false);
        assert!(p3.flags.contains(CulpritFlags::RAM_PRESSURE));
        assert!(p3.sluggish_score > 0.0 && p3.sluggish_score <= 25.0);

        // 4. DISK_SPIKE
        let mut p4 = make_proc(13, 1, 4, "disk.exe");
        p4.io_read_bps = 25 * 1024 * 1024;
        score_process(&mut p4, &high_vitals, false);
        assert!(p4.flags.contains(CulpritFlags::DISK_SPIKE));
        assert!(p4.sluggish_score >= 5.0 && p4.sluggish_score <= 25.0);

        // 5. PRIORITY_INVERSION
        let mut p5 = make_proc(14, 1, 5, "prio.exe");
        p5.priority_class = Some(0x80); // HIGH_PRIORITY_CLASS
        p5.cpu_pct = 10.0;
        score_process(&mut p5, &high_vitals, false);
        assert!(p5.flags.contains(CulpritFlags::PRIORITY_INVERSION));
        assert!((p5.sluggish_score - 10.0).abs() < 0.01);

        // 6. HIGH_GPU
        let mut p6 = make_proc(15, 1, 6, "gpu.exe");
        p6.gpu_pct = 55.0;
        p6.gpu_vram_bytes = 512 * 1024 * 1024;
        score_process(&mut p6, &high_vitals, false);
        assert!(p6.flags.contains(CulpritFlags::HIGH_GPU));
        assert!(p6.sluggish_score >= 4.0 && p6.sluggish_score <= 20.0);

        // Eco mode alone sets ECO_MODE flag without any_culprit()
        let mut p_eco = make_proc(16, 1, 7, "eco.exe");
        p_eco.eco_mode = Some(true);
        score_process(&mut p_eco, &SystemVitals::default(), false);
        assert!(p_eco.flags.contains(CulpritFlags::ECO_MODE));
        assert!(!p_eco.flags.any_culprit());
    }

    #[test]
    fn t1_f4_02_build_process_groups_hierarchy_and_split_boundaries() {
        let mut explorer = make_proc(100, 50, 10, "explorer.exe");
        explorer.has_visible_window = true;
        let app = make_proc(200, 100, 20, "app.exe");
        let worker = make_proc(201, 200, 25, "worker.exe");

        let svchost = make_proc(300, 50, 10, "svchost.exe");
        let svc_child = make_proc(301, 300, 30, "svc_child.exe");

        let mut chrome_vis = make_proc(400, 9999, 40, "chrome.exe");
        chrome_vis.session_id = 1;
        chrome_vis.has_visible_window = true;
        let mut chrome_bg = make_proc(401, 9999, 45, "chrome.exe");
        chrome_bg.session_id = 1;

        let mut chrome_s2 = make_proc(402, 9999, 50, "chrome.exe");
        chrome_s2.session_id = 2;

        let groups = build_process_groups(&[
            explorer,
            app.clone(),
            worker.clone(),
            svchost,
            svc_child,
            chrome_vis.clone(),
            chrome_bg.clone(),
            chrome_s2,
        ]);

        assert_eq!(groups.len(), 6);

        let app_grp = groups
            .iter()
            .find(|g| g.root_key == Some(app.key))
            .expect("app group missing");
        assert_eq!(app_grp.children.len(), 2);
        assert!(app_grp.children.contains(&app.key));
        assert!(app_grp.children.contains(&worker.key));

        let explorer_grp = groups
            .iter()
            .find(|g| g.display_name.as_ref() == "explorer.exe")
            .unwrap();
        assert_eq!(explorer_grp.children.len(), 1);

        let svc_grp = groups
            .iter()
            .find(|g| g.display_name.as_ref() == "svchost.exe")
            .unwrap();
        assert_eq!(svc_grp.children.len(), 1);

        let chrome_s1_grp = groups
            .iter()
            .find(|g| g.display_name.as_ref() == "chrome.exe" && g.children.len() == 2)
            .expect("session 1 orphan chrome group missing");
        assert_eq!(chrome_s1_grp.root_key, Some(chrome_vis.key));
        assert!(chrome_s1_grp.children.contains(&chrome_bg.key));
    }

    #[test]
    fn t1_f5_01_evaluate_policy_three_tier_matrix() {
        let self_pid = 7777;
        assert_eq!(
            evaluate_policy(self_pid, 100, 1, self_pid, "app.exe", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(0, 0, 0, self_pid, "System Idle Process", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(4, 0, 0, self_pid, "System", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(500, 100, 1, self_pid, "benign.exe", None, Some(true)),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(120, 4, 0, self_pid, "Registry", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(121, 4, 0, self_pid, "MemCompression", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(122, 4, 0, self_pid, "vmmemWSL", None, None),
            TerminationPolicy::Allowed
        );
        assert_eq!(
            evaluate_policy(
                600,
                500,
                0,
                self_pid,
                "services.exe",
                Some(r"C:\Windows\System32\services.exe"),
                None
            ),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(
                601,
                500,
                1,
                self_pid,
                "csrss.exe",
                Some(r"C:\Temp\csrss.exe"),
                None
            ),
            TerminationPolicy::Allowed
        );

        for shell in [
            "dwm.exe",
            "explorer.exe",
            "ApplicationFrameHost.exe",
            "svchost.exe",
            "RuntimeBroker.exe",
        ] {
            assert_eq!(
                evaluate_policy(800, 500, 1, self_pid, shell, None, None),
                TerminationPolicy::WarnStrong,
                "{shell} should be WarnStrong"
            );
        }

        assert_eq!(
            evaluate_policy(
                900,
                500,
                1,
                self_pid,
                "notepad.exe",
                Some(r"C:\Windows\System32\notepad.exe"),
                None
            ),
            TerminationPolicy::Allowed
        );
    }

    #[test]
    fn t1_f5_02_live_child_process_eco_mode_and_end_tree() {
        let mut child = ChildGuard::spawn_benign_ping(30);
        let child_pid = child.id();

        let mut scratch = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut root_key = None;
        let mut has_descendant = false;

        while Instant::now() < deadline {
            let procs = query_all_processes(&mut scratch).expect("query_all_processes failed");
            if let Some(root) = procs.iter().find(|p| p.pid == child_pid) {
                root_key = Some(ProcessKey {
                    pid: root.pid,
                    create_time_100ns: root.create_time_100ns,
                });
                if procs
                    .iter()
                    .any(|p| p.ppid == child_pid && p.create_time_100ns >= root.create_time_100ns)
                {
                    has_descendant = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let key = root_key.expect("spawned cmd.exe child should appear in process list");
        assert!(
            has_descendant,
            "cmd.exe should spawn ping.exe descendant before EndTree"
        );
        let elevated = is_process_elevated();

        let eco_on = execute_action(
            ProcessAction::ToggleEcoMode { key, enable: true },
            &mut scratch,
            elevated,
        );
        assert!(
            matches!(
                eco_on,
                ActionOutcome::Success(_) | ActionOutcome::PartialEcoModeError(_)
            ),
            "unexpected ToggleEcoMode(true) outcome: {eco_on:?}"
        );

        let eco_off = execute_action(
            ProcessAction::ToggleEcoMode { key, enable: false },
            &mut scratch,
            elevated,
        );
        assert!(
            matches!(
                eco_off,
                ActionOutcome::Success(_) | ActionOutcome::PartialEcoModeError(_)
            ),
            "unexpected ToggleEcoMode(false) outcome: {eco_off:?}"
        );

        let end_res = execute_action(ProcessAction::EndTree { key }, &mut scratch, elevated);
        assert!(
            matches!(end_res, ActionOutcome::Success(ref msg) if msg.contains("Ended ")),
            "expected EndTree Success, got {end_res:?}"
        );
        child.wait_exit();

        let after = query_all_processes(&mut scratch).unwrap();
        assert!(
            !after
                .iter()
                .any(|p| p.pid == key.pid && p.create_time_100ns == key.create_time_100ns),
            "root child should no longer exist after EndTree"
        );
    }

    #[test]
    fn t1_f6_01_spawn_scan_nested_fixture_totals_and_stats() {
        let dir = TempDirGuard::new("scan_nested");
        dir.write_sized_file("alpha.log", 1024);
        dir.write_sized_file(r"sub_a\big.zip", 4096);
        dir.write_sized_file(r"sub_a\nested\data.bin", 512);
        dir.mkdir("sub_b");

        let tree = scan_dir_sync(dir.path()).expect("spawn_scan failed");
        let root = &tree.nodes[0];
        assert_eq!(root.size, 5632);
        assert_eq!(root.files, 3);
        assert_eq!(root.folders, 3);
        assert_eq!(root.items, 6);

        // Children sorted descending by size: sub_a (4608), alpha.log (1024), sub_b (0)
        let children: Vec<usize> = tree.children(0).collect();
        assert_eq!(children.len(), 3);
        assert_eq!(tree.node_name(children[0]), "sub_a");
        assert_eq!(tree.nodes[children[0]].size, 4608);
        assert_eq!(tree.node_name(children[1]), "alpha.log");
        assert_eq!(tree.node_name(children[2]), "sub_b");
        assert_eq!(tree.nodes[children[2]].size, 0);

        assert_eq!(tree.ext_stats.len(), 3);
        assert_eq!(tree.ext_stats[0].ext, ".zip");
        assert_eq!(tree.ext_stats[0].size, 4096);
        assert_eq!(tree.ext_stats[1].ext, ".log");
        assert_eq!(tree.ext_stats[2].ext, ".bin");

        assert_eq!(tree.top_files.len(), 3);
        assert_eq!(tree.node_name(tree.top_files[0]), "big.zip");
        assert_eq!(tree.node_name(tree.top_files[1]), "alpha.log");
        assert_eq!(tree.node_name(tree.top_files[2]), "data.bin");
    }

    #[test]
    fn t1_f6_02_spawn_scan_cancellation_and_junction_safety() {
        // Part A: Junction loop safety (mklink /J does not require admin).
        let j_dir = TempDirGuard::new("scan_junction");
        j_dir.write_sized_file(r"folder\item.txt", 256);
        let sub = j_dir.mkdir(r"folder\sub");
        let link = sub.join("loop_back");
        let mk = Command::new("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &j_dir.path().join("folder").to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if mk.is_ok_and(|s| s.success()) {
            let tree = scan_dir_sync(j_dir.path())
                .expect("scan must skip junction reparse points without looping");
            assert_eq!(tree.nodes[0].files, 1);
            assert_eq!(tree.nodes[0].size, 256);
        }

        // Part B: Cooperative cancellation via AtomicBool.
        let c_dir = TempDirGuard::new("scan_cancel");
        for i in 0..40 {
            c_dir.write_sized_file(&format!("sub_{i}\\f.txt"), 64);
        }
        let (tx, rx) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(true));
        spawn_scan(
            c_dir.path().to_string_lossy().into_owned(),
            tx,
            cancel,
            None,
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut saw_cancelled = false;
        while Instant::now() < deadline {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(ScanEvent::Cancelled) => {
                    saw_cancelled = true;
                    break;
                }
                Ok(ScanEvent::Progress(_)) => {}
                Ok(_) => break,
                Err(_) => break,
            }
        }
        assert!(
            saw_cancelled,
            "expected ScanEvent::Cancelled when cancel flag set"
        );
    }

    #[test]
    fn t1_f6_03_is_critical_windows_path_baseline() {
        for crit in [
            r"C:\",
            r"C:\Windows",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\ProgramData",
            r"C:\Users",
        ] {
            assert!(
                is_critical_windows_path(Path::new(crit)),
                "{crit} should be flagged as critical Windows path"
            );
        }

        let dir = TempDirGuard::new("critical_check");
        let file = dir.write_sized_file("scratch.txt", 10);
        assert!(
            !is_critical_windows_path(&file),
            "temp fixture {} must not be flagged critical",
            file.display()
        );
    }

    #[test]
    fn t1_f6_04_delete_permanently_and_remove_node() {
        let dir = TempDirGuard::new("delete_node");
        dir.write_sized_file("keep.txt", 500);
        dir.write_sized_file(r"victim_dir\inner.log", 1500);

        let mut tree = scan_dir_sync(dir.path()).expect("scan failed");
        assert_eq!(tree.nodes[0].size, 2000);
        assert_eq!(tree.nodes[0].files, 2);
        assert_eq!(tree.nodes[0].folders, 1);

        let victim_id = (0..tree.nodes.len())
            .find(|&i| tree.node_name(i) == "victim_dir")
            .expect("victim_dir node missing");
        let victim_path = tree.full_path(victim_id);
        delete_permanently(&victim_path, true).expect("delete_permanently failed");
        assert!(!victim_path.exists());

        tree.remove_node(victim_id);
        assert!(tree.nodes[victim_id].is_removed());
        assert_eq!(tree.nodes[0].size, 500);
        assert_eq!(tree.nodes[0].files, 1);
        assert_eq!(tree.nodes[0].folders, 0);
        assert_eq!(tree.nodes[0].items, 1);
        assert!(!tree.ext_stats.iter().any(|e| e.ext == ".log"));
        assert_eq!(tree.top_files.len(), 1);
        assert_eq!(tree.node_name(tree.top_files[0]), "keep.txt");
    }

    #[test]
    fn t1_f7_01_full_path_and_ext_color_and_desc() {
        let dir = TempDirGuard::new("full_path");
        let expected = dir.write_sized_file(r"a\b\c\video.mp4", 128);
        let tree = scan_dir_sync(dir.path()).expect("scan failed");
        let nid = (0..tree.nodes.len())
            .find(|&i| tree.node_name(i) == "video.mp4")
            .expect("video.mp4 missing");
        assert_eq!(tree.full_path(nid), expected);

        let samples = [
            ("", "(No Extension)"),
            (".exe", "Application"),
            (".dll", "System / Library"),
            (".zip", "Archive / Image"),
            (".mp4", "Video"),
            (".mp3", "Audio"),
            (".jpg", "Image"),
            (".txt", "Document"),
            (".bin", "Package / Data"),
            (".log", "Log / Temp"),
            (".custom_unknown_ext", "File"),
        ];
        for (ext, expected_desc) in samples {
            let (rgb1, desc1) = ext_color_and_desc(ext);
            let (rgb2, desc2) = ext_color_and_desc(ext);
            assert_eq!(rgb1, rgb2, "ext color must be deterministic for {ext}");
            assert_eq!(desc1, desc2);
            assert_eq!(desc1, expected_desc);
        }
    }

    #[test]
    fn t1_f7_02_storage_tree_view_kittest() {
        let dir = TempDirGuard::new("kittest_tree");
        dir.write_sized_file("archive.zip", 4096);
        dir.write_sized_file(r"Logs\app.log", 1024);
        let tree = scan_dir_sync(dir.path()).expect("scan failed");

        let mut ctrl = StorageTabController::new();
        ctrl.state.tree = Some(tree.into());
        ctrl.state.expanded.insert(0);
        ctrl.state.selected_node = Some(0);

        let mut harness = Harness::builder()
            .with_size(vec2(1180.0, 760.0))
            .build_ui(move |ui| {
                ctrl.render(ui);
            });
        harness.run();

        assert!(harness.query_by_label("Tree View").is_some());
        assert!(harness.query_by_label("Folder / File").is_some());
        assert!(harness.query_by_label("% of Parent").is_some());
        assert!(harness.query_by_label("archive.zip").is_some());
        assert!(harness.query_by_label("Logs").is_some());
        assert!(harness.query_by_label("app.log").is_none());

        // Expand collapsed Logs folder via chevron button.
        harness.get_by_label("Expand folder").click();
        harness.run();
        assert!(harness.query_by_label("app.log").is_some());

        // Also verify compact 840x520 size renders cleanly without panic.
        harness.set_size(vec2(840.0, 520.0));
        harness.run();
        assert!(harness.query_by_label("Tree View").is_some());
        assert!(harness.query_by_label("archive.zip").is_some());
    }

    #[test]
    fn t1_f7_03_storage_file_view_kittest() {
        let dir = TempDirGuard::new("kittest_file");
        dir.write_sized_file("alpha_big.zip", 8192);
        dir.write_sized_file("beta_small.log", 512);
        let tree = scan_dir_sync(dir.path()).expect("scan failed");

        let ctrl = Rc::new(RefCell::new(StorageTabController::new()));
        {
            let mut c = ctrl.borrow_mut();
            c.state.tree = Some(tree.into());
            c.state.expanded.insert(0);
            c.state.selected_node = Some(0);
        }

        let ctrl_ui = Rc::clone(&ctrl);
        let mut harness = Harness::builder()
            .with_size(vec2(1180.0, 760.0))
            .build_ui(move |ui| {
                ctrl_ui.borrow_mut().render(ui);
            });
        harness.run();

        harness.get_by_label("File View").click();
        harness.run();

        assert!(harness.query_by_label("File Name").is_some());
        assert!(harness.query_by_label("Path").is_some());
        assert!(harness.query_by_label("alpha_big.zip").is_some());
        assert!(harness.query_by_label("beta_small.log").is_some());

        // Select row by clicking file name and apply substring filter.
        harness.get_by_label("beta_small.log").click();
        harness.run();
        assert!(ctrl.borrow().state.selected_node.is_some());

        ctrl.borrow_mut().state.search_query = "alpha".to_owned();
        harness.run();
        assert!(harness.query_by_label("alpha_big.zip").is_some());
        assert!(harness.query_by_label("beta_small.log").is_none());
    }

    #[test]
    fn t1_f8_01_build_treemap_leaves_and_squarify_bounds() {
        let bounds = Rect::from_min_max(Pos2::ZERO, Pos2::new(400.0, 200.0));
        let mut sq = Vec::new();
        squarify(&[(1, 500), (2, 300), (3, 150), (4, 50)], bounds, &mut sq);
        assert_eq!(sq.len(), 4);
        let total_area: f32 = sq.iter().map(|(_, r)| r.width() * r.height()).sum();
        assert!(
            (total_area - 80_000.0).abs() < 2.0,
            "total_area={total_area}"
        );
        for (_, r) in &sq {
            assert!(r.width() > 0.0 && r.height() > 0.0);
            assert!(r.left() >= bounds.left() - 0.1 && r.right() <= bounds.right() + 0.1);
            assert!(r.top() >= bounds.top() - 0.1 && r.bottom() <= bounds.bottom() + 0.1);
        }

        let dir = TempDirGuard::new("treemap_bounds");
        dir.write_sized_file("a.zip", 4000);
        dir.write_sized_file(r"sub\b.log", 2000);
        dir.write_sized_file(r"sub\c.txt", 1000);
        let tree = scan_dir_sync(dir.path()).expect("scan failed");

        let leaves = build_treemap_leaves(&tree, 0, bounds);
        assert_eq!(leaves.len(), 3);
        for leaf in &leaves {
            assert!(leaf.rect.width() > 0.0 && leaf.rect.height() > 0.0);
            assert!(leaf.rect.left() >= bounds.left() - 0.1);
            assert!(leaf.rect.right() <= bounds.right() + 0.1);
            assert!(leaf.rect.top() >= bounds.top() - 0.1);
            assert!(leaf.rect.bottom() <= bounds.bottom() + 0.1);
            assert!(tree.nodes.get(leaf.node_id).is_some());
        }
    }

    #[test]
    fn t1_f8_02_build_treemap_leaves_depth_cap_and_small_folder_collapse() {
        let dir = TempDirGuard::new("treemap_depth");
        dir.write_sized_file(r"d1\d2\d3\d4\d5\d6\d7\deep.bin", 200_000);
        dir.write_sized_file(r"tiny\sub\tiny.txt", 80);
        let tree = scan_dir_sync(dir.path()).expect("scan failed");

        let bounds = Rect::from_min_max(Pos2::ZERO, Pos2::new(400.0, 200.0));
        let leaves = build_treemap_leaves(&tree, 0, bounds);
        assert!(!leaves.is_empty());

        let has_deep_file = leaves
            .iter()
            .any(|l| tree.node_name(l.node_id) == "deep.bin");
        assert!(
            !has_deep_file,
            "depth-7 file must not appear due to depth < 5 cap"
        );

        let d5_leaf = leaves.iter().find(|l| tree.node_name(l.node_id) == "d5");
        assert!(
            d5_leaf.is_some_and(|l| tree.nodes[l.node_id].is_dir()),
            "depth-5 folder d5 should be emitted as a collapsed folder leaf"
        );

        let has_tiny_file = leaves
            .iter()
            .any(|l| tree.node_name(l.node_id) == "tiny.txt");
        assert!(
            !has_tiny_file,
            "sub-8px tiny folder must collapse rather than recurse into tiny.txt"
        );
    }

    #[test]
    fn t1_f9_01_load_installed_programs_safe_fields() {
        let programs = load_installed_programs();
        assert!(
            !programs.is_empty(),
            "Windows Registry should return at least 1 installed program"
        );
        for p in &programs {
            assert!(!p.name.is_empty());
            assert!(
                !p.uninstall_cmd.is_empty() || !p.quiet_uninstall_cmd.is_empty(),
                "program {} missing uninstall command",
                p.name
            );
            assert!(!p.source.is_empty());
        }

        // Also verify async spawn_load_programs delivers Loaded event.
        let (tx, rx) = mpsc::channel();
        spawn_load_programs(tx, None);
        let ev = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("spawn_load_programs timed out");
        #[allow(unreachable_patterns)]
        match ev {
            ProgramEvent::Loaded(list) => assert!(!list.is_empty()),
            ProgramEvent::UninstallFinished { .. } => {
                panic!("unexpected UninstallFinished event")
            }
            _ => {}
        }
    }

    #[test]
    fn t1_f9_02_storage_installed_programs_view_kittest() {
        let programs = load_installed_programs();
        let mut ctrl = StorageTabController::new();
        ctrl.state.programs = programs;
        ctrl.state.programs_loaded = true;

        let mut harness = Harness::builder()
            .with_size(vec2(1180.0, 760.0))
            .build_ui(move |ui| {
                ctrl.render(ui);
            });
        harness.run();

        harness.get_by_label("Installed Programs").click();
        harness.run_steps(2);

        assert!(harness.query_by_label("Program").is_some());
        assert!(harness.query_by_label("Publisher").is_some());
        assert!(harness.query_by_label("Version").is_some());
        assert!(harness.query_by_label("Est. Size").is_some());
        assert!(harness.query_by_label("Source").is_some());
        assert!(harness.query_by_label("Actions").is_some());
        assert!(harness.query_by_label("Show System Components").is_some());
        assert!(harness.query_by_label("Refresh List").is_some());

        harness.get_by_label("Show System Components").click();
        harness.run();
        assert!(harness.query_by_label("Program").is_some());
    }
}

// ============================================================================
// Tier 2 — Boundary & Corner Cases (Stage 1)
// ============================================================================
mod tier2_boundary_cases {
    use super::*;

    #[test]
    fn t2_f2_01_diagnose_pulse_threshold_boundaries() {
        // CPU 79.9 -> Elevated, 80.0 -> Sluggish(Cpu)
        let mut v = SystemVitals {
            cpu_pct: 79.9,
            ..SystemVitals::default()
        };
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Elevated);
        v.cpu_pct = 80.0;
        let d_cpu = diagnose_pulse(&v, &[]);
        assert_eq!(d_cpu.severity, PulseSeverity::Sluggish);
        assert_eq!(d_cpu.jump_filter, Some(CulpritFilter::Cpu));

        // DPC 11.9 -> Healthy, 12.0 -> Sluggish(Cpu)
        v = SystemVitals {
            dpc_irq_pct: 11.9,
            ..SystemVitals::default()
        };
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Healthy);
        v.dpc_irq_pct = 12.0;
        assert_eq!(
            diagnose_pulse(&v, &[]).jump_filter,
            Some(CulpritFilter::Cpu)
        );

        // Disk active 84.9 -> Elevated, 85.0 -> Sluggish(Disk); Disk ms 24.9 vs 25.0
        v = SystemVitals {
            disk_active_pct: Some(84.9),
            disk_avg_ms: Some(24.9),
            ..SystemVitals::default()
        };
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Elevated);
        v.disk_active_pct = Some(85.0);
        assert_eq!(
            diagnose_pulse(&v, &[]).jump_filter,
            Some(CulpritFilter::Disk)
        );
        v.disk_active_pct = Some(10.0);
        v.disk_avg_ms = Some(25.0);
        assert_eq!(
            diagnose_pulse(&v, &[]).jump_filter,
            Some(CulpritFilter::Disk)
        );

        // RAM 87.9 -> Elevated, 88.0 -> Sluggish(Ram); pages/s 499.9 vs 500.0
        v = SystemVitals {
            phys_used_pct: 87.9,
            pages_per_sec: Some(499.9),
            ..SystemVitals::default()
        };
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Elevated);
        v.phys_used_pct = 88.0;
        assert_eq!(
            diagnose_pulse(&v, &[]).jump_filter,
            Some(CulpritFilter::Ram)
        );
        v.phys_used_pct = 30.0;
        v.pages_per_sec = Some(500.0);
        assert_eq!(
            diagnose_pulse(&v, &[]).jump_filter,
            Some(CulpritFilter::Ram)
        );

        // GPU 87.9 -> Elevated, 88.0 -> Sluggish(Gpu)
        v = SystemVitals {
            gpu_pct: Some(87.9),
            ..SystemVitals::default()
        };
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Elevated);
        v.gpu_pct = Some(88.0);
        assert_eq!(
            diagnose_pulse(&v, &[]).jump_filter,
            Some(CulpritFilter::Gpu)
        );

        // Elevated exact cutoffs: CPU 59.9 vs 60.0
        v = SystemVitals {
            cpu_pct: 59.9,
            ..SystemVitals::default()
        };
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Healthy);
        v.cpu_pct = 60.0;
        assert_eq!(diagnose_pulse(&v, &[]).severity, PulseSeverity::Elevated);
    }

    #[test]
    fn t2_f2_02_set_interval_ms_floor_clamp() {
        let sampler = SamplerGuard::start();
        let _ = sampler
            .wait_for_snapshot(Duration::from_secs(4))
            .expect("missing initial snapshot");

        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetIntervalMs(0));
        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetIntervalMs(50));
        std::thread::sleep(Duration::from_millis(100));
        sampler.clear_snapshot();

        // Count snapshots published over 750ms; with 250ms floor clamp, <= 4 ticks can happen.
        let mut ticks = 0usize;
        let deadline = Instant::now() + Duration::from_millis(750);
        while Instant::now() < deadline {
            if let Ok(mut g) = sampler.get().latest_snapshot.lock() {
                if g.take().is_some() {
                    ticks += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            (1..=4).contains(&ticks),
            "expected 250ms-clamped tick count in [1..=4] over 750ms, got {ticks}"
        );
    }

    #[test]
    fn t2_f2_03_select_process_while_paused() {
        let sampler = SamplerGuard::start();
        let snap = sampler
            .wait_for_snapshot(Duration::from_secs(4))
            .expect("missing initial snapshot");
        let self_pid = std::process::id();
        let target_key = snap
            .processes
            .iter()
            .find(|p| p.key.pid == self_pid)
            .map(|p| p.key)
            .unwrap_or(snap.processes[0].key);

        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetPaused(true));
        std::thread::sleep(Duration::from_millis(100));
        sampler.clear_snapshot();

        // Confirm no background ticks while paused.
        std::thread::sleep(Duration::from_millis(450));
        assert!(
            sampler.get().latest_snapshot.lock().unwrap().is_none(),
            "paused sampler must not publish background ticks"
        );

        // SelectProcess while paused must not unpause or hang the sampler.
        let _ = sampler
            .get()
            .cmd_tx
            .send(SamplerCmd::SelectProcess(Some(target_key)));
        std::thread::sleep(Duration::from_millis(150));
        sampler.clear_snapshot();

        std::thread::sleep(Duration::from_millis(450));
        assert!(
            sampler.get().latest_snapshot.lock().unwrap().is_none(),
            "sampler must remain paused after SelectProcess"
        );

        // ForceRefresh still works and includes selected process metadata.
        let _ = sampler.get().cmd_tx.send(SamplerCmd::ForceRefresh);
        let refreshed = sampler
            .wait_for_snapshot(Duration::from_secs(2))
            .expect("ForceRefresh should publish snapshot");
        let sel_entry = refreshed
            .processes
            .iter()
            .find(|p| p.key == target_key)
            .expect("selected process should be present in snapshot");
        assert!(sel_entry.exe_path.is_some());
    }

    #[test]
    fn t2_f3_01_compute_cpu_dpc_zero_and_underflow() {
        assert_eq!(compute_cpu_dpc(0, 0, 0, 0, 0), (0.0, 0.0));

        let (cpu, dpc) = compute_cpu_dpc(50, 50, 999, 10, 10);
        assert!(cpu.is_finite() && (0.0..=100.0).contains(&cpu));
        assert!(dpc.is_finite() && (0.0..=100.0).contains(&dpc));

        let (cpu2, dpc2) = compute_cpu_dpc(10, 10, 0, 500, 500);
        assert!((cpu2 - 100.0).abs() < 0.01);
        assert!((dpc2 - 100.0).abs() < 0.01);
    }

    #[test]
    fn t2_f3_02_clamp_pdh_and_ema_non_finite() {
        assert_eq!(clamp_pdh_active_from_idle(f64::NAN), 0.0);
        assert_eq!(clamp_pdh_active_from_idle(f64::INFINITY), 0.0);
        assert_eq!(clamp_pdh_active_from_idle(f64::NEG_INFINITY), 0.0);
        assert_eq!(clamp_pdh_active_from_idle(-15.0), 100.0);
        assert_eq!(clamp_pdh_active_from_idle(120.0), 0.0);

        assert_eq!(ema(f32::NAN, 42.5, 0.4), 42.5);
        assert_eq!(ema(f32::INFINITY, 17.0, 0.4), 17.0);
    }

    #[test]
    fn t2_f3_03_ring_buffer_empty_single_and_wrap_around() {
        let mut rb: RingBuffer<f32, 60> = RingBuffer::new();
        assert!(rb.is_empty());
        assert_eq!(rb.len(), 0);
        assert_eq!(rb.iter_chrono().count(), 0);

        rb.push(99.0);
        assert!(!rb.is_empty());
        assert_eq!(rb.len(), 1);
        assert_eq!(rb.iter_chrono().collect::<Vec<_>>(), vec![99.0]);

        let mut rb2: RingBuffer<f32, 60> = RingBuffer::new();
        for i in 0..65 {
            rb2.push(i as f32);
        }
        assert_eq!(rb2.len(), 60);
        let expected: Vec<f32> = (5..65).map(|i| i as f32).collect();
        assert_eq!(rb2.iter_chrono().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn t2_f4_02_score_process_hysteresis_and_foreground_priority() {
        let vitals = SystemVitals {
            cpu_pct: 80.0,
            phys_total_bytes: 16 * 1024 * 1024 * 1024,
            phys_used_pct: 90.0,
            disk_active_pct: Some(90.0),
            disk_avg_ms: Some(30.0),
            gpu_pct: Some(90.0),
            ..SystemVitals::default()
        };

        // Streak = 3 does not set SUSTAINED_CPU; Streak = 4 does.
        let mut p = make_proc(10, 1, 1, "burst.exe");
        p.cpu_pct = 50.0;
        p.single_core_pct = 100.0;
        p.cpu_sustained_streak = 3;
        score_process(&mut p, &vitals, false);
        assert!(!p.flags.contains(CulpritFlags::SUSTAINED_CPU));

        p.cpu_sustained_streak = 4;
        score_process(&mut p, &vitals, false);
        assert!(p.flags.contains(CulpritFlags::SUSTAINED_CPU));

        // Foreground process is exempt from PRIORITY_INVERSION.
        let mut fg = make_proc(11, 1, 2, "game.exe");
        fg.priority_class = Some(0x80);
        fg.cpu_pct = 12.0;
        score_process(&mut fg, &vitals, true);
        assert!(!fg.flags.contains(CulpritFlags::PRIORITY_INVERSION));
        score_process(&mut fg, &vitals, false);
        assert!(fg.flags.contains(CulpritFlags::PRIORITY_INVERSION));

        // Score is capped at 100.0 even with all signals maxed.
        let mut max_p = make_proc(12, 1, 3, "max.exe");
        max_p.is_hung = true;
        max_p.cpu_sustained_streak = 10;
        max_p.cpu_pct = 90.0;
        max_p.single_core_pct = 100.0;
        max_p.hard_faults_per_sec = 200.0;
        max_p.private_ws_bytes = 8 * 1024 * 1024 * 1024;
        max_p.io_read_bps = 100 * 1024 * 1024;
        max_p.priority_class = Some(0x80);
        max_p.gpu_pct = 100.0;
        score_process(&mut max_p, &vitals, false);
        assert!((max_p.sluggish_score - 100.0).abs() < 0.01);
    }

    #[test]
    fn t2_f4_03_build_process_groups_pid_reuse_and_cycle() {
        // Stale PID reuse: parent create_time > child create_time must break link.
        let parent = make_proc(200, 1, 500, "parent.exe");
        let stale_child = make_proc(300, 200, 100, "stale_child.exe");

        // Self-cycle & mutual cycle must terminate cleanly.
        let self_cycle = make_proc(400, 400, 10, "self_cycle.exe");
        let cyc_a = make_proc(500, 501, 10, "cyc_a.exe");
        let cyc_b = make_proc(501, 500, 10, "cyc_b.exe");

        let groups = build_process_groups(&[parent, stale_child, self_cycle, cyc_a, cyc_b]);
        assert!(
            !groups
                .iter()
                .any(|g| g.display_name.as_ref() == "parent.exe" && g.children.len() > 1),
            "PID-reused parent must not adopt older child"
        );
        assert!(groups
            .iter()
            .any(|g| g.display_name.as_ref() == "self_cycle.exe"));
        assert!(groups
            .iter()
            .any(|g| g.display_name.as_ref() == "cyc_a.exe"));
    }

    #[test]
    fn t2_f5_01_evaluate_policy_session0_and_lookalike() {
        let self_pid = 4321;
        assert_eq!(
            evaluate_policy(200, 100, 0, self_pid, "services.exe", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(201, 100, 0, self_pid, "lsaiso.exe", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(202, 4, 0, self_pid, "Registry", None, None),
            TerminationPolicy::Blocked
        );
        assert_eq!(
            evaluate_policy(
                203,
                100,
                1,
                self_pid,
                "csrss.exe",
                Some(r"C:\Temp\csrss.exe"),
                None
            ),
            TerminationPolicy::Allowed
        );
    }

    #[test]
    fn t2_f5_02_toctou_create_time_mismatch_and_dead_pid() {
        let child = ChildGuard::spawn_benign_ping(15);
        let child_pid = child.id();

        let mut scratch = Vec::new();
        let procs = query_all_processes(&mut scratch).unwrap();
        let sample = procs
            .iter()
            .find(|p| p.pid == child_pid)
            .expect("spawned child missing");

        let wrong_key = ProcessKey {
            pid: child_pid,
            create_time_100ns: sample.create_time_100ns.saturating_add(12345),
        };
        let elevated = is_process_elevated();

        let kill_res = execute_action(
            ProcessAction::ForceKill { key: wrong_key },
            &mut scratch,
            elevated,
        );
        assert!(
            matches!(kill_res, ActionOutcome::PidMismatch(_)),
            "expected PidMismatch on ForceKill, got {kill_res:?}"
        );

        let tree_res = execute_action(
            ProcessAction::EndTree { key: wrong_key },
            &mut scratch,
            elevated,
        );
        assert!(
            matches!(tree_res, ActionOutcome::PidMismatch(_)),
            "expected PidMismatch on EndTree, got {tree_res:?}"
        );

        let dead_key = ProcessKey {
            pid: 999_999,
            create_time_100ns: 1,
        };
        let dead_kill = execute_action(
            ProcessAction::ForceKill { key: dead_key },
            &mut scratch,
            elevated,
        );
        assert!(matches!(dead_kill, ActionOutcome::PidMismatch(_)));
    }

    #[test]
    fn t2_f5_03_graceful_close_zero_hwnd() {
        let mut scratch = Vec::new();
        let res = execute_action(
            ProcessAction::GracefulClose {
                key: ProcessKey {
                    pid: 12345,
                    create_time_100ns: 1,
                },
                hwnd: 0,
            },
            &mut scratch,
            false,
        );
        assert!(
            matches!(res, ActionOutcome::NoVisibleWindow(_)),
            "expected NoVisibleWindow, got {res:?}"
        );
    }

    #[test]
    fn t2_f6_01_nonexistent_scan_root_and_drive_normalization() {
        let missing = Path::new(r"Z:\NonExistent_RTS_E2E_12345");
        if !missing.exists() {
            let res = scan_dir_sync(missing);
            assert!(res.is_err(), "non-existent root must emit ScanEvent::Error");
        }

        // Pick an unused drive letter and pass "X:" without trailing backslash to test normalization.
        if let Some(unused_letter) = ('G'..='Z').find(|&c| !Path::new(&format!("{c}:\\")).exists())
        {
            let input = format!("{unused_letter}:");
            let (tx, rx) = mpsc::channel();
            let cancel = Arc::new(AtomicBool::new(false));
            spawn_scan(input, tx, cancel, None);
            let ev = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("expected ScanEvent::Error");
            match ev {
                ScanEvent::Error(msg) => {
                    let expected_norm = format!("{unused_letter}:\\");
                    assert!(
                        msg.contains(&expected_norm),
                        "expected normalized drive root {expected_norm} in error: {msg}"
                    );
                }
                _ => panic!("expected ScanEvent::Error for unused drive"),
            }
        }
    }

    #[test]
    fn t2_f6_02_empty_directory_scan() {
        let dir = TempDirGuard::new("scan_empty");
        let tree = scan_dir_sync(dir.path()).expect("empty dir scan failed");
        assert_eq!(tree.nodes.len(), 1);
        assert_eq!(tree.nodes[0].size, 0);
        assert_eq!(tree.nodes[0].files, 0);
        assert_eq!(tree.nodes[0].folders, 0);
        assert_eq!(tree.nodes[0].items, 0);
        assert!(tree.ext_stats.is_empty());
        assert!(tree.top_files.is_empty());
    }

    #[test]
    fn t2_f6_03_remove_node_root_and_oob() {
        let dir = TempDirGuard::new("remove_oob");
        dir.write_sized_file("file.txt", 300);
        let mut tree = scan_dir_sync(dir.path()).expect("scan failed");
        let orig_size = tree.nodes[0].size;
        let orig_items = tree.nodes[0].items;

        tree.remove_node(0);
        tree.remove_node(999_999);
        assert!(!tree.nodes[0].is_removed());
        assert_eq!(tree.nodes[0].size, orig_size);
        assert_eq!(tree.nodes[0].items, orig_items);
    }

    #[test]
    fn t2_f6_05_delete_and_recycle_nonexistent_path_errors() {
        let dir = TempDirGuard::new("del_missing");
        let missing = dir.path().join("does_not_exist_12345.tmp");
        assert!(delete_permanently(&missing, false).is_err());
        assert!(delete_permanently(&missing, true).is_err());
        assert!(move_to_recycle_bin(&missing).is_err());
    }

    #[test]
    fn t2_f8_01_treemap_empty_tree_and_zero_rect() {
        let dir = TempDirGuard::new("treemap_empty");
        let empty_tree = scan_dir_sync(dir.path()).expect("scan failed");
        let valid_rect = Rect::from_min_max(Pos2::ZERO, Pos2::new(400.0, 200.0));
        assert!(build_treemap_leaves(&empty_tree, 0, valid_rect).is_empty());

        let dir2 = TempDirGuard::new("treemap_zero_rect");
        dir2.write_sized_file("data.bin", 1024);
        let non_empty = scan_dir_sync(dir2.path()).expect("scan failed");
        assert!(build_treemap_leaves(&non_empty, 0, Rect::ZERO).is_empty());

        let mut out = Vec::new();
        squarify(&[], valid_rect, &mut out);
        assert!(out.is_empty());
        squarify(&[(1, 0), (2, 0)], valid_rect, &mut out);
        assert!(out.is_empty());
        squarify(&[(1, 100)], Rect::ZERO, &mut out);
        assert!(out.is_empty());
    }
}

// ============================================================================
// Tier 3 — Cross-Feature Pairwise Combinations (Stage 1)
// ============================================================================
mod tier3_pairwise {
    use super::*;

    #[test]
    fn t3_01_sampler_minimize_restore_interval_pause_lifecycle() {
        let sampler = SamplerGuard::start();
        let first = sampler
            .wait_for_snapshot(Duration::from_secs(4))
            .expect("initial snapshot missing");
        assert!(first.vitals.phys_total_bytes > 0);

        // Minimize -> sleeps with 0 snapshots -> restore wakes cleanly.
        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetMinimized(true));
        std::thread::sleep(Duration::from_millis(120));
        sampler.clear_snapshot();
        std::thread::sleep(Duration::from_millis(1200));
        assert!(sampler.get().latest_snapshot.lock().unwrap().is_none());

        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetMinimized(false));
        let restored = sampler
            .wait_for_snapshot(Duration::from_secs(2))
            .expect("expected snapshot after minimize restore");
        assert!(restored.vitals.cpu_pct.is_finite());
        assert!((0.0..=100.0).contains(&restored.vitals.cpu_pct));

        // Switch interval to 350ms and verify tick arrives.
        sampler.clear_snapshot();
        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetIntervalMs(350));
        let timed = sampler
            .wait_for_snapshot(Duration::from_secs(2))
            .expect("expected periodic snapshot at 350ms");
        assert!(!timed.processes.is_empty());

        // Pause -> 0 ticks -> ForceRefresh works -> unpause resumes.
        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetPaused(true));
        std::thread::sleep(Duration::from_millis(100));
        sampler.clear_snapshot();
        std::thread::sleep(Duration::from_millis(500));
        assert!(sampler.get().latest_snapshot.lock().unwrap().is_none());

        let _ = sampler.get().cmd_tx.send(SamplerCmd::ForceRefresh);
        assert!(sampler.wait_for_snapshot(Duration::from_secs(2)).is_some());

        let _ = sampler.get().cmd_tx.send(SamplerCmd::SetPaused(false));
        assert!(sampler.wait_for_snapshot(Duration::from_secs(2)).is_some());
    }

    #[test]
    fn t3_06_scan_to_storage_file_view_and_filter() {
        let dir = TempDirGuard::new("t3_06_scan_file");
        dir.write_sized_file("error.log", 3000);
        dir.write_sized_file("trace.log", 1000);
        dir.write_sized_file("bundle.zip", 5000);
        dir.write_sized_file("notes.txt", 500);
        let tree = scan_dir_sync(dir.path()).expect("scan failed");

        let ctrl = Rc::new(RefCell::new(StorageTabController::new()));
        {
            let mut c = ctrl.borrow_mut();
            c.state.tree = Some(tree.into());
            c.state.expanded.insert(0);
            c.state.selected_node = Some(0);
        }

        let ctrl_ui = Rc::clone(&ctrl);
        let mut harness = Harness::builder()
            .with_size(vec2(1180.0, 760.0))
            .build_ui(move |ui| {
                ctrl_ui.borrow_mut().render(ui);
            });
        harness.run();

        harness.get_by_label("File View").click();
        harness.run();
        assert!(harness.query_by_label("bundle.zip").is_some());
        assert!(harness.query_by_label("error.log").is_some());

        // Click .log in Extension Legend -> filters File View to .log files only.
        harness.get_by_label(".log").click();
        harness.run();
        assert_eq!(ctrl.borrow().state.selected_ext.as_deref(), Some(".log"));
        assert!(harness.query_by_label("error.log").is_some());
        assert!(harness.query_by_label("trace.log").is_some());
        assert!(harness.query_by_label("bundle.zip").is_none());

        // Add text filter "error" -> narrows further to error.log only.
        ctrl.borrow_mut().state.search_query = "error".to_owned();
        harness.run();
        assert!(harness.query_by_label("error.log").is_some());
        assert!(harness.query_by_label("trace.log").is_none());
    }
}

// ============================================================================
// Tier 4 — Real-World Application Scenarios (Stage 1)
// ============================================================================
mod tier4_scenarios {
    use super::*;

    #[test]
    fn t4_03_disk_space_audit_and_cleanup_nested_workspace() {
        // Verify drive enumeration works on live Windows system.
        let drives = enumerate_drives();
        assert!(!drives.is_empty());
        assert!(drives.iter().any(|d| d.total_bytes > 0));

        let dir = TempDirGuard::new("t4_03_workspace");
        dir.write_sized_file(r"builds\target\output.bin", 8192);
        dir.write_sized_file(r"archives\release.zip", 16384);
        dir.write_sized_file(r"logs\server.log", 2048);
        dir.mkdir("empty_cache");

        let tree = scan_dir_sync(dir.path()).expect("workspace scan failed");
        assert_eq!(tree.nodes[0].size, 8192 + 16384 + 2048);
        assert_eq!(tree.nodes[0].files, 3);
        let empty_id = (0..tree.nodes.len())
            .find(|&i| tree.node_name(i) == "empty_cache")
            .expect("empty_cache folder missing");
        let empty_node = &tree.nodes[empty_id];
        assert_eq!(empty_node.items, 0);
        assert_eq!(empty_node.size, 0);

        let zip_id = (0..tree.nodes.len())
            .find(|&i| tree.node_name(i) == "release.zip")
            .expect("release.zip missing");
        let zip_path = tree.full_path(zip_id);

        // Verify treemap leaves cover all non-empty items cleanly.
        let leaves = build_treemap_leaves(
            &tree,
            0,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(600.0, 260.0)),
        );
        assert_eq!(leaves.len(), 3);

        let ctrl = Rc::new(RefCell::new(StorageTabController::new()));
        {
            let mut c = ctrl.borrow_mut();
            c.state.tree = Some(tree.into());
            c.state.expanded.insert(0);
            c.state.selected_node = Some(0);
        }

        let ctrl_ui = Rc::clone(&ctrl);
        let mut harness = Harness::builder()
            .with_size(vec2(1180.0, 760.0))
            .build_ui(move |ui| {
                ctrl_ui.borrow_mut().render(ui);
            });
        harness.run();
        assert!(harness.query_by_label("archives").is_some());
        assert!(harness.query_by_label("builds").is_some());

        // Permanently delete release.zip on disk and update StorageTree.
        delete_permanently(&zip_path, false).expect("delete_permanently failed");
        assert!(!zip_path.exists());
        {
            let mut c = ctrl.borrow_mut();
            let t = std::sync::Arc::make_mut(c.state.tree.as_mut().unwrap());
            t.remove_node(zip_id);
            assert_eq!(t.nodes[0].size, 8192 + 2048);
            assert_eq!(t.nodes[0].files, 2);
            assert!(!t.ext_stats.iter().any(|e| e.ext == ".zip"));
        }

        // Switch to File View and resize down to minimum 840x520 after cleanup.
        harness.get_by_label("File View").click();
        harness.run();
        assert!(harness.query_by_label("output.bin").is_some());
        assert!(harness.query_by_label("server.log").is_some());
        assert!(harness.query_by_label("release.zip").is_none());

        harness.set_size(vec2(840.0, 520.0));
        harness.run();
        assert!(harness.query_by_label("output.bin").is_some());
    }
}
