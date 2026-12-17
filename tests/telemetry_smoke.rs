use std::process::Command;
use std::time::Duration;

use rust_task_storage::actions::{execute_action, is_process_elevated};
use rust_task_storage::model::{
    ActionOutcome, ProcessAction, ProcessKey, SamplerCmd, TerminationPolicy,
};
use rust_task_storage::policy::evaluate_policy;
use rust_task_storage::telemetry::nt_sys::{
    query_all_processes, query_process_image_path_nt, query_system_cpu_times,
};
use rust_task_storage::telemetry::start_sampler;
use rust_task_storage::telemetry::system::{query_memory_stats, query_physical_net_octets};

#[test]
fn live_telemetry_and_toctou_smoke() {
    // 1. Direct NT & Win32 telemetry primitives
    let cpu = query_system_cpu_times();
    assert!(cpu.logical_cpus >= 1, "expected at least 1 logical CPU");

    let mem = query_memory_stats();
    assert!(mem.phys_total_bytes > 0, "expected physical RAM > 0");
    assert!(mem.commit_limit_bytes > 0, "expected commit limit > 0");

    let mut scratch = Vec::new();
    let procs = query_all_processes(&mut scratch).expect("NtQuerySystemInformation(5) failed");
    assert!(!procs.is_empty(), "expected non-empty process list");

    let self_pid = std::process::id();
    let self_proc = procs
        .iter()
        .find(|p| p.pid == self_pid)
        .expect("self PID should appear in process list");
    assert_eq!(
        evaluate_policy(
            self_proc.pid,
            self_proc.ppid,
            self_proc.session_id,
            self_pid,
            &self_proc.name,
            None,
            None
        ),
        TerminationPolicy::Blocked
    );

    let nt_path = query_process_image_path_nt(self_pid);
    assert!(
        nt_path.as_deref().is_some_and(|p| !p.is_empty()),
        "SystemProcessIdInformation(0x58) should resolve self NT path"
    );

    // Physical NIC query should succeed (returns Some even if 0 octets)
    assert!(
        query_physical_net_octets().is_some(),
        "GetIfTable2Ex should succeed"
    );

    // 2. Sampler thread 2-tick integration
    let sampler = start_sampler(None);
    std::thread::sleep(Duration::from_millis(1250));
    let _ = sampler.cmd_tx.send(SamplerCmd::ForceRefresh);
    std::thread::sleep(Duration::from_millis(200));

    let snap = sampler
        .latest_snapshot
        .lock()
        .unwrap()
        .take()
        .expect("expected telemetry snapshot from sampler thread");

    assert!(snap.vitals.logical_cpus >= 1);
    assert!((0.0..=100.0).contains(&snap.vitals.cpu_pct));
    assert!(snap.vitals.phys_total_bytes > 0);
    assert!(!snap.processes.is_empty());
    if let Some(disk_pct) = snap.vitals.disk_active_pct {
        assert!((0.0..=100.0).contains(&disk_pct));
    }

    // 3. TOCTOU CreateTime guard + benign child termination
    let mut child = Command::new("cmd.exe")
        .args(["/c", "ping", "-n", "15", "127.0.0.1", ">nul"])
        .spawn()
        .expect("failed to spawn benign child process");
    let child_pid = child.id();

    let mut scratch2 = Vec::new();
    let after_spawn = query_all_processes(&mut scratch2).unwrap();
    let child_sample = after_spawn
        .iter()
        .find(|p| p.pid == child_pid)
        .expect("spawned child should be visible");

    let elevated = is_process_elevated();

    // Mismatched create_time must be rejected with PidMismatch
    let wrong_key = ProcessKey {
        pid: child_pid,
        create_time_100ns: child_sample.create_time_100ns.saturating_add(12345),
    };
    let mismatch_res = execute_action(
        ProcessAction::ForceKill { key: wrong_key },
        &mut scratch2,
        elevated,
    );
    assert!(
        matches!(mismatch_res, ActionOutcome::PidMismatch(_)),
        "expected PidMismatch, got {mismatch_res:?}"
    );

    // Matching ProcessKey: test SelectProcess + ToggleEcoMode metadata persistence on idle child
    let right_key = ProcessKey {
        pid: child_pid,
        create_time_100ns: child_sample.create_time_100ns,
    };
    let _ = sampler
        .cmd_tx
        .send(SamplerCmd::SelectProcess(Some(right_key)));
    let _ = sampler
        .cmd_tx
        .send(SamplerCmd::ExecuteAction(ProcessAction::ToggleEcoMode {
            key: right_key,
            enable: true,
        }));
    let eco_outcome = sampler
        .outcome_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("expected EcoMode ActionOutcome");
    assert!(
        matches!(
            eco_outcome,
            ActionOutcome::Success(_) | ActionOutcome::PartialEcoModeError(_)
        ),
        "expected Success/PartialEcoModeError toggling EcoMode, got {eco_outcome:?}"
    );
    std::thread::sleep(Duration::from_millis(200));
    if let Some(after_eco) = sampler.latest_snapshot.lock().unwrap().take() {
        let entry = after_eco
            .processes
            .iter()
            .find(|p| p.key == right_key)
            .expect("idle selected child should be in snapshot");
        assert!(
            entry.exe_path.is_some(),
            "selected idle child should retain exe_path"
        );
    }

    // Matching ProcessKey should terminate cleanly via sampler action channel
    let _ = sampler
        .cmd_tx
        .send(SamplerCmd::ExecuteAction(ProcessAction::ForceKill {
            key: right_key,
        }));
    let outcome = sampler
        .outcome_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("expected ActionOutcome on non-lossy channel");
    assert!(
        matches!(outcome, ActionOutcome::Success(_)),
        "expected Success terminating benign child, got {outcome:?}"
    );

    let _ = child.wait();
    let _ = sampler.cmd_tx.send(SamplerCmd::Shutdown);
}
