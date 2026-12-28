use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use rust_task_storage::model::{SamplerCmd, TelemetrySnapshot};
use rust_task_storage::storage::duplicates::find_duplicates;
use rust_task_storage::storage::locks::query_file_locks;
use rust_task_storage::storage::model::{DupOptions, ScanEvent, ScanSource, StorageTree};
use rust_task_storage::storage::scanner::spawn_scan;
use rust_task_storage::telemetry::start_sampler;

fn print_usage() {
    eprintln!(
        "rts-cli - headless diagnostics for rust-task-storage\n\
         \n\
         USAGE:\n\
           rts-cli scan <path> [--json]\n\
           rts-cli dups <path> [--min-mb <f64>] [--include-system] [--json]\n\
           rts-cli locks <path> [--json]\n\
           rts-cli culprits [--top <usize>] [--json]"
    );
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn scan_blocking(path: &str) -> Result<StorageTree, String> {
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    spawn_scan(path.to_string(), tx, cancel, None);
    loop {
        match rx.recv_timeout(Duration::from_secs(300)) {
            Ok(ScanEvent::Progress(_)) => continue,
            Ok(ScanEvent::Completed(tree)) => return Ok(tree),
            Ok(ScanEvent::Cancelled) => return Err("Scan cancelled".into()),
            Ok(ScanEvent::Error(e)) => return Err(e),
            Err(e) => return Err(format!("Scan timed out or channel closed: {e}")),
        }
    }
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut path: Option<String> = None;
    let mut json = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            eprintln!("Unknown flag: {arg}");
            return 2;
        } else if path.is_none() {
            path = Some(arg.clone());
        } else {
            eprintln!("Unexpected argument: {arg}");
            return 2;
        }
    }
    let Some(path) = path else {
        print_usage();
        return 2;
    };

    let tree = match scan_blocking(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("scan error: {e}");
            return 1;
        }
    };

    let root = tree.nodes.first();
    let total_bytes = root.map(|n| n.size).unwrap_or(0);
    let files = root.map(|n| n.files).unwrap_or(0);
    let folders = root.map(|n| n.folders).unwrap_or(0);
    let src = match tree.scan_source {
        ScanSource::NtfsMft => "ntfs_mft",
        ScanSource::DirectoryWalk => "directory_walk",
    };

    if json {
        println!(
            "{{\"root_path\":\"{}\",\"scan_source\":\"{src}\",\"duration_ms\":{},\"total_bytes\":{total_bytes},\"files\":{files},\"folders\":{folders}}}",
            escape_json(&tree.root_path),
            tree.scan_duration.as_millis(),
        );
    } else {
        println!(
            "Scan: {} ({src}) in {:.2}s | {} | {files} files, {folders} folders",
            tree.root_path,
            tree.scan_duration.as_secs_f32(),
            format_bytes(total_bytes),
        );
        if tree.root_id().is_some() {
            for cid in tree.children(0).take(10) {
                let c = &tree.nodes[cid];
                println!("  {:>10}  {}", format_bytes(c.size), tree.node_name(cid));
            }
        }
    }
    0
}

fn cmd_dups(args: &[String]) -> i32 {
    let mut path: Option<String> = None;
    let mut min_mb: f64 = 1.0;
    let mut include_system = false;
    let mut json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--include-system" => include_system = true,
            "--min-mb" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("--min-mb requires a number");
                    return 2;
                };
                match val.parse::<f64>() {
                    Ok(v) if v >= 0.0 => min_mb = v,
                    _ => {
                        eprintln!("Invalid --min-mb value: {val}");
                        return 2;
                    }
                }
            }
            a if a.starts_with('-') => {
                eprintln!("Unknown flag: {a}");
                return 2;
            }
            a if path.is_none() => path = Some(a.to_string()),
            a => {
                eprintln!("Unexpected argument: {a}");
                return 2;
            }
        }
        i += 1;
    }

    let Some(path) = path else {
        print_usage();
        return 2;
    };

    let tree = match scan_blocking(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("scan error: {e}");
            return 1;
        }
    };

    let min_bytes = (min_mb * 1024.0 * 1024.0) as u64;
    let cancel = AtomicBool::new(false);
    let groups = match find_duplicates(
        &tree,
        DupOptions {
            min_bytes,
            include_system,
        },
        &cancel,
        None,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("dups error: {e}");
            return 1;
        }
    };

    if json {
        let mut items = Vec::with_capacity(groups.len());
        for g in &groups {
            let paths: Vec<String> = g
                .files
                .iter()
                .map(|f| format!("\"{}\"", escape_json(&f.path.to_string_lossy())))
                .collect();
            items.push(format!(
                "{{\"blake3\":\"{}\",\"file_size\":{},\"wasted_bytes\":{},\"files\":[{}]}}",
                g.hash_hex,
                g.file_size,
                g.wasted_bytes(),
                paths.join(",")
            ));
        }
        let total_wasted: u64 = groups.iter().map(|g| g.wasted_bytes()).sum();
        println!(
            "{{\"total_wasted_bytes\":{total_wasted},\"groups\":[{}]}}",
            items.join(",")
        );
    } else {
        let total_wasted: u64 = groups.iter().map(|g| g.wasted_bytes()).sum();
        println!(
            "{} duplicate groups ({} reclaimable)",
            groups.len(),
            format_bytes(total_wasted)
        );
        for g in groups.iter().take(20) {
            println!(
                "  Wasted {:>10} | {} x {} copies",
                format_bytes(g.wasted_bytes()),
                format_bytes(g.file_size),
                g.files.len()
            );
            for f in &g.files {
                println!("    {}", f.path.display());
            }
        }
    }
    0
}

fn cmd_locks(args: &[String]) -> i32 {
    let mut path: Option<String> = None;
    let mut json = false;
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') {
            eprintln!("Unknown flag: {arg}");
            return 2;
        } else if path.is_none() {
            path = Some(arg.clone());
        } else {
            eprintln!("Unexpected argument: {arg}");
            return 2;
        }
    }
    let Some(path) = path else {
        print_usage();
        return 2;
    };

    let owners = match query_file_locks(Path::new(&path)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("locks error: {e}");
            return 1;
        }
    };

    if json {
        let items: Vec<String> = owners
            .iter()
            .map(|o| {
                format!(
                    "{{\"pid\":{},\"app_name\":\"{}\",\"process_type\":\"{}\"}}",
                    o.pid,
                    escape_json(&o.app_name),
                    escape_json(&o.process_type)
                )
            })
            .collect();
        println!(
            "{{\"target\":\"{}\",\"owners\":[{}]}}",
            escape_json(&path),
            items.join(",")
        );
    } else if owners.is_empty() {
        println!("No active locks reported for {path}");
    } else {
        println!("{} locking process(es) for {path}:", owners.len());
        for o in &owners {
            println!("  PID {:>6} | {} ({})", o.pid, o.app_name, o.process_type);
        }
    }
    0
}

fn sample_snapshot() -> Option<TelemetrySnapshot> {
    let sampler = start_sampler(None);
    let _ = sampler.cmd_tx.send(SamplerCmd::ForceRefresh);
    std::thread::sleep(Duration::from_millis(650));
    let _ = sampler.cmd_tx.send(SamplerCmd::ForceRefresh);
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut snap = None;
    while Instant::now() < deadline {
        if let Ok(mut g) = sampler.latest_snapshot.lock() {
            if let Some(s) = g.take() {
                snap = Some(s);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = sampler.cmd_tx.send(SamplerCmd::Shutdown);
    snap
}

fn cmd_culprits(args: &[String]) -> i32 {
    let mut top = 10usize;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--top" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("--top requires a count");
                    return 2;
                };
                match v.parse::<usize>() {
                    Ok(n) => top = n.max(1),
                    Err(_) => {
                        eprintln!("Invalid --top value: {v}");
                        return 2;
                    }
                }
            }
            a => {
                eprintln!("Unknown argument: {a}");
                return 2;
            }
        }
        i += 1;
    }

    let Some(mut snap) = sample_snapshot() else {
        eprintln!("Failed to collect telemetry snapshot");
        return 1;
    };
    snap.processes
        .sort_by(|a, b| b.sluggish_score.total_cmp(&a.sluggish_score));
    snap.processes.truncate(top);

    if json {
        let items: Vec<String> = snap
            .processes
            .iter()
            .map(|p| {
                format!(
                    "{{\"pid\":{},\"name\":\"{}\",\"score\":{:.1},\"cpu_pct\":{:.1},\"mem_bytes\":{}}}",
                    p.key.pid,
                    escape_json(&p.name),
                    p.sluggish_score,
                    p.cpu_pct,
                    p.private_ws_bytes
                )
            })
            .collect();
        println!(
            "{{\"pulse\":\"{}\",\"culprits\":[{}]}}",
            escape_json(&snap.pulse.headline),
            items.join(",")
        );
    } else {
        println!("System Pulse: {}", snap.pulse.headline);
        for p in &snap.processes {
            println!(
                "  PID {:>6} | Score {:>5.1} | CPU {:>5.1}% | RAM {:>8} | {}",
                p.key.pid,
                p.sluggish_score,
                p.cpu_pct,
                format_bytes(p.private_ws_bytes),
                p.name
            );
        }
    }
    0
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("--help" | "-h" | "help") => {
            print_usage();
            0
        }
        Some("--version" | "-V") => {
            println!("rts-cli {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some("scan") => cmd_scan(&args[1..]),
        Some("dups") => cmd_dups(&args[1..]),
        Some("locks") => cmd_locks(&args[1..]),
        Some("culprits") => cmd_culprits(&args[1..]),
        _ => {
            print_usage();
            2
        }
    };
    std::process::exit(code);
}
