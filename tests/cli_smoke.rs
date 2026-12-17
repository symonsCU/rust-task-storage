use std::path::PathBuf;
use std::process::Command;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rts_cli_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_exits_2_on_missing_or_unknown_args() {
    let exe = env!("CARGO_BIN_EXE_rts-cli");
    let out = Command::new(exe).output().expect("run rts-cli");
    assert_eq!(out.status.code(), Some(2));

    let bad = Command::new(exe)
        .arg("nonexistent-subcmd")
        .output()
        .expect("run rts-cli");
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_scan_dups_and_locks_json_work_on_temp_fixture() {
    let exe = env!("CARGO_BIN_EXE_rts-cli");
    let dir = make_temp_dir("smoke");
    let f1 = dir.join("a.bin");
    let f2 = dir.join("b.bin");
    std::fs::write(&f1, vec![0x42u8; 8192]).unwrap();
    std::fs::write(&f2, vec![0x42u8; 8192]).unwrap();

    let scan_out = Command::new(exe)
        .args(["scan", dir.to_string_lossy().as_ref(), "--json"])
        .output()
        .expect("scan");
    assert!(scan_out.status.success(), "scan failed: {scan_out:?}");
    let scan_txt = String::from_utf8_lossy(&scan_out.stdout);
    assert!(scan_txt.contains("\"root_path\""));
    assert!(scan_txt.contains("\"total_bytes\""));
    assert!(scan_txt.contains("\"files\""));

    let dups_out = Command::new(exe)
        .args([
            "dups",
            dir.to_string_lossy().as_ref(),
            "--min-mb",
            "0",
            "--include-system",
            "--json",
        ])
        .output()
        .expect("dups");
    assert!(dups_out.status.success(), "dups failed: {dups_out:?}");
    let dups_txt = String::from_utf8_lossy(&dups_out.stdout);
    assert!(dups_txt.contains("\"groups\""));
    assert!(dups_txt.contains("\"wasted_bytes\":8192"));

    let locks_out = Command::new(exe)
        .args(["locks", f1.to_string_lossy().as_ref(), "--json"])
        .output()
        .expect("locks");
    assert!(locks_out.status.success(), "locks failed: {locks_out:?}");
    let locks_txt = String::from_utf8_lossy(&locks_out.stdout);
    assert!(locks_txt.contains("\"owners\""));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_version_prints_package_version() {
    let exe = env!("CARGO_BIN_EXE_rts-cli");
    let out = Command::new(exe)
        .arg("--version")
        .output()
        .expect("run rts-cli --version");
    assert!(out.status.success(), "--version failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "expected version {} in stdout, got: {stdout}",
        env!("CARGO_PKG_VERSION")
    );
}
