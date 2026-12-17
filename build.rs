use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(output) = Command::new("where").arg("rc.exe").output() {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            if let Some(first) = stdout.lines().next() {
                let p = PathBuf::from(first.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = std::fs::read_dir(kits_bin) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return Some(latest);
        }
    }

    None
}

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest = std::env::current_dir().expect("cwd").join("app.manifest");
        println!("cargo:rerun-if-changed=app.manifest");
        println!("cargo:rustc-link-arg-bin=rust-task-storage=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=rust-task-storage=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=rust-task-storage=/MANIFESTINPUT:{}",
            manifest.display()
        );

        println!("cargo:rerun-if-changed=assets/app.rc");
        println!("cargo:rerun-if-changed=assets/app.ico");

        let rc_path = std::env::current_dir()
            .expect("cwd")
            .join("assets")
            .join("app.rc");
        let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
        let res_path = out_dir.join("app.res");

        if let Some(rc_exe) = find_rc_exe() {
            let status = Command::new(&rc_exe)
                .arg("/nologo")
                .arg("/fo")
                .arg(&res_path)
                .arg(&rc_path)
                .status();
            match status {
                Ok(s) if s.success() => {
                    println!(
                        "cargo:rustc-link-arg-bin=rust-task-storage={}",
                        res_path.display()
                    );
                }
                Ok(s) => {
                    println!(
                        "cargo:warning=rc.exe exited with status {s}; skipping Windows icon/version resource"
                    );
                }
                Err(e) => {
                    println!(
                        "cargo:warning=failed to run rc.exe ({e}); skipping Windows icon/version resource"
                    );
                }
            }
        } else {
            println!("cargo:warning=rc.exe not found in PATH or Windows Kits; skipping Windows icon/version resource");
        }
    }
}
