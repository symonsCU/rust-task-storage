fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let manifest = std::env::current_dir()
            .expect("cwd")
            .join("app.manifest");
        println!("cargo:rerun-if-changed=app.manifest");
        println!("cargo:rustc-link-arg-bin=rust-task-storage=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=rust-task-storage=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=rust-task-storage=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
