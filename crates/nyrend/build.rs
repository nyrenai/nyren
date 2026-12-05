use std::{env, path::PathBuf, process::Command};

fn main() {
    if env::var_os("CARGO_FEATURE_BPF").is_none() {
        return;
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ebpf = manifest.join("../nyren-ebpf");
    let common = manifest.join("../nyren-common");
    let toolchain_file = ebpf.join("rust-toolchain.toml");
    for path in [
        ebpf.join("src"),
        ebpf.join("Cargo.toml"),
        toolchain_file.clone(),
        common.join("src"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rerun-if-env-changed=NYREN_BPF_LINKER_VERSION");
    let toolchain = std::fs::read_to_string(&toolchain_file)
        .expect("read nyren-ebpf/rust-toolchain.toml")
        .lines()
        .find_map(|l| {
            let (key, value) = l.split_once('=')?;
            if key.trim() != "channel" {
                return None;
            }
            let value = value.trim();
            let quote = value.chars().next().filter(|c| *c == '"' || *c == '\'')?;
            let value = &value[1..];
            Some(value[..value.find(quote)?].to_owned())
        })
        .expect("channel in nyren-ebpf/rust-toolchain.toml");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let target_dir = out.join("ebpf-target");
    let status = Command::new("rustup")
        .args(["run", &toolchain, "cargo", "build", "--release"])
        .args(["--target", "bpfel-unknown-none", "-Z", "build-std=core"])
        .arg("--target-dir")
        .arg(&target_dir)
        .current_dir(&ebpf)
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            "-Cdebuginfo=2\x1f-Clink-arg=--btf",
        )
        .status()
        .expect("run cargo for nyren-ebpf");
    assert!(status.success(), "building nyren-ebpf failed");
    std::fs::copy(
        target_dir.join("bpfel-unknown-none/release/nyren-ebpf"),
        out.join("nyren-ebpf"),
    )
    .expect("copy nyren-ebpf object");
}
