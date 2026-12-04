#[cfg(target_os = "linux")]
mod containment;
#[cfg(target_os = "linux")]
mod enrich;
#[cfg(target_os = "linux")]
mod hooks2;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod pipeline;
#[cfg(target_os = "linux")]
mod profile;
#[cfg(target_os = "linux")]
mod protect;
#[cfg(target_os = "linux")]
mod sensor;

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("nyrend runs on Linux only");
    std::process::exit(1);
}
