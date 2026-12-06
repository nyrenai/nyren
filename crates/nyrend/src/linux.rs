use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf,
    maps::{Array, PerCpuArray, RingBuf},
    programs::{Lsm, TracePoint},
};
use clap::Parser;
use nyren_common::CONFIG_ENFORCE;
use nyren_proto::Protection;
use tokio::io::unix::AsyncFd;

use crate::enrich::Table;
use crate::hooks2;
use crate::pipeline::{self, Options, Pipeline};

/// Attaches a module's programs; the flag says whether the bpf LSM is active.
type Module = fn(&mut Ebpf, &Btf, bool) -> Result<()>;

/// Programs attached after the exec tracepoint, in order. Append one line per module.
const MODULES: &[Module] = &[hooks2::attach, crate::protect::setup, crate::sensor::attach];

use crate::pipeline::DISABLE_ENFORCE;

const NO_BPF_LSM: &str = "warning: bpf is not in this kernel's active LSM list (/sys/kernel/security/lsm). \
Outbound connections are seen through the connect tracepoint and can be frozen after the fact, but not blocked; \
self-protection (tamper, ptrace and bpf guards, --enforce) and the setuid sensor are off. \
To turn them on, re-run the installer with 'sh -s -- --self-protect' (adds bpf to the kernel's LSM list and enforces self-protection), then reboot.";

fn sensors(lsm: bool, enforce: bool) -> nyren_proto::Sensors {
    nyren_proto::Sensors {
        lsm_bpf: lsm,
        outbound: if lsm {
            nyren_proto::OutboundSensor::Lsm
        } else {
            nyren_proto::OutboundSensor::Tracepoint
        },
        self_protect: lsm && enforce,
    }
}

#[derive(Parser)]
#[command(name = "nyrend", version)]
struct Args {
    /// Turn on BPF-LSM enforcement (off while /run/nyren/disable-enforce exists).
    #[arg(long)]
    enforce: bool,
    /// Load the eBPF object from this path instead of the embedded one.
    #[arg(long)]
    obj: Option<PathBuf>,
    /// Control plane `host:port`; without it nothing is sent.
    #[arg(long, env = "NYREN_CONTROL_PLANE")]
    control_plane: Option<String>,
    /// The old name of `--control-plane`; ignored when that is set.
    #[arg(long, env = "NYREN_GATEWAY", hide = true)]
    gateway: Option<String>,
    /// Print every event and every escalation.
    #[arg(long)]
    print: bool,
    /// Detect and report, but never freeze.
    #[arg(long)]
    dry_run: bool,
    /// Minimum model verdict for a candidate to be frozen (default: the model's).
    #[arg(long)]
    threshold: Option<f64>,
    /// GGUF model for the judge (needs the `llama` feature).
    #[arg(long, env = "NYREN_MODEL")]
    model: Option<PathBuf>,
    /// Pause each candidate until the model decides, resuming it after this many seconds
    /// without a verdict (`--hold`, default 5).
    #[arg(long, num_args = 0..=1, default_missing_value = "5")]
    hold: Option<f64>,
    /// Host profile (TOML); without the file nothing is expected (strict).
    #[arg(long, env = "NYREN_PROFILE", default_value = crate::profile::DEFAULT_PATH)]
    profile: PathBuf,
    /// What may freeze: rules-then-model (default; rules and guards at once, then the model's
    /// verdict at or above the threshold), rules-only (the model is not loaded) or advisory
    /// (the model scores and reports; only rules and guards freeze). Overrides the profile's
    /// `decision_mode`.
    #[arg(long)]
    decision_mode: Option<nyren_detect::decide::Mode>,
    /// Turn the licence gate off: always fully protected (self-hosted builds).
    #[arg(long)]
    no_licence_gate: bool,
    /// Append enriched events as JSON lines to this file.
    #[arg(long)]
    record: Option<PathBuf>,
}

pub fn run() -> Result<()> {
    // An empty value in nyrend.env means unset; clap would take it as an empty argument.
    for key in [
        "NYREN_CONTROL_PLANE",
        "NYREN_GATEWAY",
        "NYREN_MODEL",
        "NYREN_PROFILE",
    ] {
        if std::env::var_os(key).is_some_and(|v| v.is_empty()) {
            // SAFETY: no other threads exist yet.
            unsafe { std::env::remove_var(key) };
        }
    }
    let args = Args::parse();
    // Warnings and errors to stderr, which the unit sends to the journal; the journal stamps
    // the time. No line carries the licence key.
    tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
    eprintln!("nyrend: version {}", env!("CARGO_PKG_VERSION"));
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(daemon(args))
}

/// The control plane's address, from `--control-plane` or the old `--gateway`; the new name
/// wins, with a note when both are set to different addresses.
fn control_plane(
    new: Option<String>,
    old: Option<String>,
) -> (Option<String>, Option<&'static str>) {
    match (new, old) {
        (Some(n), Some(o)) if n != o => (
            Some(n),
            Some(
                "NYREN_CONTROL_PLANE (--control-plane) is set, ignoring NYREN_GATEWAY (--gateway)",
            ),
        ),
        (n, o) => (n.or(o), None),
    }
}

fn object(args: &Args) -> Result<Vec<u8>> {
    match &args.obj {
        Some(path) => fs::read(path).with_context(|| format!("read {}", path.display())),
        None => embedded(),
    }
}

#[cfg(feature = "bpf")]
fn embedded() -> Result<Vec<u8>> {
    Ok(include_bytes!(concat!(env!("OUT_DIR"), "/nyren-ebpf")).to_vec())
}

#[cfg(not(feature = "bpf"))]
fn embedded() -> Result<Vec<u8>> {
    anyhow::bail!("built without the bpf feature; pass --obj <path>")
}

async fn daemon(args: Args) -> Result<()> {
    let mut pipeline = Pipeline::new(Options {
        control_plane: {
            let (addr, note) = control_plane(args.control_plane.clone(), args.gateway.clone());
            if let Some(note) = note {
                eprintln!("nyrend: {note}");
            }
            if let Some(a) = &addr {
                nyren_uplink::check_address(a).map_err(anyhow::Error::msg)?;
            }
            addr
        },
        print: args.print,
        dry_run: args.dry_run,
        threshold: args.threshold,
        model: args.model.clone(),
        hold: args.hold.map(Duration::from_secs_f64),
        licence_gate: !args.no_licence_gate,
        decision_mode: args.decision_mode,
        licence_key: {
            let key = std::env::var("NYREN_LICENCE_KEY")
                .ok()
                .map(|k| k.trim().to_owned())
                .filter(|k| !k.is_empty());
            eprintln!(
                "nyrend: licence key: {}",
                if key.is_some() { "set" } else { "unset" }
            );
            key
        },
        profile: {
            let p = crate::profile::Profile::load(&args.profile)?;
            eprintln!(
                "nyrend: profile {} ({} expectations)",
                p.name,
                p.expect.len()
            );
            p
        },
    });
    let mut ebpf = Ebpf::load(&object(&args)?)?;
    crate::enrich::configure(&mut ebpf)?;

    let exec: &mut TracePoint = ebpf
        .program_mut("sched_process_exec")
        .context("program sched_process_exec")?
        .try_into()?;
    exec.load()?;
    exec.attach("sched", "sched_process_exec")?;

    let btf = Btf::from_sys_fs()?;
    let lsm = fs::read_to_string(crate::sensor::LSM_LIST)
        .is_ok_and(|l| crate::sensor::bpf_lsm_active(&l));
    if lsm {
        let kill: &mut Lsm = ebpf
            .program_mut("task_kill")
            .context("program task_kill")?
            .try_into()?;
        kill.load("task_kill", &btf)?;
        kill.attach()?;
        eprintln!("nyrend: attached tracepoint/sched/sched_process_exec and lsm/task_kill");
    } else {
        eprintln!("nyrend: attached tracepoint/sched/sched_process_exec");
        eprintln!("nyrend: {}", NO_BPF_LSM);
    }
    for module in MODULES {
        module(&mut ebpf, &btf, lsm)?;
    }
    if lsm {
        crate::protect::register(&mut ebpf)?;
    }
    pipeline.set_sensors(sensors(lsm, args.enforce));

    let mut config: Array<_, u32> =
        Array::try_from(ebpf.take_map("CONFIG").context("map CONFIG")?)?;
    let counts: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.take_map("LSM_COUNTS").context("map LSM_COUNTS")?)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").context("map EVENTS")?)?;
    // SAFETY: the ring buffer owns its fd and is moved into the AsyncFd.
    let mut ring = unsafe { AsyncFd::register(ring) }
        .map_err(|_| anyhow::anyhow!("register ring buffer fd"))?;

    let mut record = match &args.record {
        Some(path) => Some(BufWriter::new(
            File::options()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("open {}", path.display()))?,
        )),
        None => None,
    };
    let mut table = Table::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut enforce = None;
    let mut kills = 0u64;
    let mut switch_was = false;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            guard = ring.readable_mut() => {
                let mut guard = guard?;
                let events = guard.get_inner_mut();
                while let Some(item) = events.next() {
                    if let Some(ev) = handle(&mut table, &item) {
                        if let Some(w) = record.as_mut() {
                            serde_json::to_writer(&mut *w, &ev)?;
                            w.write_all(b"\n")?;
                        }
                        pipeline.push(ev);
                    }
                }
                guard.clear_ready();
            }
            _ = tick.tick() => {
                pipeline.tick();
                if let Some(w) = record.as_mut() {
                    w.flush()?;
                }
                let switch = Path::new(DISABLE_ENFORCE).exists();
                // Unlicensed: self-protection is released so the daemon never locks the box.
                let on = lsm && args.enforce && !switch && !pipeline.passive();
                let (tamper, undone) =
                    pipeline.guard(switch, switch && !switch_was, enforce == Some(true));
                switch_was = switch;
                if enforce != Some(on) {
                    config.set(CONFIG_ENFORCE, on as u32, 0)?;
                    eprintln!("nyrend: enforce={on}");
                    enforce = Some(on);
                }
                pipeline.set_protection(Protection {
                    lsm_enforcing: on,
                    kill_switch: switch,
                    tamper,
                    undone,
                });
                let total: u64 = counts.get(&0, 0)?.iter().sum();
                if total != kills {
                    println!("lsm task_kill calls={total}");
                    kills = total;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                eprintln!("nyrend: interrupted, stopping");
                pipeline.goodbye().await;
                break;
            }
            _ = term.recv() => {
                eprintln!("nyrend: SIGTERM, stopping");
                pipeline.goodbye().await;
                break;
            }
        }
    }
    if let Some(w) = record.as_mut() {
        w.flush()?;
    }
    Ok(())
}

fn handle(table: &mut Table, data: &[u8]) -> Option<nyren_detect::Event> {
    let kind = u32::from_ne_bytes(data.get(..4)?.try_into().ok()?);
    let ev = if hooks2::is_hook(kind) {
        table.complete(hooks2::handle(data)?)
    } else {
        table.handle(data)?
    };
    Some(pipeline::enrich(ev))
}

pub(crate) fn ppid(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok())
}

pub(crate) fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_plane_prefers_the_new_name() {
        let s = |v: &str| Some(v.to_owned());
        assert_eq!(control_plane(None, None), (None, None));
        assert_eq!(control_plane(None, s("old:7400")), (s("old:7400"), None));
        assert_eq!(control_plane(s("new:7400"), None), (s("new:7400"), None));
        assert_eq!(
            control_plane(s("same:7400"), s("same:7400")),
            (s("same:7400"), None)
        );
        let (addr, note) = control_plane(s("new:7400"), s("old:7400"));
        assert_eq!(addr, s("new:7400"));
        assert!(note.is_some());
    }

    #[test]
    fn both_flags_parse() {
        let a = Args::try_parse_from(["nyrend", "--gateway", "g:1"]).unwrap();
        assert_eq!(a.gateway.as_deref(), Some("g:1"));
        let a = Args::try_parse_from(["nyrend", "--control-plane", "c:1"]).unwrap();
        assert_eq!(a.control_plane.as_deref(), Some("c:1"));
    }
}
