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
    /// Control plane `host:port` or `wss://host/path`; without it nothing is sent.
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
    /// verdict at or above the threshold), rules-only (the model is not loaded), advisory
    /// (the model scores and reports; only rules and guards freeze) or model-only (every
    /// candidate goes to the model). Overrides the profile's `decision_mode`.
    #[arg(long)]
    decision_mode: Option<nyren_detect::decide::Mode>,
    /// Turn the licence gate off: always fully protected (self-hosted builds).
    #[arg(long)]
    no_licence_gate: bool,
    /// Append enriched events as JSON lines to this file.
    #[arg(long)]
    record: Option<PathBuf>,
    /// Thaw every held process (from the held-state file) and rewrite that file, then exit WITHOUT
    /// starting the daemon. For uninstall.sh / an operator teardown so nothing is left frozen with
    /// nothing to thaw it; a normal start never releases anything.
    #[arg(long)]
    release_all: bool,
    /// With --release-all: proceed even when a set-aside (*.corrupt) state file is present. The
    /// operator asserts they have checked that nothing is held; without it, teardown refuses while
    /// such a file exists (holds may exist that nyrend no longer tracks).
    #[arg(long)]
    force: bool,
}

/// `nyrend --release-all`: restore the held set from the state file (adopt-only, signal-free) and thaw
/// every incident, then exit. Never starts the daemon or loads eBPF. A restart does the restore but NOT
/// this thaw, so a plain restart never releases a hold.
fn release_all(force: bool) -> Result<()> {
    // Teardown opens pidfds and writes cgroup knobs: it must run as root, or it could half-run
    // and then report a success it did not achieve. SAFETY: geteuid() takes no arguments and
    // cannot fail.
    if unsafe { libc::geteuid() } != 0 {
        anyhow::bail!("nyrend --release-all must run as root");
    }
    let state = PathBuf::from("/var/lib/nyren/held.state");
    // A set-aside (*.corrupt) state file means a prior load — this teardown's own detected-and-
    // aborted first run, or any ordinary daemon start — moved a corrupt/unknown state file aside,
    // so holds may exist that nyrend no longer tracks. Refuse (non-zero, delete nothing) so a rerun
    // after a detected failure cannot validate the emptied file and strand those holds; --force
    // (the operator having verified nothing is held) proceeds past it.
    match contain::corrupt_aside(&state) {
        Ok(Some(aside)) if !force => anyhow::bail!(
            "nyrend --release-all: a set-aside state file {} is present — an earlier load moved a \
             corrupt/unknown state file aside, so held processes may exist that nyrend no longer \
             tracks. Refusing to release or let the state directory be removed. Investigate {}; if \
             you have verified nothing is held, rerun with --force (or uninstall.sh --force).",
            aside.display(),
            aside.display()
        ),
        Ok(Some(aside)) => eprintln!(
            "nyrend --release-all: --force: proceeding despite the set-aside state file {} (operator \
             asserts nothing is held)",
            aside.display()
        ),
        Ok(None) => {}
        Err(e) => anyhow::bail!(
            "nyrend --release-all: cannot scan the state directory for set-aside files: {e}; refusing"
        ),
    }
    // `try_exists` so a metadata error (a permission/IO failure) is not mistaken for "absent" and
    // silently treated as nothing-to-release.
    match state.try_exists() {
        Ok(false) => {
            eprintln!("nyrend --release-all: no held-state file, nothing to release");
            return Ok(());
        }
        Ok(true) => {}
        Err(e) => anyhow::bail!(
            "nyrend --release-all: cannot stat {}: {e}; refusing to release (state left in place)",
            state.display()
        ),
    }
    // Fail closed BEFORE any mutation: restore moves a corrupt file aside / rewrites a cleaned one
    // as a side effect of loading, which would let a RERUN see a clean file and go on to delete an
    // unverified hold. `state_is_clean` is a read-only, bounded validation with no side effects, so
    // a corrupt file is left UNTOUCHED and every rerun aborts identically until a human resolves it.
    // It returns the record count so we can detect a divergent SECOND read by restore below.
    let validated = match contain::state_is_clean(&state) {
        Ok(Some(n)) => n,
        Ok(None) => anyhow::bail!(
            "nyrend --release-all: held-state file {} is not fully parseable (bad header, over the \
             cap, or an unparseable record); refusing to release — resolve it by hand before \
             uninstalling (the file is left untouched)",
            state.display()
        ),
        Err(e) => anyhow::bail!(
            "nyrend --release-all: cannot read held-state file {}: {e}; refusing to release",
            state.display()
        ),
    };
    let (mut contain, report) = crate::containment::CrateContain::restore(None, state);
    // The single-read refactor is v0.1.5; until then, detect a divergent second read (a transient
    // error / truncation between the validation read and restore's read) rather than silently
    // releasing a short set: if restore did not read exactly what was validated, refuse.
    if let Err(why) = crate::containment::restore_matches_validation(validated, &report) {
        anyhow::bail!(
            "nyrend --release-all: the held-state file changed between validation and restore ({why}); \
             refusing to release — resolve by hand before uninstalling (state directory left in place)"
        );
    }
    let res = contain.release_all();
    // A failed final persist means the on-disk set may not match what was released; treat it as a
    // release failure so uninstall does not delete the state with that uncertainty.
    if contain.persist_failed() {
        anyhow::bail!(
            "nyrend --release-all: could not rewrite the held-state file after releasing; refusing \
             to continue so the stale file is not deleted with the true set unknown"
        );
    }
    if res.messages.is_empty() {
        eprintln!("nyrend --release-all: no held processes to release");
    } else {
        for l in &res.messages {
            eprintln!("nyrend --release-all: {l}");
        }
    }
    // A real failure (a live process that could not be resumed, or an unverifiable state) exits
    // non-zero AND leaves the state file in place, so uninstall.sh aborts and keeps the binary +
    // state for a retry rather than deleting them with something still frozen.
    if !res.failed.is_empty() {
        anyhow::bail!(
            "{} incident(s) could not be released: {}; state kept for retry",
            res.failed.len(),
            res.failed.join(", ")
        );
    }
    Ok(())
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
    if args.release_all {
        // Operator teardown: thaw everything and exit; never start the daemon or eBPF.
        return release_all(args.force);
    }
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
    let mut reported_kills = 0u64;
    let mut last_kill_report: Option<std::time::Instant> = None;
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
                // The LSM task_kill counter rises on every refused kill; under --enforce that can
                // be several a second. Report the cumulative total at most once every 5 minutes, so
                // the journal shows kill-guard activity without the per-second spam the v0.1.4
                // acceptance run saw. Compare against the last REPORTED total (not the last tick's),
                // and advance it only when we actually print: so a burst that ends within the window
                // is still reported in full on the next tick after the window, never swallowed.
                let total: u64 = counts.get(&0, 0)?.iter().sum();
                if total != reported_kills {
                    let now = std::time::Instant::now();
                    if last_kill_report
                        .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(300))
                    {
                        println!("lsm task_kill calls={total}");
                        reported_kills = total;
                        last_kill_report = Some(now);
                    }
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
