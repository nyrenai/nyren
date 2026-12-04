# contain

Freeze-first containment executor for the nyren VM daemon. The VM's own detector (eBPF + SLM) calls `freeze` the moment it flags an intrusion; a remote LLM then triages and its verdict reaches `act`. `freeze` is the SLM-local path only and must never be wired to the network. `act` is the network path and can only thaw, kill or stop what this VM froze itself. Every input is treated as hostile, and it fails closed: no verdict means the target stays frozen, and nothing ever auto-thaws.

## API

```rust
pub struct Target { pub pid: Option<i32>, pub comm: Option<String>, pub unit: Option<String>, pub start: Option<u64> } // {pid,comm} | {pid,comm,unit} | {unit}; start needs a pid
pub enum Verdict { Thaw, Kill, StopUnit }
pub struct Config { pub proc_root: PathBuf, pub cgroup_root: PathBuf, pub root: PathBuf, pub systemctl: PathBuf, pub self_pid: i32, pub parent_pid: i32 } // + Default; root "/": where core binaries and unit files are read
pub struct Error(pub String); // safe to show an LLM: hostile values are quoted and truncated

impl Contain { pub fn new(cfg: Config) -> Self }
impl<P: Pidfds> Contain<P> {
    pub fn with_pidfds(cfg: Config, pidfds: P) -> Self; // inject fake pidfds in tests
    pub fn freeze(&mut self, incident_id: &str, target: &Target) -> Result<String, Error>; // SLM path only
    pub fn act(&mut self, incident_id: &str, verdict: Verdict, target: Option<&Target>) -> Result<String, Error>; // network path
    pub fn release(&mut self, incident_id: &str) -> Result<String, Error>; // local daemon only: forget, never thaw
}
```

Both calls block (stop_unit waits up to 10 s on systemctl), so async callers use `spawn_blocking`. `&mut self` means one caller at a time.

## Semantics

| Call | What it does |
|---|---|
| `freeze` | Validates every field before any syscall: pid > 1 and not self or parent, comm 1..=15 bytes, unit matching `^[A-Za-z0-9][A-Za-z0-9@._-]*\.service$` and not a protected one. With a pid: `pidfd_open`, then in pid-only mode the start time in `/proc/<pid>/stat` (field 22: exec keeps it, pid reuse changes it) must equal `start` if given, else `/proc/<pid>/comm` must match, and the current comm must not be protected (unit mode checks none of these and ignores `start`: a target may have exec'd since it was flagged), the pid's unit must not be protected, the pid must sit in the given unit, and a signal-0 probe proves those reads were the pinned process. With a unit: `cgroup.freeze=1` on the whole unit (no SIGSTOP). Without one: SIGSTOP through the pidfd. Held under `incident_id`. |
| `act(Thaw)` | `cgroup.freeze=0`, or SIGCONT through the held pidfd. Releases the entry. |
| `act(Kill)` | Unit mode kills the whole unit: `cgroup.kill=1`, then `cgroup.freeze=0` so the pending SIGKILLs land, then it waits up to 2 s for the held pid to exit; if it doesn't, `cgroup.freeze=1` again and the entry is kept. Pid-only mode sends SIGKILL through the held pidfd and waits the same way. Released once the pid exited. Unit-only targets are refused (use stop_unit). |
| `act(StopUnit)` | On the held unit, or the one derived from the held pid's cgroup: `cgroup.kill=1`, then `cgroup.freeze=0` if we froze it, then `systemctl stop -- <unit>`, killed after 10 s. If systemctl fails or times out, it writes `cgroup.freeze=1` again and keeps the entry; "not loaded" or "not found" with the unit's cgroup gone or empty (a transient unit the kill already ended) counts as stopped. Killing first stops systemctl's SIGTERM+SIGCONT from resuming the attacker. |

Protected services, each pinned to the binaries it really runs: the (dev, inode) of `/proc/<pid>/exe` must be a pin's under `Config.root`. Its path text isn't trusted, since a container's process shows paths in its own mount namespace (its `/usr/sbin/sshd` isn't ours). Two path forms count, only when the process shares our mount namespace (equal `ns/mnt` inodes; unreadable is not equal): a trailing ` (deleted)` left by a package upgrade, and Boat's lazy-restore prefix `/var/lib/ascii-lazy/retired/`, where it renames files from under running processes. The services: ssh/sshd, dbus/dbus-broker, `tailscaled`, `nyrend`, `ascii-agent` (boat.dev's command agent: its bash supervisor is never pinned, and the unit counts as genuine while `ascii-agents-server` or `ascii-proclog` runs), `ascii-agent-v6-proxy` (socat), `init` (init.scope, plus `systemd` user managers by comm), `systemd-journald`, `systemd-logind`, `systemd-resolved`, `systemd-networkd`, `systemd-udevd`, `systemd-timesyncd`, NetworkManager, and the container runtime: `docker` (`dockerd`) and `containerd` (`containerd`, its shims, comm `containerd-shim`, and `runc`), since freezing either stops every container and a frozen containerd hangs runc init. A container's own `docker-<id>.scope` (its app, `docker exec`, a legacy build step), BuildKit's RUN steps (`system.slice/system.slice:docker:<id>`), and runc init once moved into them stay freezable: runc init runs a sealed copy of runc, never a pin. The table is `CORE` in `src/lib.rs`; an entry with no binaries protects by name alone.

- A unit (in unit mode, the target's; for a pid, the first `.service`/`.scope` in its cgroup path) is protected if its name, minus the suffix and any `@` instance, is a service's exact name (a prefix would also protect an attacker's `systemd-netcheck.service`), unless it is an impostor: we read the exe of at least one process in its cgroup or a sub-cgroup, none is that service's binary, and its unit file isn't packaged. An empty or unreadable unit with a core name stays refused. Slices protect nothing by themselves: `system-sshd.slice/sshd@3.service` is judged as `sshd@3.service`.
- Packaged: the first file systemd would load for the unit (its own name, else its template's, each by precedence: `/run/systemd/transient`, `/etc/systemd/system`, `/run/systemd/system`, `/usr/local/lib/systemd/system`, `/usr/lib/systemd/system`, `/lib/systemd/system`) resolves under `/usr/lib/systemd/`, `/lib/systemd/` or `/nix/store/`, as Ubuntu's `/etc` alias links and NixOS's `/etc/static` chain do. Masked, transient, an admin's `/etc` file or none (any `.scope`) is not. It is read only once the exes said impostor, and covers a genuine service whose binary isn't pinned (NixOS). `tailscaled` is also pinned under `/usr/local/{bin,sbin}` for Tailscale's tarball, whose unit file sits in `/etc`.
- In pid-only mode, a process is protected if its exact kernel comm (cut at 15 bytes, e.g. `systemd-journal`) is a service's and its exe is that service's binary or unreadable (as root, only kernel threads and zombies). This is decided after `pidfd_open` and before the probe.
- Nothing is read for a name or comm that matches no service, so an ordinary target pays nothing.

`act` on an unknown incident is refused. A record whose target is gone (the unit's cgroup was removed or recreated by a stop or restart, or the pid exited) is dropped on the next `freeze`, and `act` on it is refused and drops it, so a stale record can't block freezing the next instance. A `target` passed to `act` may only narrow the held one, never re-aim it. One incident can't freeze a pid or unit another incident holds. A unit someone else already froze is never adopted, so our thaw can't undo theirs.

## nyren-contain

A standalone bin speaking nyren-proto NDJSON on stdin/stdout, one reply per line:

```
in   {"v":1,"msg":"command","command_id":"c1","incident_id":"i1","action":"thaw"}     (thaw | kill | stop_unit, goes to act)
in   {"v":1,"msg":"freeze","command_id":"f1","incident_id":"i1","target":{"pid":123,"comm":"x","unit":"demo-target.service"}}
out  {"v":1,"msg":"reply","vm_id":"<machine-id>","command_id":"c1","ok":true,"detail":"..."}
```

The `freeze` line is local only (stdin is VM-local) and isn't part of nyren-proto. A line over 64 KiB is refused and skipped without buffering. EOF exits 0 and thaws nothing.

## Security notes

1. pid-only mode is pinned by comm plus exe inode, but a user can still run a genuine binary with injected code (`LD_PRELOAD`, ptrace) and be shielded. Bind-mounting over a pinned path in a private mount namespace is caught: the inode differs, and so does the namespace. The ` (deleted)` and retired-path fallbacks rely on nyrend sharing the host's mount namespace (`packaging/nyrend.service` sets no `PrivateMounts=`, `ProtectSystem=` or `PrivateTmp=`); if it ever gets one, they turn off, failing toward freezing in pid-only mode while the packaged-unit cgroup check still shields core services. Unit mode and the cgroup check are the real guard: a process can't change its cgroup without root.
2. A root attacker can still run a genuine binary inside its own unit named like a core one, or any binary in one whose unit file it links into a packaged dir, and be shielded.
3. While Boat's agent restarts its server and process logger at the same time, its unit holds only bash and sudo, so it can be frozen in that window.
4. Template instances (`system-x.slice/x@i.service`) can't be frozen or stopped: unit mode reads `system.slice/<unit>`, so a core-named instance is refused as protected there (fail closed). A pid inside one is judged by its real cgroup, falling back to the template's unit file for the packaged rule.
5. A root-created alias unit (`evil.service` -> `sshd.service`) passes the stop_unit name check. The attacker would already need root.
6. SIGSTOP (pid-only mode) doesn't stop children.
7. The incident map is unbounded (freeze is local-only).
8. The runtime's protection is enforced here, so a guard firing inside `docker.service` or `containerd.service` can't freeze them either: an attacker running code inside those units (not inside a container) is shielded, the same class as note 2.

Tests: `cargo test -p contain`. `tests/linux.rs` uses real pidfds and runs only on Linux, unprivileged; its cgroup kill test needs a writable cgroup v2 (`docker run --privileged --cgroupns=private ...`) and skips without one.
