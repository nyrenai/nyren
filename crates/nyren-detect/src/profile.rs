//! The host profile: what this environment runs on purpose. Without one, nothing is expected.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::event::{Event, EventKind};
use crate::prefilter::packs::{self, Pack};
use crate::window::Window;

#[derive(Debug, Clone, Deserialize)]
pub struct Profile {
    pub name: String,
    /// One or two sentences for the judge about this host.
    #[serde(default)]
    pub about: String,
    #[serde(default)]
    pub expect: Vec<Expect>,
    /// The host owner's own rules.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Units added to [`CORE_UNITS`] on this host.
    #[serde(default)]
    pub core_units: Vec<String>,
    /// Every built-in core unit (exact name, packaged unit file) is expected, for any process.
    #[serde(default)]
    pub expect_core: bool,
    /// The licence gate (default on); `false` for self-hosted builds: always fully protected.
    #[serde(default = "on")]
    pub licence_gate: bool,
    /// Off by default. A local, root-owned script (mode 0700 or stricter) the daemon runs after
    /// each freeze and verdict as `<path> <freeze|thaw|kill|stop_unit> <unit> <incident>`, e.g.
    /// to hold a reverse proxy's requests (packaging/proxy).
    #[serde(default)]
    pub incident_hook: Option<PathBuf>,
    /// The fix agent's read access to this host during an incident.
    #[serde(default)]
    pub evidence: Evidence,
    /// What may freeze (`rules-then-model` when unset); `--decision-mode` overrides it.
    #[serde(default)]
    pub decision_mode: Option<crate::decide::Mode>,
    /// The daemon's false-positive check (default on): `fp_check = "off"`, or a `[fp_check]`
    /// table with `mode`, `attempts`, `budget_secs`, `timeout_secs`, `rules`,
    /// `rule_min_confidence`, `rule_max_freezes`.
    #[serde(default)]
    pub fp_check: crate::fpcheck::Settings,
    /// The check thaws a model-path freeze only at or above this confidence (default 0.9).
    #[serde(default)]
    pub fp_check_min_confidence: Option<f64>,
    /// Outbound destinations expected on this host (`ip`, `ip:port`, `:port`); any other
    /// connection during an incident blocks the check's thaw.
    #[serde(default)]
    pub expect_egress: Vec<String>,
    /// Persistence paths (prefixes) written on purpose on this host; a write to any other
    /// blocks the check's thaw.
    #[serde(default)]
    pub expect_persistence: Vec<String>,
    /// Rule packs switched on (`base` is always on); an unknown name fails to load.
    #[serde(default = "base_packs")]
    pub rule_packs: Vec<Pack>,
}

fn base_packs() -> Vec<Pack> {
    vec![Pack::Base]
}

/// `[evidence]`: local only; nothing from the control plane changes it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Evidence {
    #[serde(default)]
    pub access: EvidenceAccess,
    /// When set, file questions are answered only under these paths.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Data stores and database files denied by default that may be read under these paths.
    #[serde(default)]
    pub allow_data: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAccess {
    Off,
    /// Read-only questions about an open incident.
    #[default]
    Incident,
}

fn on() -> bool {
    true
}

/// The operating system's own units, by exact name (stock Ubuntu 24.04), and the container
/// runtime's daemons (`containerd`, `docker`: freezing either stops every container, while a
/// container's own processes run in their `docker-<id>.scope` and stay freezable): never
/// frozen on a model verdict when their unit file is packaged ([`packaged`]). Guards and the
/// owner's freeze rules still apply. Templates: see [`core_name`].
pub const CORE_UNITS: &[&str] = &[
    "ModemManager.service",
    "NetworkManager.service",
    "accounts-daemon.service",
    "apport-autoreport.service",
    "apport.service",
    "apt-daily-upgrade.service",
    "apt-daily.service",
    "atd.service",
    "chrony.service",
    "cloud-config.service",
    "cloud-final.service",
    "cloud-init-hotplugd.service",
    "cloud-init-local.service",
    "cloud-init.service",
    "containerd.service",
    "cron.service",
    "dbus-broker.service",
    "dbus.service",
    "docker.service",
    "dpkg-db-backup.service",
    "e2scrub_all.service",
    "e2scrub_reap.service",
    "friendly-recovery.service",
    "fstrim.service",
    "fwupd-refresh.service",
    "fwupd.service",
    "logrotate.service",
    "man-db.service",
    "motd-news.service",
    "multipathd.service",
    "polkit.service",
    "rsyslog.service",
    "snapd.apparmor.service",
    "snapd.autoimport.service",
    "snapd.core-fixup.service",
    "snapd.failure.service",
    "snapd.recovery-chooser-trigger.service",
    "snapd.seeded.service",
    "snapd.service",
    "snapd.snap-repair.service",
    "snapd.system-shutdown.service",
    "ssh.service",
    "sshd.service",
    "sysstat-collect.service",
    "sysstat-summary.service",
    "sysstat.service",
    "systemd-ask-password-console.service",
    "systemd-ask-password-plymouth.service",
    "systemd-ask-password-wall.service",
    "systemd-battery-check.service",
    "systemd-binfmt.service",
    "systemd-boot-check-no-failures.service",
    "systemd-bsod.service",
    "systemd-confext.service",
    "systemd-exit.service",
    "systemd-firstboot.service",
    "systemd-fsck-root.service",
    "systemd-fsckd.service",
    "systemd-growfs-root.service",
    "systemd-halt.service",
    "systemd-hibernate-resume.service",
    "systemd-hibernate.service",
    "systemd-hostnamed.service",
    "systemd-hwdb-update.service",
    "systemd-hybrid-sleep.service",
    "systemd-initctl.service",
    "systemd-journal-catalog-update.service",
    "systemd-journal-flush.service",
    "systemd-journald.service",
    "systemd-kexec.service",
    "systemd-localed.service",
    "systemd-logind.service",
    "systemd-machine-id-commit.service",
    "systemd-modules-load.service",
    "systemd-network-generator.service",
    "systemd-networkd-wait-online.service",
    "systemd-networkd.service",
    "systemd-pcrfs-root.service",
    "systemd-pcrlock-file-system.service",
    "systemd-pcrlock-firmware-code.service",
    "systemd-pcrlock-firmware-config.service",
    "systemd-pcrlock-machine-id.service",
    "systemd-pcrlock-make-policy.service",
    "systemd-pcrlock-secureboot-authority.service",
    "systemd-pcrlock-secureboot-policy.service",
    "systemd-pcrmachine.service",
    "systemd-pcrphase-initrd.service",
    "systemd-pcrphase-sysinit.service",
    "systemd-pcrphase.service",
    "systemd-poweroff.service",
    "systemd-pstore.service",
    "systemd-quotacheck.service",
    "systemd-random-seed.service",
    "systemd-reboot.service",
    "systemd-remount-fs.service",
    "systemd-repart.service",
    "systemd-resolved.service",
    "systemd-rfkill.service",
    "systemd-soft-reboot.service",
    "systemd-storagetm.service",
    "systemd-suspend-then-hibernate.service",
    "systemd-suspend.service",
    "systemd-sysctl.service",
    "systemd-sysext.service",
    "systemd-sysupdate-reboot.service",
    "systemd-sysupdate.service",
    "systemd-sysusers.service",
    "systemd-time-wait-sync.service",
    "systemd-timedated.service",
    "systemd-timesyncd.service",
    "systemd-tmpfiles-clean.service",
    "systemd-tmpfiles-setup-dev-early.service",
    "systemd-tmpfiles-setup-dev.service",
    "systemd-tmpfiles-setup.service",
    "systemd-tpm2-setup-early.service",
    "systemd-tpm2-setup.service",
    "systemd-udev-settle.service",
    "systemd-udev-trigger.service",
    "systemd-udevd.service",
    "systemd-update-done.service",
    "systemd-update-utmp-runlevel.service",
    "systemd-update-utmp.service",
    "systemd-user-sessions.service",
    "systemd-volatile-root.service",
    "ua-timer.service",
    "udisks2.service",
    "unattended-upgrades.service",
    "update-notifier-download.service",
    "update-notifier-motd.service",
    "wpa_supplicant.service",
];

/// A built-in core unit name: one of [`CORE_UNITS`], `user@<uid>.service`,
/// `getty@tty<n>.service` / `getty@ttyS<n>.service` or `serial-getty@ttyS<n>.service`. This is
/// consulted only on the TRUST unit (nyrend resolves each pid's `system_unit`, which yields a
/// unit only directly under `system.slice/`), never on the display label, so a user session's
/// `user@<uid>.service` is never trusted and this name applies only to a genuine
/// `/system.slice/user@<uid>.service` (which does not occur in practice).
pub fn core_name(unit: &str) -> bool {
    if CORE_UNITS.contains(&unit) {
        return true;
    }
    let Some(stem) = unit.strip_suffix(".service") else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if let Some(uid) = stem.strip_prefix("user@") {
        return digits(uid);
    }
    if let Some(tty) = stem.strip_prefix("getty@tty") {
        return digits(tty.strip_prefix('S').unwrap_or(tty));
    }
    stem.strip_prefix("serial-getty@ttyS").is_some_and(digits)
}

/// A unit file shipped by a package, not one placed in /etc, /run or anywhere else.
pub fn packaged(fragment: &str) -> bool {
    ["/usr/lib/systemd/system/", "/lib/systemd/system/"]
        .iter()
        .any(|d| fragment.starts_with(d))
}

/// How a candidate's units relate to the core units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Core {
    /// In a core unit: reported, not frozen on a model verdict.
    Unit(String),
    /// Named like a core unit, but its unit file is not packaged: judged like any other.
    Unpackaged(String),
    No,
}

/// A host owner's rule. Every field set must match; `action = "freeze"` freezes at once
/// (the model still judges the window), anything else hands the event to the model.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Rule {
    pub name: String,
    /// `exec`, `open`, `connect`, `ptrace`, `module_load`, `bpf` or `setuid`.
    #[serde(default)]
    pub event: Option<String>,
    /// Prefixes of the exec'd file or opened path.
    #[serde(default)]
    pub path_prefix: Vec<String>,
    /// Parent comm patterns (trailing `*` for a prefix).
    #[serde(default)]
    pub parent: Vec<String>,
    #[serde(default)]
    pub unit: Option<String>,
    /// The reported kind, e.g. `suspicious_exec`.
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub action: String,
    /// A freeze by this rule may be thawed by triage on a benign verdict.
    #[serde(default)]
    pub thawable: bool,
    /// `false`: the daemon's false-positive check never looks at this rule's freezes (the
    /// owner wants it final), whatever `fp_check.rules` says.
    #[serde(default = "on", skip_serializing_if = "is_on")]
    pub validate: bool,
}

fn is_on(b: &bool) -> bool {
    *b
}

fn default_kind() -> String {
    "anomaly".into()
}

impl Rule {
    pub fn matches(&self, ev: &Event) -> bool {
        use EventKind as K;
        let (event, path) = match &ev.kind {
            K::Exec { filename, .. } => ("exec", Some(filename.as_str())),
            K::Open { path, .. } => ("open", Some(path.as_str())),
            K::Connect { .. } => ("connect", None),
            K::Ptrace { .. } => ("ptrace", None),
            K::ModuleLoad { .. } => ("module_load", None),
            K::Bpf { .. } => ("bpf", None),
            K::SetUid { .. } => ("setuid", None),
            K::Exit => ("exit", None),
        };
        self.event.as_deref().is_none_or(|e| e == event)
            && (self.path_prefix.is_empty()
                || path.is_some_and(|p| self.path_prefix.iter().any(|x| p.starts_with(x.as_str()))))
            && (self.parent.is_empty()
                || ev
                    .proc
                    .parent_comm()
                    .is_some_and(|c| self.parent.iter().any(|x| matches(x, c))))
            && self
                .unit
                .as_deref()
                .is_none_or(|u| ev.proc.unit.as_deref().is_some_and(|v| matches(u, v)))
    }

    pub fn freezes(&self) -> bool {
        self.action == "freeze"
    }
}

/// Processes that run in `unit`, or under a process in it, and are expected there.
#[derive(Debug, Clone, Deserialize)]
pub struct Expect {
    /// A unit name, or a prefix ending in `*`.
    pub unit: String,
    /// Process names (exe basename or comm, trailing `*` for a prefix); empty means any.
    #[serde(default)]
    pub processes: Vec<String>,
    #[serde(default)]
    pub note: String,
}

impl Profile {
    pub fn strict() -> Self {
        Profile {
            name: "strict".into(),
            about: "No host profile: nothing beyond the operating system is expected on this host."
                .into(),
            expect: Vec::new(),
            rules: Vec::new(),
            core_units: Vec::new(),
            expect_core: true,
            licence_gate: true,
            incident_hook: None,
            evidence: Evidence::default(),
            decision_mode: None,
            rule_packs: base_packs(),
            fp_check: Default::default(),
            fp_check_min_confidence: None,
            expect_egress: Vec::new(),
            expect_persistence: Vec::new(),
        }
    }

    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Reads and parses a profile file, failing if it does not exist.
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| io::Error::new(e.kind(), format!("read {}: {e}", path.display())))?;
        Self::from_toml(&text)
            .map_err(|e| io::Error::other(format!("parse {}: {e}", path.display())))
    }

    /// `path`, or the strict profile when it does not exist.
    pub fn load(path: &Path) -> io::Result<Self> {
        if !path.exists() {
            return Ok(Self::strict());
        }
        Self::from_file(path)
    }

    /// The first of `units` that is a core unit: added by this profile (as named, `*` for a
    /// prefix), or built in by exact name with a packaged unit file (`fragment`: the unit's
    /// FragmentPath).
    pub fn core_unit<'a>(
        &self,
        units: impl Iterator<Item = &'a str>,
        mut fragment: impl FnMut(&str) -> Option<String>,
    ) -> Core {
        let mut unpackaged = None;
        for u in units {
            if self.core_units.iter().any(|c| matches(c, u)) {
                return Core::Unit(u.to_owned());
            }
            if core_name(u) {
                match fragment(u) {
                    Some(f) if packaged(&f) => return Core::Unit(u.to_owned()),
                    f => {
                        unpackaged.get_or_insert_with(|| {
                            let f = f.filter(|f| !f.is_empty());
                            format!(
                                "named like a core unit but its unit file is {}: judged",
                                f.as_deref().unwrap_or("not a packaged one (none)")
                            )
                        });
                    }
                }
            }
        }
        unpackaged.map_or(Core::No, Core::Unpackaged)
    }

    /// With `expect_core`: the first of `units` that is a built-in core unit with a packaged
    /// unit file, expected like an `[[expect]]` entry for any process.
    pub fn expects_core<'a>(
        &self,
        mut units: impl Iterator<Item = &'a str>,
        mut fragment: impl FnMut(&str) -> Option<String>,
    ) -> Option<String> {
        if !self.expect_core {
            return None;
        }
        units
            .find(|u| core_name(u) && fragment(u).is_some_and(|f| packaged(&f)))
            .map(str::to_owned)
    }

    /// The entry that expects a process named `name` or `comm` in one of `units`.
    pub fn expects<'a>(
        &self,
        name: &str,
        comm: &str,
        units: impl Iterator<Item = &'a str>,
    ) -> Option<&Expect> {
        let units: Vec<&str> = units.collect();
        self.expect.iter().find(|e| {
            units.iter().any(|u| matches(&e.unit, u))
                && (e.processes.is_empty()
                    || e.processes
                        .iter()
                        .any(|p| matches(p, name) || matches(p, comm)))
        })
    }

    pub fn rule_for(&self, ev: &Event) -> Option<&Rule> {
        self.rules.iter().find(|r| r.matches(ev))
    }

    /// The rule of an enabled pack that fires on the window's last event, as a freeze rule.
    pub fn pack_rule(&self, w: &Window) -> Option<Rule> {
        packs::matching(&self.rule_packs, w).map(packs::PackRule::rule)
    }

    /// Context for the judge's prompts.
    pub fn context(&self) -> String {
        let mut s = format!("Host profile '{}'. {}", self.name, self.about);
        // Entries with the same processes and note share one line: the prompt stays short.
        let mut groups: Vec<(String, &str, Vec<&str>)> = Vec::new();
        for e in &self.expect {
            let what = if e.processes.is_empty() {
                "any process".to_string()
            } else {
                e.processes.join(", ")
            };
            match groups
                .iter_mut()
                .find(|(w, n, _)| *w == what && *n == e.note.as_str())
            {
                Some((_, _, units)) => units.push(&e.unit),
                None => groups.push((what, &e.note, vec![&e.unit])),
            }
        }
        for (what, note, units) in groups {
            s.push_str(&format!(" Expected: {what} under {}", units.join(", ")));
            if !note.is_empty() {
                s.push_str(&format!(" ({note})"));
            }
            s.push('.');
        }
        if self.expect_core {
            s.push_str(" Expected: any process under the operating system's own packaged units (core system units).");
        }
        s.push_str(" Anything not listed is unexpected here.");
        s
    }
}

/// `pattern` is a name, a prefix ending in `*`, or a name with one `<uuid>` in it that
/// stands for exactly one lowercase UUID.
pub fn matches(pattern: &str, value: &str) -> bool {
    if let Some((head, tail)) = pattern.split_once("<uuid>") {
        return value
            .strip_prefix(head)
            .and_then(|v| v.strip_suffix(tail))
            .is_some_and(is_uuid);
    }
    match pattern.strip_suffix('*') {
        Some(prefix) => value.starts_with(prefix),
        None => pattern == value,
    }
}

fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && parts.iter().all(|p| {
            p.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fp_check_via() {
        use crate::fpcheck::{GATEWAY, Via};
        let s = Profile::strict().fp_check;
        assert_eq!((s.via, s.gateway.as_str()), (Via::ControlPlane, GATEWAY));
        let p = Profile::from_toml("name = \"x\"\n[fp_check]\nvia = \"gateway\"").unwrap();
        assert_eq!(
            (p.fp_check.via, p.fp_check.gateway.as_str()),
            (Via::Gateway, GATEWAY)
        );
        let p = Profile::from_toml(
            "name = \"x\"\n[fp_check]\nvia = \"gateway\"\ngateway = \"https://gw.example\"",
        )
        .unwrap();
        assert_eq!(p.fp_check.gateway, "https://gw.example");
        let p = Profile::from_toml("name = \"x\"\nfp_check = \"on\"").unwrap();
        assert_eq!(p.fp_check.via, Via::ControlPlane);
        assert!(Profile::from_toml("name = \"x\"\n[fp_check]\nvia = \"nope\"").is_err());
    }

    fn fragment(u: &str) -> Option<String> {
        Some(match u {
            "systemd-netcheck.service" => "/dev/shm/systemd-netcheck.service".into(),
            "systemd-timesyncd.service" => "/etc/systemd/system/systemd-timesyncd.service".into(),
            u if u.starts_with("user@") => "/usr/lib/systemd/system/user@.service".into(),
            u => format!("/usr/lib/systemd/system/{u}"),
        })
    }

    #[test]
    fn core_units_built_in_and_from_the_profile() {
        let strict = Profile::strict();
        let core = |p: &Profile, units: &[&str]| p.core_unit(units.iter().copied(), fragment);
        let unit = |u: &str| Core::Unit(u.into());
        assert_eq!(
            core(&strict, &["systemd-resolved.service"]),
            unit("systemd-resolved.service")
        );
        assert_eq!(
            core(&strict, &["app.service", "user@1000.service"]),
            unit("user@1000.service")
        );
        assert_eq!(
            core(&strict, &["containerd.service"]),
            unit("containerd.service")
        );
        assert_eq!(core(&strict, &["docker.service"]), unit("docker.service"));
        // A container's processes run in their own scope, judged and frozen as that scope.
        assert_eq!(
            core(&strict, &["docker-7e00bca97ebe.scope", "system.slice"]),
            Core::No
        );
        assert_eq!(core(&strict, &["harness-svc.service"]), Core::No);

        let p: Profile =
            toml::from_str("name = \"x\"\ncore_units = [\"lightdm.service\", \"cups*\"]\n")
                .unwrap();
        assert_eq!(core(&p, &["lightdm.service"]), unit("lightdm.service"));
        assert_eq!(
            core(&p, &["cups-browsed.service"]),
            unit("cups-browsed.service")
        );
        assert_eq!(core(&p, &["cron.service"]), unit("cron.service"));
    }

    #[test]
    fn core_units_by_exact_name_only() {
        let strict = Profile::strict();
        let core = |units: &[&str]| strict.core_unit(units.iter().copied(), fragment);
        // An attacker's unit named like a core one: not a core name at all.
        assert_eq!(core(&["systemd-netcheck.service"]), Core::No);
        assert_eq!(core(&["cloud-sync.service"]), Core::No);
        assert_eq!(core(&["snapd-helper.service"]), Core::No);
        assert!(core_name("user@1000.service"));
        assert!(core_name("getty@tty1.service"));
        assert!(core_name("getty@ttyS0.service"));
        assert!(core_name("serial-getty@ttyS0.service"));
        for bad in [
            "user@evil.service",
            "user@.service",
            "user@1000x.service",
            "getty@evil.service",
            "getty@tty.service",
            "serial-getty@tty1.service",
            "user@1000.scope",
        ] {
            assert!(!core_name(bad), "{bad}");
        }
        assert_eq!(core(&["user@evil.service"]), Core::No);
    }

    #[test]
    fn core_name_with_an_unpackaged_unit_file_is_judged() {
        let strict = Profile::strict();
        // A real core name whose unit file was placed in /etc: judged, with the reason.
        let Core::Unpackaged(why) =
            strict.core_unit(["systemd-timesyncd.service"].into_iter(), fragment)
        else {
            panic!("an /etc unit file must not count as core")
        };
        assert!(
            why.contains("/etc/systemd/system/systemd-timesyncd.service"),
            "{why}"
        );
        let none = strict.core_unit(["systemd-resolved.service"].into_iter(), |_| None);
        assert!(matches!(none, Core::Unpackaged(_)), "{none:?}");
        assert!(packaged("/lib/systemd/system/cron.service"));
        assert!(!packaged("/run/systemd/transient/x.service"));
        assert!(!packaged("/dev/shm/systemd-netcheck.service"));
        assert!(!packaged("/usr/lib/systemd/system-evil/x.service"));
    }

    #[test]
    fn expect_core_needs_exact_name_and_packaged_file() {
        let strict = Profile::strict();
        let exp = |units: &[&str]| strict.expects_core(units.iter().copied(), fragment);
        assert_eq!(exp(&["cron.service"]).as_deref(), Some("cron.service"));
        assert_eq!(exp(&["systemd-netcheck.service"]), None);
        assert_eq!(exp(&["systemd-timesyncd.service"]), None);
        let off: Profile = toml::from_str("name = \"x\"\n").unwrap();
        assert_eq!(
            off.expects_core(["cron.service"].into_iter(), fragment),
            None
        );
    }

    #[test]
    fn uuid_placeholder_is_strict() {
        let p = "ascii-cmd-<uuid>.scope";
        assert!(matches(
            p,
            "ascii-cmd-1dd37b71-b0cf-4777-a218-4c7ffbc5cad3.scope"
        ));
        assert!(!matches(p, "ascii-cmd-evil.scope"));
        assert!(!matches(
            p,
            "ascii-cmd-1dd37b71-b0cf-4777-a218-4c7ffbc5cad3x.scope"
        ));
        assert!(!matches(
            p,
            "ascii-cmd-1dd37b71-b0cf-4777-a218-4c7ffbc5cad3.service"
        ));
        assert!(!matches(
            p,
            "ascii-cmd-1DD37B71-b0cf-4777-a218-4c7ffbc5cad3.scope"
        ));
    }

    #[test]
    fn shipped_profiles_have_no_prefix_patterns() {
        for name in ["strict", "boat"] {
            let path = format!(
                "{}/../../packaging/profiles/{name}.toml",
                env!("CARGO_MANIFEST_DIR")
            );
            let p = Profile::load(Path::new(&path)).unwrap();
            assert!(p.expect_core, "{name}");
            for u in p.expect.iter().map(|e| &e.unit).chain(&p.core_units) {
                assert!(!u.contains('*'), "{name}: {u}");
            }
        }
    }

    #[test]
    fn rule_packs_default_to_base_and_reject_unknown_names() {
        assert_eq!(
            Profile::from_toml("name = \"x\"").unwrap().rule_packs,
            [Pack::Base]
        );
        let all = Profile::from_toml(
            "name = \"x\"\nrule_packs = [\"base\", \"persistence\", \"credential-access\", \"download-exec\", \"web-shell\"]",
        )
        .unwrap();
        assert_eq!(all.rule_packs, Pack::ALL);
        assert!(Profile::from_toml("name = \"x\"\nrule_packs = [\"lateral\"]").is_err());
    }

    #[test]
    fn packaged_profiles_parse() {
        for name in ["strict", "boat"] {
            let path = format!(
                "{}/../../packaging/profiles/{name}.toml",
                env!("CARGO_MANIFEST_DIR")
            );
            let p = Profile::from_file(Path::new(&path)).unwrap();
            assert_eq!(p.name, name);
            assert!(p.context().len() < 2_000, "{name}: {}", p.context().len());
            assert_eq!(p.rule_packs, [Pack::Base], "{name}");
        }
        let wide = Profile::from_file(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/profiles/rules-only-wide.toml"
        )))
        .unwrap();
        assert_eq!(wide.decision_mode, Some(crate::decide::Mode::RulesOnly));
        assert_eq!(wide.rule_packs, Pack::ALL);
    }
}
