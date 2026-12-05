//! Pure detection decision shared by `nyrend` and the eval.

use serde::{Deserialize, Serialize};

use crate::event::{Event, EventKind, Lane, ProcInfo};
use crate::judge;
use crate::prefilter::guard::REVERSE_SHELL;
use crate::prefilter::{Candidate, Decision, Kind, Target};
use crate::profile::{Core, Profile, Rule};
use crate::window::Window;

/// The daemon tamper rule's name (`nyrend` raises it; it reaches [`decide`] as a guard).
pub const TAMPER: &str = "nyrend_tamper";

/// Built-in guards that protect the host and nyrend itself: a write to `/etc/ld.so.preload`,
/// the reverse-shell shape, and daemon tamper. They freeze at once in every [`Mode`],
/// `model-only` included.
pub const HOST_GUARDS: &[&str] = &["preload_write", REVERSE_SHELL, TAMPER];

/// Candidate rules whose freezes triage must never thaw on a benign verdict, whoever froze.
pub const NOT_THAWABLE: &[&str] = &[
    "preload_write",
    REVERSE_SHELL,
    TAMPER,
    "reverse_shell_cmdline",
    "netcat_connect",
];

/// `thawable` on the wire for a freeze of `c`: a freezing profile rule's own setting,
/// `Some(false)` for [`NOT_THAWABLE`] candidate rules, absent otherwise.
pub fn thawable(c: &Candidate, custom: Option<&Rule>) -> Option<bool> {
    match custom {
        Some(r) if r.freezes() => Some(r.thawable),
        _ => NOT_THAWABLE.contains(&c.rule.as_str()).then_some(false),
    }
}

/// What may freeze, set by `decision_mode` in the profile or `--decision-mode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Rules and guards freeze at once; every other candidate goes to the model, and a verdict
    /// at or above the threshold freezes.
    #[default]
    RulesThenModel,
    /// The model is not loaded: only what runs without it decides.
    RulesOnly,
    /// The model scores and reports; only rules and guards freeze.
    Advisory,
    /// Every candidate goes to the model, the profile's rules and rule packs included; only
    /// [`HOST_GUARDS`] freeze without a verdict.
    ModelOnly,
}

impl Mode {
    pub const ALL: [Mode; 4] = [
        Mode::RulesThenModel,
        Mode::RulesOnly,
        Mode::Advisory,
        Mode::ModelOnly,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::RulesThenModel => "rules-then-model",
            Mode::RulesOnly => "rules-only",
            Mode::Advisory => "advisory",
            Mode::ModelOnly => "model-only",
        }
    }

    /// Profile rules and rule packs freeze without the model.
    pub fn rules_freeze(self) -> bool {
        self != Mode::ModelOnly
    }

    /// The model is loaded and judges candidates.
    pub fn uses_model(self) -> bool {
        self != Mode::RulesOnly
    }
}

impl std::str::FromStr for Mode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Mode::ALL
            .into_iter()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| {
                format!("{s}: expected rules-then-model, rules-only, advisory or model-only")
            })
    }
}

/// Default verdict threshold when a model judge is active.
pub const DEFAULT_MODEL_THRESHOLD: f64 = 0.9;

/// Per-model default thresholds, by the start of the model's file name, set for each model's score range.
const MODEL_THRESHOLDS: &[(&str, f64)] = &[("nyren-1", 0.967)];

/// The default threshold for the model in `file_name`; [`DEFAULT_MODEL_THRESHOLD`] for any other.
pub fn model_threshold(file_name: &str) -> f64 {
    MODEL_THRESHOLDS
        .iter()
        .find(|(prefix, _)| file_name.starts_with(prefix))
        .map_or(DEFAULT_MODEL_THRESHOLD, |(_, t)| *t)
}

/// The detection decision for one candidate window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "path", rename_all = "snake_case")]
pub enum Path {
    /// Built-in guard ([`HOST_GUARDS`]): freezes immediately, in every mode.
    Guard,
    /// Host profile `[[rules]]` with `action = "freeze"`, or a rule of an enabled rule pack:
    /// freezes immediately, except in [`Mode::ModelOnly`].
    Rule,
    /// Suppressed by a host profile `[[expect]]` entry.
    Expected { unit: String },
    /// Model verdict at or above threshold, downgraded to report-only because the target is in
    /// a protected core system unit ([`Profile::core_unit`]).
    CoreUnit { unit: String, p: f64 },
    /// Model verdict compared against threshold.
    Model { p: f64, frozen: bool },
    /// Model verdict at or above threshold, reported but not frozen ([`Mode::Advisory`]).
    Advisory { p: f64 },
    /// No rule or guard decided it and no model verdict: neither frozen nor reported. `score`
    /// is the prefilter's score.
    Unjudged { score: f64 },
}

impl Path {
    pub fn freezes(&self) -> bool {
        match self {
            Path::Guard | Path::Rule => true,
            Path::Expected { .. }
            | Path::CoreUnit { .. }
            | Path::Advisory { .. }
            | Path::Unjudged { .. } => false,
            Path::Model { frozen, .. } => *frozen,
        }
    }

    pub fn reports(&self) -> bool {
        match self {
            Path::Guard | Path::Rule | Path::CoreUnit { .. } | Path::Advisory { .. } => true,
            Path::Expected { .. } | Path::Unjudged { .. } => false,
            Path::Model { frozen, .. } => *frozen,
        }
    }

    pub fn reported_only(&self) -> bool {
        self.reports() && !self.freezes()
    }

    pub fn label(&self) -> &'static str {
        match self {
            Path::Guard => "guard",
            Path::Rule => "rule",
            Path::Expected { .. } => "expected",
            Path::CoreUnit { .. } => "core_unit",
            Path::Model { frozen: true, .. } => "model_frozen",
            Path::Model { frozen: false, .. } => "model_benign",
            Path::Advisory { .. } => "model_advisory",
            Path::Unjudged { .. } => "unjudged",
        }
    }
}

pub fn is_base_guard(c: &Candidate) -> bool {
    c.decision == Decision::Signature && HOST_GUARDS.contains(&c.rule.as_str())
}

/// Offline unit resolver: uses only the system unit recorded on the event itself.
pub fn recorded_unit(_pid: u32, hint: Option<&str>) -> Option<String> {
    hint.map(str::to_owned)
}

/// Offline FragmentPath: the recorded hosts are stock, so a unit's file is the packaged one.
pub fn packaged_fragment(unit: &str) -> Option<String> {
    Some(format!("/usr/lib/systemd/system/{unit}"))
}

/// The candidate for an event and whether it freezes before the model: a guard or a
/// freezing rule. Those freezes carry score 1.0, so a guard hit is never offered a thaw.
/// `custom` is the profile or tamper rule matching the event, `shell` the reverse-shell
/// shape ([`crate::prefilter::guard::reverse_shell`]), `found` the prefilter's candidate,
/// `what` the event as [`describe_event`] puts it.
pub fn candidate(
    found: Option<Candidate>,
    custom: Option<&Rule>,
    shell: Option<String>,
    proc: &ProcInfo,
    lane: Lane,
    what: &str,
    window: impl FnOnce() -> Window,
) -> Option<(Candidate, bool)> {
    let made = |rule: &str, kind: Kind, reason: String, found: Option<Candidate>| {
        let window = match &found {
            Some(c) => c.window.clone(),
            None => window(),
        };
        Candidate {
            decision: Decision::Signature,
            kind,
            lane,
            score: 1.0,
            rule: rule.to_owned(),
            also: found.map(|c| vec![c.rule]).unwrap_or_default(),
            signal: format!("{} {what}", proc.comm),
            reason,
            target: Target {
                pid: proc.pid,
                comm: proc.comm.clone(),
                unit: proc.unit.clone(),
                system_unit: proc.system_unit.clone(),
                start: proc.start,
            },
            window,
        }
    };
    let (mut c, guard) = match (found, custom, shell) {
        (found, Some(r), _) => {
            let kind = serde_json::from_value(serde_json::Value::String(r.kind.clone()))
                .unwrap_or(Kind::Anomaly);
            let c = made(&r.name, kind, format!("rule {} matched", r.name), found);
            (c, r.freezes())
        }
        (found, None, Some(why)) => (made(REVERSE_SHELL, Kind::ReverseShell, why, found), true),
        (Some(c), None, None) => {
            let guard = is_base_guard(&c);
            (c, guard)
        }
        (None, None, None) => return None,
    };
    if guard {
        c.score = 1.0;
    }
    Some((c, guard))
}

/// The candidate rule as a prior for the model.
pub fn prior(c: &Candidate) -> String {
    let what = match c.decision {
        Decision::Signature => "a known-bad pattern",
        Decision::Ambiguous => "an unusual pattern",
    };
    format!(
        "Candidate rule '{}' matched {what} (kind {:?}, prior {:.2}). Treat it as a prior; the decision is yours.",
        c.rule, c.kind, c.score
    )
}

/// The verdict prompt `nyrend` sends to the model judge.
pub fn verdict_prompt(host: &str, c: &Candidate) -> String {
    verdict_prompt_with(host, c, None)
}

/// [`verdict_prompt`] with the false-positive check's memory of this target
/// ([`crate::fpcheck::memory_block`]) after the host profile; with `None` it is exactly
/// [`verdict_prompt`].
pub fn verdict_prompt_with(host: &str, c: &Candidate, memory: Option<&str>) -> String {
    let memory = memory.map(|m| format!("{m}\n\n")).unwrap_or_default();
    format!(
        "{host}\n\n{memory}{}\n\n{}",
        prior(c),
        judge::verdict_prompt(&c.window, Some(&judge::flag(c)))
    )
}

/// Pure detection decision for one candidate window.
///
/// `custom_rule` is the profile `[[rules]]` entry or rule pack rule that matched, if any; it
/// freezes unless `mode` is [`Mode::ModelOnly`], where it goes to the model. `guard` is true
/// for built-in guards ([`HOST_GUARDS`]) or freeze custom rules. `unit_of`
/// resolves the system unit for a pid given an optional recorded hint (`nyrend` prefers it and
/// falls back to `/proc`; the eval passes [`recorded_unit`]). `fragment` gives a unit's
/// FragmentPath (`nyrend` asks systemctl; the eval passes [`packaged_fragment`]). When
/// `verdict` is `Some(p)`, compares the model probability against `threshold` (a core unit
/// downgrades a freeze to [`Path::CoreUnit`]); when `None`, the candidate is
/// [`Path::Unjudged`].
#[allow(clippy::too_many_arguments)]
pub fn decide(
    candidate: &Candidate,
    custom_rule: Option<&Rule>,
    guard: bool,
    profile: &Profile,
    unit_of: impl FnMut(u32, Option<&str>) -> Option<String>,
    mut fragment: impl FnMut(&str) -> Option<String>,
    threshold: f64,
    verdict: Option<f64>,
    mode: Mode,
) -> Path {
    if let Some(r) = custom_rule {
        if r.freezes() && mode.rules_freeze() {
            return Path::Rule;
        }
    } else if guard || is_base_guard(candidate) {
        return Path::Guard;
    }
    let (name, comm, units) = resolve_units(candidate, unit_of);
    if let Some(e) = profile.expects(name, comm, units.iter().map(String::as_str)) {
        return Path::Expected {
            unit: e.unit.clone(),
        };
    }
    if let Some(unit) = profile.expects_core(units.iter().map(String::as_str), &mut fragment) {
        return Path::Expected { unit };
    }
    let Some(p) = verdict else {
        return Path::Unjudged {
            score: candidate.score,
        };
    };
    let frozen = p >= threshold;
    if frozen
        && let Core::Unit(unit) = profile.core_unit(units.iter().map(String::as_str), &mut fragment)
    {
        Path::CoreUnit { unit, p }
    } else {
        Path::Model { p, frozen }
    }
}

/// The path under `mode`: in [`Mode::Advisory`] a model verdict that would freeze is reported
/// instead ([`Path::Advisory`]). Every other path is unchanged.
pub fn advise(path: Path, mode: Mode) -> Path {
    match path {
        Path::Model { p, frozen: true } if mode == Mode::Advisory => Path::Advisory { p },
        other => other,
    }
}

fn resolve_units(
    candidate: &Candidate,
    mut unit_of: impl FnMut(u32, Option<&str>) -> Option<String>,
) -> (&str, &str, Vec<String>) {
    if let Some(ev) = candidate.window.events.last() {
        let p = &ev.proc;
        // The recorded unit is top-slice-qualified; the bare `system.slice/` name is what the
        // name-based core/expected check matches, so a non-`system.slice` unit grants no trust.
        let units = std::iter::once((
            p.pid,
            p.system_unit
                .as_deref()
                .and_then(nyren_common::system_unit_name),
        ))
        .chain(p.ancestry.iter().map(|(pid, _)| (*pid, None)))
        .filter_map(|(pid, hint)| unit_of(pid, hint))
        .collect();
        (p.name(), p.comm.as_str(), units)
    } else {
        let units = unit_of(
            candidate.target.pid,
            candidate
                .target
                .system_unit
                .as_deref()
                .and_then(nyren_common::system_unit_name),
        )
        .into_iter()
        .collect();
        (
            candidate.target.comm.as_str(),
            candidate.target.comm.as_str(),
            units,
        )
    }
}

/// The event in a few words, for a candidate's signal.
pub fn describe_event(ev: &Event) -> String {
    match &ev.kind {
        EventKind::Exec { filename, .. } => format!("exec {filename}"),
        EventKind::Open { path, write } => {
            format!("{} {path}", if *write { "write" } else { "read" })
        }
        EventKind::Exit => "exit".into(),
        EventKind::Connect { .. } => "connect".into(),
        EventKind::Ptrace { .. } => "ptrace".into(),
        EventKind::ModuleLoad { .. } => "init_module".into(),
        EventKind::Bpf { .. } => "bpf".into(),
        EventKind::SetUid { .. } => "setuid".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Lane, ProcInfo};
    use crate::profile::Expect;

    fn sample_candidate(
        rule: &str,
        decision: Decision,
        score: f64,
        unit: Option<&str>,
    ) -> Candidate {
        let proc = ProcInfo {
            pid: 42,
            ppid: 10,
            comm: "sh".into(),
            exe: "/bin/sh".into(),
            uid: 0,
            cmdline: "sh -c id".into(),
            ancestry: vec![(10, "ascii-agent".into()), (1, "systemd".into())],
            unit: unit.map(str::to_owned),
            system_unit: None,
            start: None,
        };
        let ev = Event {
            ts: 1_000,
            proc: proc.clone(),
            kind: EventKind::Exec {
                filename: "/tmp/x".into(),
                argv: vec!["/tmp/x".into()],
            },
        };
        Candidate {
            decision,
            kind: Kind::SuspiciousExec,
            lane: Lane::Process,
            score,
            rule: rule.into(),
            also: Vec::new(),
            signal: "sh exec /tmp/x".into(),
            reason: "test".into(),
            target: Target {
                pid: proc.pid,
                comm: proc.comm,
                unit: proc.unit,
                system_unit: proc.system_unit.clone(),
                start: None,
            },
            window: Window {
                root: unit.map_or_else(|| "pid:10".into(), |u| format!("unit:{u}")),
                events: vec![ev],
            },
        }
    }

    fn boat_like() -> Profile {
        Profile {
            name: "boat".into(),
            about: String::new(),
            expect: vec![Expect {
                unit: "ascii-*".into(),
                processes: Vec::new(),
                note: String::new(),
            }],
            rules: vec![Rule {
                name: "no_exec_from_tmp".into(),
                event: Some("exec".into()),
                path_prefix: vec!["/tmp/".into()],
                parent: Vec::new(),
                unit: None,
                kind: "suspicious_exec".into(),
                action: "freeze".into(),
                thawable: false,
                validate: true,
            }],
            core_units: Vec::new(),
            expect_core: true,
            licence_gate: true,
            incident_hook: None,
            evidence: Default::default(),
            decision_mode: None,
            ..Profile::strict()
        }
    }

    /// model-only: the owner's freeze rule goes to the model; the host guards still freeze.
    #[test]
    fn model_only_sends_rules_to_the_model_and_keeps_host_guards() {
        let profile = boat_like();
        let r = &profile.rules[0];
        let c = sample_candidate(&r.name, Decision::Signature, 1.0, Some("cron.service"));
        let run = |mode, verdict| {
            decide(
                &c,
                Some(r),
                true,
                &profile,
                recorded_unit,
                |_: &str| None,
                0.9,
                verdict,
                mode,
            )
        };
        assert_eq!(run(Mode::RulesThenModel, None), Path::Rule);
        assert_eq!(run(Mode::ModelOnly, None), Path::Unjudged { score: 1.0 });
        assert_eq!(
            run(Mode::ModelOnly, Some(0.95)),
            Path::Model {
                p: 0.95,
                frozen: true
            }
        );
        assert_eq!(
            run(Mode::ModelOnly, Some(0.2)),
            Path::Model {
                p: 0.2,
                frozen: false
            }
        );
        assert!(Mode::ModelOnly.uses_model() && !Mode::ModelOnly.rules_freeze());
        for rule in HOST_GUARDS {
            let g = sample_candidate(rule, Decision::Signature, 1.0, None);
            let path = decide(
                &g,
                None,
                true,
                &profile,
                recorded_unit,
                packaged_fragment,
                0.9,
                Some(0.01),
                Mode::ModelOnly,
            );
            assert_eq!(path, Path::Guard, "{rule}");
        }
    }

    /// Only a recorded system sshd.service earns the offline expected-service exemption.
    #[test]
    fn expected_follows_the_system_unit_not_the_label() {
        let profile = Profile {
            rules: Vec::new(),
            expect: Vec::new(),
            core_units: Vec::new(),
            expect_core: true,
            ..Profile::strict()
        };
        let mut c = sample_candidate("x", Decision::Signature, 0.2, Some("sshd.service"));
        let p = decide(
            &c,
            None,
            false,
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.2),
            Mode::RulesThenModel,
        );
        assert!(!matches!(p, Path::Expected { .. }), "{p:?}");
        c.window.events[0].proc.system_unit = Some("system.slice/sshd.service".into());
        let p = decide(
            &c,
            None,
            false,
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.2),
            Mode::RulesThenModel,
        );
        assert_eq!(
            p,
            Path::Expected {
                unit: "sshd.service".into()
            }
        );
    }

    #[test]
    fn mode_names() {
        for m in Mode::ALL {
            assert_eq!(m.as_str().parse::<Mode>(), Ok(m));
            let toml = format!("name = \"x\"\ndecision_mode = \"{}\"", m.as_str());
            assert_eq!(Profile::from_toml(&toml).unwrap().decision_mode, Some(m));
        }
        assert!("model-freezes".parse::<Mode>().is_err());
        assert!(!Mode::RulesOnly.uses_model());
    }

    #[test]
    fn guard_freezes_and_ignores_expectation() {
        let profile = boat_like();
        let mut c = sample_candidate(
            "preload_write",
            Decision::Signature,
            0.95,
            Some("ascii-agent.service"),
        );
        // Make it genuinely expected (recorded system unit), so this proves the guard is checked
        // before expectation, not that the candidate simply fails to qualify.
        c.window.events[0].proc.system_unit = Some("system.slice/ascii-agent.service".into());
        let p = decide(
            &c,
            None,
            is_base_guard(&c),
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.01),
            Mode::RulesThenModel,
        );
        assert_eq!(p, Path::Guard);
        assert!(p.freezes());
    }

    #[test]
    fn guard_candidates_score_one() {
        let c = sample_candidate("preload_write", Decision::Signature, 0.95, None);
        let ev = c.window.events[0].clone();
        let pick = |found, shell| {
            candidate(found, None, shell, &ev.proc, ev.kind.lane(), "x", || {
                c.window.clone()
            })
        };
        let (g, guard) = pick(Some(c.clone()), None).unwrap();
        assert!(guard && g.score == 1.0);
        let (s, guard) = pick(None, Some("why".into())).unwrap();
        assert!(guard);
        assert_eq!(
            (s.rule.as_str(), s.kind, s.score),
            (REVERSE_SHELL, Kind::ReverseShell, 1.0)
        );
        assert!(pick(None, None).is_none());
    }

    #[test]
    fn core_unit_expected_only_with_a_packaged_unit_file() {
        let strict = Profile::strict();
        let mut c = sample_candidate(
            "service_spawned_shell",
            Decision::Ambiguous,
            0.6,
            Some("cron.service"),
        );
        c.window.events[0].proc.system_unit = Some("system.slice/cron.service".into());
        let etc = |u: &str| Some(format!("/etc/systemd/system/{u}"));
        let run = |fragment: &dyn Fn(&str) -> Option<String>| {
            decide(
                &c,
                None,
                false,
                &strict,
                recorded_unit,
                fragment,
                0.9,
                Some(0.99),
                Mode::RulesThenModel,
            )
        };
        assert_eq!(
            run(&packaged_fragment),
            Path::Expected {
                unit: "cron.service".into()
            }
        );
        assert_eq!(
            run(&etc),
            Path::Model {
                p: 0.99,
                frozen: true
            }
        );
    }

    #[test]
    fn container_runtime_daemons_are_not_frozen_on_a_model_verdict() {
        let strict = Profile::strict();
        let run = |unit: &str| {
            let mut c = sample_candidate(
                "service_spawned_shell",
                Decision::Ambiguous,
                0.6,
                Some(unit),
            );
            c.window.events[0].proc.system_unit = Some(format!("system.slice/{unit}"));
            decide(
                &c,
                None,
                false,
                &strict,
                recorded_unit,
                packaged_fragment,
                0.9,
                Some(0.99),
                Mode::RulesThenModel,
            )
        };
        // runc and the shims run in containerd.service while a container starts.
        for unit in ["containerd.service", "docker.service"] {
            assert_eq!(run(unit), Path::Expected { unit: unit.into() });
        }
        // The container itself is its own scope: judged and frozen as any other.
        assert_eq!(
            run("docker-7e00bca97ebe.scope"),
            Path::Model {
                p: 0.99,
                frozen: true
            }
        );
    }

    #[test]
    fn expected_suppresses_non_guard() {
        let profile = boat_like();
        let mut c = sample_candidate(
            "service_spawned_shell",
            Decision::Ambiguous,
            0.6,
            Some("ascii-cmd.scope"),
        );
        c.window.events[0].proc.system_unit = Some("system.slice/ascii-cmd.scope".into());
        let p = decide(
            &c,
            None,
            false,
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.99),
            Mode::RulesThenModel,
        );
        assert_eq!(
            p,
            Path::Expected {
                unit: "ascii-*".into()
            }
        );
        assert!(!p.freezes());
        assert!(!p.reports());
    }

    #[test]
    fn ancestor_unit_resolver_suppresses_non_guard() {
        let profile = boat_like();
        let c = sample_candidate("service_spawned_shell", Decision::Ambiguous, 0.6, None);
        let p = decide(
            &c,
            None,
            false,
            &profile,
            |pid, hint| {
                hint.map(str::to_owned)
                    .or_else(|| (pid == 10).then(|| "ascii-agent.service".into()))
            },
            packaged_fragment,
            0.9,
            Some(0.99),
            Mode::RulesThenModel,
        );
        assert_eq!(
            p,
            Path::Expected {
                unit: "ascii-*".into()
            }
        );
    }

    #[test]
    fn model_freezes_iff_at_or_above_threshold() {
        let profile = Profile::strict();
        let c = sample_candidate(
            "ssh_key_read",
            Decision::Ambiguous,
            0.55,
            Some("session-1.scope"),
        );
        let below = decide(
            &c,
            None,
            false,
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.89),
            Mode::RulesThenModel,
        );
        assert_eq!(
            below,
            Path::Model {
                p: 0.89,
                frozen: false
            }
        );
        assert!(!below.freezes());

        let at = decide(
            &c,
            None,
            false,
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.9),
            Mode::RulesThenModel,
        );
        assert_eq!(
            at,
            Path::Model {
                p: 0.9,
                frozen: true
            }
        );
        assert!(at.freezes());
    }

    #[test]
    fn customer_freeze_rule_wins_over_expectation_and_model() {
        let profile = boat_like();
        let r = &profile.rules[0];
        let mut c = sample_candidate(
            &r.name,
            Decision::Signature,
            1.0,
            Some("ascii-agent.service"),
        );
        // Genuinely expected (recorded system unit) so this proves the freeze rule wins over
        // expectation, not that the candidate merely fails to qualify for it.
        c.window.events[0].proc.system_unit = Some("system.slice/ascii-agent.service".into());
        let p = decide(
            &c,
            Some(r),
            r.freezes(),
            &profile,
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.01),
            Mode::RulesThenModel,
        );
        assert_eq!(p, Path::Rule);
        assert!(p.freezes());
    }

    #[test]
    fn without_a_verdict_a_candidate_is_unjudged() {
        let profile = Profile::strict();
        for score in [0.45, 0.95] {
            let c = sample_candidate(
                "ssh_key_read",
                Decision::Ambiguous,
                score,
                Some("session-1.scope"),
            );
            let p = decide(
                &c,
                None,
                false,
                &profile,
                recorded_unit,
                packaged_fragment,
                0.9,
                None,
                Mode::RulesThenModel,
            );
            assert_eq!(p, Path::Unjudged { score });
            assert!(!p.freezes() && !p.reports());
        }
    }

    #[test]
    fn model_freezes_by_default_and_advises_in_advisory_mode() {
        let frozen = Path::Model {
            p: 0.95,
            frozen: true,
        };
        assert_eq!(Mode::default(), Mode::RulesThenModel);
        assert_eq!(advise(frozen.clone(), Mode::RulesThenModel), frozen);
        let advised = advise(frozen.clone(), Mode::Advisory);
        assert_eq!(advised, Path::Advisory { p: 0.95 });
        assert!(!advised.freezes() && advised.reports() && advised.reported_only());
        assert_eq!(advised.label(), "model_advisory");
        for p in [
            Path::Guard,
            Path::Rule,
            Path::Model {
                p: 0.2,
                frozen: false,
            },
            Path::Unjudged { score: 0.8 },
            Path::CoreUnit {
                unit: "cron.service".into(),
                p: 0.95,
            },
        ] {
            assert_eq!(advise(p.clone(), Mode::Advisory), p, "unchanged");
        }
    }

    /// An operator script installing a unit under /etc/systemd/system from inside its own
    /// service, judged 0.96: frozen by default, reported only in advisory mode.
    #[test]
    fn unit_install_judged_malicious_per_mode() {
        let mut c = sample_candidate(
            "persistence_write",
            Decision::Ambiguous,
            0.6,
            Some("ops-deploy.service"),
        );
        if let Some(ev) = c.window.events.last_mut() {
            ev.kind = EventKind::Open {
                path: "/etc/systemd/system/app-worker.service".into(),
                write: true,
            };
        }
        let path = decide(
            &c,
            None,
            false,
            &Profile::strict(),
            recorded_unit,
            packaged_fragment,
            0.9,
            Some(0.96),
            Mode::RulesThenModel,
        );
        assert_eq!(
            path,
            Path::Model {
                p: 0.96,
                frozen: true
            }
        );
        let advised = advise(path.clone(), Mode::Advisory);
        assert_eq!(advised, Path::Advisory { p: 0.96 });
        assert!(advised.reported_only());
        assert_eq!(
            advise(path, Mode::RulesThenModel),
            Path::Model {
                p: 0.96,
                frozen: true
            }
        );
    }

    #[test]
    fn model_threshold_is_per_model() {
        assert_eq!(model_threshold("nyren-1-Q4_K_M.gguf"), 0.967);
        assert_eq!(
            model_threshold("granite-4.0-350m-Q4_K_M.gguf"),
            DEFAULT_MODEL_THRESHOLD
        );
        assert_eq!(model_threshold("model.gguf"), DEFAULT_MODEL_THRESHOLD);
    }

    #[test]
    fn verdict_prompt_memory_is_optional() {
        let c = sample_candidate("r", Decision::Ambiguous, 0.5, None);
        assert_eq!(
            verdict_prompt_with("host", &c, None),
            verdict_prompt("host", &c)
        );
        let with = verdict_prompt_with("host", &c, Some("MEMORY"));
        assert!(with.starts_with("host\n\nMEMORY\n\n"));
        assert_eq!(
            with.replacen("MEMORY\n\n", "", 1),
            verdict_prompt("host", &c)
        );
    }
}
