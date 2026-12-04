//! The licence gate: turns the control plane's licence answers into `valid`, `grace` or
//! `unlicensed`. Only a confirmed invalid answer, after the local grace, makes the daemon
//! passive; no answer, an outage or the control plane's own grace keeps full protection.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nyren_proto::{Licence, LicenceState};
use serde::{Deserialize, Serialize};

/// Consecutive invalid answers (`valid: false, grace: false`) before going passive.
pub const CONFIRM_CHECKS: u32 = 3;
/// Invalid answers closer together than this count once.
pub const CONFIRM_SPACING: Duration = Duration::from_secs(3600);
/// Protection stays on this long after the last valid answer, or after the first start of
/// a VM that never had one.
pub const LOCAL_GRACE: Duration = Duration::from_secs(72 * 3600);
/// How often the control plane is asked.
pub const CHECK_EVERY: Duration = Duration::from_secs(3600);
pub const STATE_PATH: &str = "/var/lib/nyren/licence.state";
/// Tests only: `<spacing secs>,<grace secs>,<check every secs>` replaces the durations above.
pub const TEST_TIMING_ENV: &str = "NYREN_LICENCE_TEST_TIMING";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    pub checks: u32,
    pub spacing: Duration,
    pub grace: Duration,
    pub every: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            checks: CONFIRM_CHECKS,
            spacing: CONFIRM_SPACING,
            grace: LOCAL_GRACE,
            every: CHECK_EVERY,
        }
    }
}

impl Timing {
    /// The shipped timing, or the test override from [`TEST_TIMING_ENV`].
    pub fn from_env() -> Self {
        let Ok(v) = std::env::var(TEST_TIMING_ENV) else {
            return Timing::default();
        };
        let mut it = v.split(',').map(|s| s.trim().parse::<u64>());
        match (it.next(), it.next(), it.next()) {
            (Some(Ok(spacing)), Some(Ok(grace)), Some(Ok(every))) => Timing {
                spacing: Duration::from_secs(spacing),
                grace: Duration::from_secs(grace),
                every: Duration::from_secs(every),
                ..Timing::default()
            },
            _ => Timing::default(),
        }
    }
}

/// What is kept on disk; no key in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Cached {
    state: LicenceState,
    /// Unix seconds: when `state` began.
    since: u64,
    /// Unix seconds: the first start of the gate on this host.
    first_seen: u64,
    last_valid: Option<u64>,
    invalid_checks: u32,
    last_invalid: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transition {
    pub from: LicenceState,
    pub to: LicenceState,
    pub reason: String,
    /// Unix seconds.
    pub since: u64,
}

pub struct Gate {
    timing: Timing,
    path: Option<PathBuf>,
    c: Cached,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Gate {
    /// The cached state from `path`, or `grace` for a host that never had an answer.
    pub fn load(path: Option<&Path>, timing: Timing, now: u64) -> Self {
        let cached = path
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Cached>(&b).ok());
        let fresh = cached.is_none();
        let gate = Gate {
            timing,
            path: path.map(Path::to_owned),
            c: cached.unwrap_or(Cached {
                state: LicenceState::Grace,
                since: now,
                first_seen: now,
                last_valid: None,
                invalid_checks: 0,
                last_invalid: None,
            }),
        };
        if fresh {
            gate.save();
        }
        gate
    }

    pub fn state(&self) -> LicenceState {
        self.c.state
    }

    /// No detection, no freezing, self-protection released.
    pub fn passive(&self) -> bool {
        self.c.state == LicenceState::Unlicensed
    }

    /// Feeds one answer from the control plane; returns the transition if the state changed.
    pub fn answer(&mut self, l: &Licence, now: u64) -> Option<Transition> {
        let c = &mut self.c;
        let (to, reason) = if l.valid || l.grace {
            c.invalid_checks = 0;
            c.last_invalid = None;
            if l.valid {
                c.last_valid = Some(now);
                (LicenceState::Valid, l.detail.clone())
            } else {
                (
                    LicenceState::Grace,
                    format!("control plane grace: {}", l.detail),
                )
            }
        } else {
            if c.last_invalid
                .is_none_or(|t| now >= t + self.timing.spacing.as_secs())
            {
                c.invalid_checks += 1;
                c.last_invalid = Some(now);
            }
            let anchor = c.last_valid.unwrap_or(c.first_seen);
            let confirmed = c.invalid_checks >= self.timing.checks
                && now >= anchor + self.timing.grace.as_secs();
            if confirmed || c.state == LicenceState::Unlicensed {
                (
                    LicenceState::Unlicensed,
                    format!(
                        "licence invalid on {} checks: {}",
                        c.invalid_checks, l.detail
                    ),
                )
            } else {
                (
                    LicenceState::Grace,
                    format!(
                        "licence invalid ({} of {} checks), still protected: {}",
                        c.invalid_checks, self.timing.checks, l.detail
                    ),
                )
            }
        };
        let from = c.state;
        let changed = from != to;
        if changed {
            c.state = to;
            c.since = now;
        }
        self.save();
        changed.then_some(Transition {
            from,
            to,
            reason,
            since: now,
        })
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("tmp");
        let body = serde_json::to_vec(&self.c).expect("serializable");
        if let Err(e) = std::fs::write(&tmp, body).and_then(|_| std::fs::rename(&tmp, path)) {
            eprintln!("nyrend: licence state not saved to {}: {e}", path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: u64 = 3600;

    fn answer(valid: bool, grace: bool) -> Licence {
        Licence {
            v: nyren_proto::V1,
            vm_id: "vm".into(),
            valid,
            grace,
            detail: "test".into(),
        }
    }

    fn invalid() -> Licence {
        answer(false, false)
    }

    /// A gate whose local grace has run out at `t0`.
    fn expired_gate() -> (Gate, u64) {
        let g = Gate::load(None, Timing::default(), 0);
        (g, LOCAL_GRACE.as_secs())
    }

    #[test]
    fn new_vm_starts_in_grace() {
        let g = Gate::load(None, Timing::default(), 100);
        assert_eq!(g.state(), LicenceState::Grace);
        assert!(!g.passive());
    }

    #[test]
    fn single_invalid_answer_does_not_disable() {
        let (mut g, t) = expired_gate();
        g.answer(&invalid(), t);
        assert_eq!(g.state(), LicenceState::Grace);
        assert!(!g.passive());
    }

    #[test]
    fn invalid_answers_closer_than_spacing_count_once() {
        let (mut g, t) = expired_gate();
        for i in 0..10 {
            g.answer(&invalid(), t + i * 60);
        }
        assert!(!g.passive());
    }

    #[test]
    fn confirmed_invalid_disables() {
        let (mut g, t) = expired_gate();
        assert_eq!(g.answer(&invalid(), t), None);
        assert_eq!(g.answer(&invalid(), t + H), None);
        let tr = g.answer(&invalid(), t + 2 * H).expect("transition");
        assert_eq!(
            (tr.from, tr.to),
            (LicenceState::Grace, LicenceState::Unlicensed)
        );
        assert_eq!(tr.since, t + 2 * H);
        assert!(g.passive());
    }

    #[test]
    fn confirmed_invalid_waits_for_local_grace() {
        let mut g = Gate::load(None, Timing::default(), 0);
        g.answer(&answer(true, false), 0);
        for i in 1..=5 {
            g.answer(&invalid(), i * H);
        }
        assert!(!g.passive(), "inside 72 h of the last valid answer");
        g.answer(&invalid(), LOCAL_GRACE.as_secs() + 1);
        assert!(g.passive());
    }

    #[test]
    fn outage_keeps_protection() {
        // No answers at all, however long: the state never leaves grace.
        let g = Gate::load(None, Timing::default(), 0);
        assert_eq!(g.state(), LicenceState::Grace);
        let mut g = Gate::load(None, Timing::default(), 0);
        g.answer(&answer(true, false), 10);
        assert_eq!(g.state(), LicenceState::Valid);
    }

    #[test]
    fn control_plane_grace_keeps_protection() {
        let (mut g, t) = expired_gate();
        for i in 0..10 {
            g.answer(&answer(false, true), t + i * H);
        }
        assert_eq!(g.state(), LicenceState::Grace);
    }

    #[test]
    fn grace_resets_the_invalid_count() {
        let (mut g, t) = expired_gate();
        g.answer(&invalid(), t);
        g.answer(&invalid(), t + H);
        g.answer(&answer(false, true), t + 2 * H);
        g.answer(&invalid(), t + 3 * H);
        assert!(!g.passive());
    }

    #[test]
    fn recovers_on_valid() {
        let (mut g, t) = expired_gate();
        for i in 0..3 {
            g.answer(&invalid(), t + i * H);
        }
        assert!(g.passive());
        let tr = g
            .answer(&answer(true, false), t + 3 * H)
            .expect("transition");
        assert_eq!(
            (tr.from, tr.to),
            (LicenceState::Unlicensed, LicenceState::Valid)
        );
        assert!(!g.passive());
    }

    #[test]
    fn restart_keeps_the_cached_state() {
        let dir = std::env::temp_dir().join(format!("nyren-licence-{}", std::process::id()));
        let path = dir.join("licence.state");
        let _ = std::fs::remove_file(&path);
        let mut g = Gate::load(Some(&path), Timing::default(), 0);
        let t = LOCAL_GRACE.as_secs();
        for i in 0..3 {
            g.answer(&invalid(), t + i * H);
        }
        assert!(g.passive());
        let g = Gate::load(Some(&path), Timing::default(), t + 10 * H);
        assert!(g.passive(), "unlicensed survives a restart");

        let _ = std::fs::remove_file(&path);
        let mut g = Gate::load(Some(&path), Timing::default(), 0);
        g.answer(&answer(true, false), 5);
        let g = Gate::load(Some(&path), Timing::default(), 50 * H);
        assert_eq!(g.state(), LicenceState::Valid);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_keeps_the_first_seen_time() {
        let dir = std::env::temp_dir().join(format!("nyren-licence-fs-{}", std::process::id()));
        let path = dir.join("licence.state");
        let _ = std::fs::remove_file(&path);
        Gate::load(Some(&path), Timing::default(), 0);
        // A restart much later must not restart the new-VM grace.
        let mut g = Gate::load(Some(&path), Timing::default(), LOCAL_GRACE.as_secs());
        let t = LOCAL_GRACE.as_secs();
        for i in 0..3 {
            g.answer(&invalid(), t + i * H);
        }
        assert!(g.passive());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
