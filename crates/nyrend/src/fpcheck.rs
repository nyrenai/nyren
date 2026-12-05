//! The false-positive check after a model-path or host owner rule freeze: ask the control
//! plane's large model, thaw locally when it approves and every local guard passes. Runs as its
//! own task, retried within a budget: the freeze and the judge thread never wait on it. Any
//! failure leaves the target frozen.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use nyren_detect::fpcheck::{self, Answer, Extra, Incident, PriorCheck, Rearm, Recheck};
use nyren_detect::profile::Rule;
use nyren_detect::{Candidate, Profile};
use nyren_evidence::Registry;
use nyren_proto::{Contained, EventBody, FpCheckOutcome, Query};
use nyren_uplink::FpRetry;
use serde_json::json;

use super::{Out, describe, mono_ns, rfc3339};

pub(super) struct FpCfg {
    pub profile: Profile,
    pub min_confidence: f64,
    pub settings: fpcheck::Settings,
    pub rearm: Mutex<Rearm>,
    /// Checks per target key this run, for the context's `recent`.
    pub checks: Mutex<std::collections::HashMap<String, u32>>,
}

impl FpCfg {
    pub fn new(profile: &Profile) -> Self {
        FpCfg {
            min_confidence: profile
                .fp_check_min_confidence
                .unwrap_or(fpcheck::MIN_CONFIDENCE),
            settings: profile.fp_check.clone(),
            profile: profile.clone(),
            rearm: Mutex::new(Rearm::default()),
            checks: Mutex::new(Default::default()),
        }
    }
}

/// What the model path knew when it froze.
pub(super) struct Frozen {
    /// `model` or `rule`.
    pub path: &'static str,
    /// The host owner's rule that froze it (path `rule`).
    pub rule: Option<Rule>,
    pub inc: String,
    pub c: Candidate,
    pub model: String,
    pub score: f64,
    pub threshold: f64,
    pub prior: f64,
    pub thawable: Option<bool>,
    /// Monotonic ns of the confirmed freeze.
    pub frozen_ns: u64,
    /// The exact thing the rule matched ([`fpcheck::fingerprint`]), path `rule`.
    pub fingerprint: Option<String>,
}

fn processes(c: &Candidate) -> Vec<serde_json::Value> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for e in c.window.events.iter().rev() {
        let p = &e.proc;
        if seen.insert(p.pid) {
            out.push(json!({
                "pid": p.pid,
                "ppid": p.ppid,
                "comm": p.comm,
                "exe": p.exe,
                "uid": p.uid,
                "unit": p.unit,
                "cmdline": p.cmdline,
                "ancestry": p.ancestry,
            }));
        }
    }
    out
}

/// Queues the check if this freeze is eligible and returns at once; the answer is awaited
/// on its own task. Call right after the incident's `anomaly_detected` and before its
/// `contained`: the control plane relies on that order.
pub(super) fn start(out: &Arc<Out>, rt: &tokio::runtime::Handle, f: Frozen) {
    let (Some(cfg), Some(uplink)) = (out.fp.as_ref(), out.uplink.as_ref()) else {
        return;
    };
    let prior = match skipped(cfg, &f) {
        Ok(prior) => prior,
        Err(why) => {
            eprintln!("nyrend: {} fp_check not sent: {why}", f.inc);
            // Validation turned off for rules, or for this rule: exactly as without the check.
            if why != "rules_off" && why != "rule_validate_false" {
                let outcome = FpCheckOutcome {
                    verdict: "unclear".into(),
                    confidence: None,
                    model: String::new(),
                    thawed: false,
                    blocked: Some(why),
                    freeze_to_answer_ms: None,
                    answer_to_thaw_ms: None,
                    freeze_to_thaw_ms: None,
                    attempts: Some(0),
                    prior: None,
                };
                report(out, &f, outcome, None);
            }
            return;
        }
    };
    let key = Rearm::key(&f.c);
    let t = Instant::now();
    let (mut extra, stored) = gather(&out.evidence, &f);
    let indicators = indicators(&f, &stored, &cfg.profile);
    let checks = {
        let mut m = cfg.checks.lock().unwrap();
        let n = m.entry(key.clone()).or_default();
        *n += 1;
        *n - 1
    };
    extra.recent["fp_checks_this_target"] = json!(checks);
    let inc = Incident {
        path: f.path,
        rule: f.rule.as_ref(),
        min_confidence: min_confidence(cfg, &f),
        candidate: &f.c,
        model: &f.model,
        score: f.score,
        threshold: f.threshold,
        prior: f.prior,
    };
    let mut context = fpcheck::context(&inc, &cfg.profile, extra, &indicators, &rfc3339);
    if !prior.is_empty() {
        context["prior_checks"] = json!(prior);
    }
    let prior = (!prior.is_empty()).then_some(prior.len() as u32);
    eprintln!(
        "nyrend: {} fp_check context built in {} ms",
        f.inc,
        t.elapsed().as_millis()
    );
    let pending = match cfg.settings.via {
        fpcheck::Via::ControlPlane => uplink.fp_request(&f.inc, context),
        fpcheck::Via::Gateway => uplink.fp_request_gateway(&cfg.settings.gateway, &f.inc, context),
    };
    let out = out.clone();
    rt.spawn(async move { run(out, f, key, prior, pending).await });
}

/// Why this freeze gets no check, or the earlier answers for its target to send one with
/// (empty for a first check). A rule freeze is counted here, as is a further check.
fn skipped(cfg: &FpCfg, f: &Frozen) -> Result<Vec<PriorCheck>, String> {
    if let Some(why) = fpcheck::ineligible(f.path, f.thawable, &f.c, f.rule.as_ref(), &cfg.settings)
    {
        return Err(why);
    }
    let now = Instant::now();
    let mut rearm = cfg.rearm.lock().unwrap();
    if let Some(r) = &f.rule
        && rearm.froze(&Rearm::rule_key(&r.name, &f.c), now) > cfg.settings.rule_max_freezes
    {
        return Err("rule_refrozen".into());
    }
    match rearm.recheck(&Rearm::key(&f.c), now, cfg.settings.refreeze_checks) {
        Recheck::First => Ok(Vec::new()),
        Recheck::Further(prior) => Ok(prior),
        Recheck::Spent => Err("refrozen".into()),
    }
}

/// The check's answer, remembered for the target: a thaw starts or extends its memory, a
/// judgement that it is bad clears it.
pub(super) fn remember(
    cfg: &FpCfg,
    f: &Frozen,
    key: &str,
    outcome: &FpCheckOutcome,
    reasons: Option<&str>,
) {
    let now = Instant::now();
    let mut rearm = cfg.rearm.lock().unwrap();
    if fpcheck::judged_bad(&outcome.verdict, outcome.blocked.as_deref()) {
        rearm.clear(key);
        return;
    }
    let check = PriorCheck {
        at: now,
        at_wall: super::now(),
        path: f.path.into(),
        rule: f.rule.as_ref().map(|r| r.name.clone()),
        verdict: outcome.verdict.clone(),
        confidence: outcome.confidence,
        reasons: reasons.unwrap_or_default().into(),
        frozen: f.c.signal.clone(),
        thawed: outcome.thawed,
    };
    rearm.answered(key, check, cfg.settings.refreeze_checks);
    if outcome.thawed
        && cfg.settings.rule_recurrence == fpcheck::Mode::On
        && let Some(fp) = &f.fingerprint
    {
        rearm.exempt(fp.clone(), key, now);
    }
}

fn min_confidence(cfg: &FpCfg, f: &Frozen) -> f64 {
    if f.rule.is_some() {
        cfg.settings.rule_min_confidence
    } else {
        cfg.min_confidence
    }
}

/// Window and stored events together: the hard indicators so far.
fn indicators(f: &Frozen, stored: &[nyren_detect::Event], profile: &Profile) -> Vec<String> {
    let all: Vec<_> = f.c.window.events.iter().chain(stored).cloned().collect();
    fpcheck::hard_indicators(&all, profile, std::process::id())
}

/// The incident's stored events (as `trace_query` gives them), up to this many.
const HISTORY: usize = 400;
const UNIT_BYTES: u32 = 8 * 1024;
const FILE_BYTES: u32 = 4 * 1024;
const FILES: usize = 8;

fn ask(reg: &Registry, inc: &str, q: Query) -> Option<serde_json::Value> {
    let a = reg.query(inc, &q);
    if a.ok { a.result } else { None }
}

fn stored_events(reg: &Registry, inc: &str) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut cursor = None;
    while out.len() < HISTORY {
        let q = Query::TraceQuery {
            pid: None,
            kind: None,
            since: None,
            until: None,
            path_prefix: None,
            cursor,
            limit: Some(200),
        };
        let Some(a) = ask(reg, inc, q) else { break };
        out.extend(a["events"].as_array().cloned().unwrap_or_default());
        match a["next_cursor"].as_u64() {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    out.truncate(HISTORY);
    out
}

/// The context beyond the window, through the evidence registry's deny-list, redaction and
/// budgets. With `[evidence] access = "off"` only the window's own process metadata.
fn gather(reg: &Registry, f: &Frozen) -> (Extra, Vec<nyren_detect::Event>) {
    if !reg.enabled() {
        let extra = Extra {
            processes: processes(&f.c),
            recent: json!({}),
            evidence_access: "off".into(),
            ..Extra::default()
        };
        return (extra, Vec::new());
    }
    let history = stored_events(reg, &f.inc);
    let stored = fpcheck::trace_events(&json!({ "events": history }));
    let mut pids: Vec<u32> = vec![f.c.target.pid];
    for e in f.c.window.events.iter().rev() {
        for p in std::iter::once(e.proc.pid).chain(e.proc.ancestry.iter().map(|(p, _)| *p)) {
            if p > 1 && !pids.contains(&p) {
                pids.push(p);
            }
        }
    }
    pids.truncate(8);
    let processes = pids
        .iter()
        .filter_map(|p| {
            let mut v = ask(reg, &f.inc, Query::ProcInfo { pid: Some(*p) })?;
            if let Some(m) = v.as_object_mut() {
                m.remove("maps");
            }
            Some(v)
        })
        .collect();
    // The host unit file is meaningful only for a genuine system unit; use the trust unit, not the
    // display label, so a user/container unit named like a host service cannot pull the host's
    // unit file in and bias the FP check.
    let unit_file =
        f.c.target
            .system_unit
            .as_deref()
            .and_then(nyren_common::system_unit_name)
            .and_then(super::fragment)
            .and_then(|path| {
                let a = ask(
                    reg,
                    &f.inc,
                    Query::FsRead {
                        path,
                        offset: None,
                        len: Some(UNIT_BYTES),
                    },
                )?;
                a["data"].as_str().map(str::to_owned)
            });
    let mut paths: Vec<String> = Vec::new();
    for e in f.c.window.events.iter().chain(&stored) {
        let p = match &e.kind {
            nyren_detect::EventKind::Open { path, write: true } => path,
            nyren_detect::EventKind::Exec { filename, .. } => filename,
            _ => continue,
        };
        if !paths.contains(p) {
            paths.push(p.clone());
        }
    }
    let files = paths
        .into_iter()
        .take(FILES)
        .filter_map(|path| {
            let mut a = ask(
                reg,
                &f.inc,
                Query::FsRead {
                    path: path.clone(),
                    offset: None,
                    len: Some(FILE_BYTES),
                },
            )?;
            a["path"] = json!(path);
            Some(a)
        })
        .collect();
    let unit = f.c.target.unit.as_deref();
    let same_unit_before = unit.map_or(0, |u| {
        stored
            .iter()
            .filter(|e| e.proc.unit.as_deref() == Some(u))
            .count()
    });
    let extra = Extra {
        history,
        processes,
        unit_file,
        files,
        recent: json!({ "stored_events_of_unit": same_unit_before }),
        evidence_access: "incident".into(),
    };
    (extra, stored)
}

async fn run(
    out: Arc<Out>,
    f: Frozen,
    key: String,
    prior: Option<u32>,
    pending: nyren_uplink::FpPending,
) {
    let (Some(cfg), Some(uplink)) = (out.fp.as_ref(), out.uplink.as_ref()) else {
        return;
    };
    let ms = |a: u64, b: u64| b.saturating_sub(a) / 1_000_000;
    let retry = FpRetry {
        attempts: cfg.settings.attempts,
        budget: cfg.settings.budget,
        timeout: cfg.settings.timeout,
        ..FpRetry::default()
    };
    let (res, attempts) = pending.wait(retry).await;
    let answered = mono_ns();
    let mut outcome = FpCheckOutcome {
        verdict: "unclear".into(),
        confidence: None,
        model: String::new(),
        thawed: false,
        blocked: None,
        freeze_to_answer_ms: Some(ms(f.frozen_ns, answered)),
        answer_to_thaw_ms: None,
        freeze_to_thaw_ms: None,
        attempts: Some(attempts),
        prior,
    };
    let mut reason = None;
    let verdict = match res {
        Ok(v) => v,
        Err(e) => {
            outcome.blocked = Some("no_answer".into());
            outcome.freeze_to_answer_ms = None;
            eprintln!(
                "nyrend: {} fp_check no answer after {attempts} attempts ({e}); stays frozen",
                f.inc
            );
            remember(cfg, &f, &key, &outcome, None);
            return report(&out, &f, outcome, Some(e));
        }
    };
    if let Some(v) = verdict
        .verdict
        .as_deref()
        .filter(|v| ["false_positive", "likely_malicious", "unclear"].contains(v))
    {
        outcome.verdict = v.to_owned();
    }
    outcome.confidence = verdict.confidence.filter(|c| c.is_finite());
    outcome.model = verdict.model.clone();
    if !verdict.reasons.is_empty() {
        reason = Some(verdict.reasons.chars().take(1000).collect());
    }
    // Re-checked at answer time, with everything the incident's store holds now.
    let stored = if out.evidence.enabled() {
        fpcheck::trace_events(&json!({ "events": stored_events(&out.evidence, &f.inc) }))
    } else {
        Vec::new()
    };
    let indicators = indicators(&f, &stored, &cfg.profile);
    let answer = Answer {
        approved: verdict.approved,
        verdict: verdict.verdict.as_deref(),
        confidence: verdict.confidence,
    };
    let decision = fpcheck::may_thaw(&answer, min_confidence(cfg, &f), &indicators)
        .map_err(|e| blocked(e, verdict.refused.as_deref(), verdict.error.is_some()));
    if let Err(why) = decision {
        eprintln!(
            "nyrend: {} fp_check path={} attempts={attempts} verdict={} confidence={:?} control_plane_approved={}: stays frozen ({why})",
            f.inc, f.path, outcome.verdict, outcome.confidence, verdict.approved
        );
        outcome.blocked = Some(why);
        remember(cfg, &f, &key, &outcome, reason.as_deref());
        return report(&out, &f, outcome, reason);
    }
    match uplink.thaw(&f.inc).await {
        Ok(_) => {
            let done = mono_ns();
            outcome.thawed = true;
            outcome.answer_to_thaw_ms = Some(ms(answered, done));
            outcome.freeze_to_thaw_ms = Some(ms(f.frozen_ns, done));
            eprintln!(
                "nyrend: {} fp_check thawed ({} path, attempt {attempts}): false positive, confidence {:?}, freeze-to-thaw {} ms",
                f.inc,
                f.path,
                outcome.confidence,
                outcome.freeze_to_thaw_ms.unwrap_or_default()
            );
        }
        Err(e) => {
            outcome.blocked = Some(if e == "not held" {
                "not_held".into()
            } else {
                "thaw_failed".into()
            });
            eprintln!("nyrend: {} fp_check thaw failed: {e}; stays frozen", f.inc);
        }
    }
    remember(cfg, &f, &key, &outcome, reason.as_deref());
    report(&out, &f, outcome, reason)
}

fn report(out: &Out, f: &Frozen, outcome: FpCheckOutcome, reason: Option<String>) {
    let contained = Contained {
        action: if outcome.thawed { "thaw" } else { "fp_check" }.into(),
        target: describe(&f.c),
        trace: None,
        timings: None,
        thawable: f.thawable,
        actor: Some("vm".into()),
        validated: (f.rule.is_some() && outcome.attempts != Some(0)).then_some(!outcome.thawed),
        reason,
        fp_check: Some(outcome),
    };
    out.send(Some(&f.inc), EventBody::Contained(contained), true);
}

/// A rule match whose exact fingerprint the check thawed as a false positive within the window.
pub(super) fn recurs(cfg: &FpCfg, fingerprint: &str) -> bool {
    cfg.settings.rule_recurrence == fpcheck::Mode::On
        && cfg.settings.mode == fpcheck::Mode::On
        && cfg
            .rearm
            .lock()
            .unwrap()
            .exempted(fingerprint, Instant::now())
}

/// The on-VM model's memory block for this candidate's target, if the check thawed it within
/// the window ([`fpcheck::memory_block`]).
pub(super) fn memory(cfg: &FpCfg, c: &Candidate) -> Option<String> {
    if cfg.settings.model_memory != fpcheck::Mode::On || cfg.settings.mode != fpcheck::Mode::On {
        return None;
    }
    let now = Instant::now();
    let thaws = cfg.rearm.lock().unwrap().thaws(&Rearm::key(c), now);
    let lines: Vec<_> = thaws
        .iter()
        .map(|p| fpcheck::MemoryLine {
            age_s: now.saturating_duration_since(p.at).as_secs(),
            path: &p.path,
            verdict: &p.verdict,
            confidence: p.confidence,
            thawed: p.thawed,
            frozen: &p.frozen,
            reasons: &p.reasons,
        })
        .collect();
    fpcheck::memory_block(&lines)
}

/// Why an answer did not thaw, as reported: a control-plane refusal says its reason
/// (`not_approved:rate_limited`), with or without a verdict.
pub(super) fn blocked(local: String, refused: Option<&str>, error: bool) -> String {
    match (local.as_str(), refused, error) {
        ("not_approved" | "unclear", Some(r), _) => {
            format!("not_approved:{}", r.chars().take(80).collect::<String>())
        }
        ("unclear", None, true) => "error".into(),
        _ => local,
    }
}
