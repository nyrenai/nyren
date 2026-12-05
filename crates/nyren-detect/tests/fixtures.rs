use std::path::Path;

use nyren_detect::decide::{self, DEFAULT_MODEL_THRESHOLD, Path as DecisionPath};
use nyren_detect::eval::{self, SplitCount, VerdictSource, VerdictStore, VerdictWriter};
use nyren_detect::heldout::Labelled;
use nyren_detect::prefilter::guard::reverse_shell;
use nyren_detect::{
    Decision, Event, EventKind, Kind, Prefilter, PrefilterConfig, ProcInfo, Profile, Recorder,
    StubJudge, TraceRecord, Window, judge,
};

fn fixtures_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn profile_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("packaging/profiles")
        .join(name)
}

#[test]
fn prefilter_on_fixtures() {
    let fixtures = eval::load(&fixtures_dir()).unwrap();
    let mut malicious = 0;
    let mut benign = 0;
    let mut missed = Vec::new();
    let mut false_signatures = Vec::new();
    for f in &fixtures {
        let cands = eval::candidates(f);
        if f.label.malicious {
            malicious += 1;
            if cands.is_empty() {
                missed.push(f.label.file.clone());
            }
        } else {
            benign += 1;
            if cands.iter().any(|c| c.decision == Decision::Signature) {
                false_signatures.push(f.label.file.clone());
            }
        }
    }
    assert!(malicious >= 10 && benign >= 20);
    assert!(missed.is_empty(), "missed {missed:?}");
    assert!(
        false_signatures.is_empty(),
        "false signatures {false_signatures:?}"
    );
}

#[test]
fn judge_on_fixtures_with_stub() {
    let fixtures = eval::load(&fixtures_dir()).unwrap();
    let trace = std::env::temp_dir().join(format!("nyren-trace-{}.jsonl", std::process::id()));
    let mut rec = Recorder::open(&trace).unwrap();
    let mut yes = StubJudge {
        p: 0.9,
        threshold: 0.5,
    };
    let mut tp = 0;
    let mut malicious = 0;
    for f in &fixtures {
        if f.label.malicious {
            malicious += 1;
        }
        let mut fin = false;
        for c in &eval::candidates(f) {
            fin |= judge::judge_and_record(c, &mut yes, Some(&mut rec))
                .unwrap()
                .malicious;
        }
        if f.label.malicious && fin {
            tp += 1;
        }
    }
    assert_eq!(tp, malicious);
    let lines = std::fs::read_to_string(&trace).unwrap();
    std::fs::remove_file(&trace).unwrap();
    let recs: Vec<TraceRecord> = lines
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(!recs.is_empty() && recs.iter().all(|t| t.model == "stub"));
}

#[test]
fn eval_on_fixtures_no_model() {
    let fixtures = eval::load(&fixtures_dir()).unwrap();
    for file in ["boat.toml", "strict.toml"] {
        let profile = Profile::from_file(&profile_path(file)).unwrap();
        let r = eval::eval_fixtures(
            "fixtures",
            &fixtures,
            &profile,
            DEFAULT_MODEL_THRESHOLD,
            &mut VerdictSource::NoModel,
        )
        .unwrap();
        assert_eq!(r.malicious, 17);
        assert_eq!(r.benign, 23);
        // Rules only: guards and rules freeze, nothing else does.
        assert_eq!(
            r.detected_frozen,
            r.paths.guard.malicious + r.paths.rule.malicious
        );
        assert_eq!(r.missed, r.paths.unjudged.malicious);
        assert!(r.paths.guard.malicious >= 1);
        if profile.name == "boat" {
            assert!(r.paths.rule.malicious >= 1);
        } else {
            assert_eq!(r.paths.rule, SplitCount::default());
        }
        assert_eq!(
            r.paths.totals(),
            SplitCount {
                benign: r.benign,
                malicious: r.malicious,
            }
        );
        assert_eq!(r.false_freezes, r.false_freeze_cases.len());
        assert_eq!(r.missed, r.missed_cases.len());
        assert!(r.model_only.is_none());
    }
}

#[test]
fn eval_verdicts_roundtrip_and_missing_errors() {
    let fixtures = eval::load(&fixtures_dir()).unwrap();
    let profile = Profile::from_file(&profile_path("strict.toml")).unwrap();
    let path = std::env::temp_dir().join(format!("nyren-verdicts-{}.jsonl", std::process::id()));
    let mut judge = StubJudge {
        p: 0.95,
        threshold: 0.9,
    };
    let mut writer = VerdictWriter::create(&path).unwrap();
    let live = eval::eval_fixtures(
        "fixtures",
        &fixtures,
        &profile,
        0.9,
        &mut VerdictSource::Live {
            judge: &mut judge,
            save: Some(&mut writer),
        },
    )
    .unwrap();
    drop(writer);

    let store = VerdictStore::load(std::slice::from_ref(&path)).unwrap();
    std::fs::remove_file(&path).unwrap();
    let replayed = eval::eval_fixtures(
        "fixtures",
        &fixtures,
        &profile,
        0.9,
        &mut VerdictSource::Recorded(&store),
    )
    .unwrap();
    assert_eq!(live.detected_frozen, replayed.detected_frozen);
    assert_eq!(live.false_freezes, replayed.false_freezes);
    assert!(replayed.model_only.is_some());

    let empty = VerdictStore::default();
    let err = eval::eval_fixtures(
        "fixtures",
        &fixtures,
        &profile,
        0.9,
        &mut VerdictSource::Recorded(&empty),
    );
    assert!(err.is_err());
}

#[test]
fn eval_windows_respects_signature_guard_decision() {
    let proc = ProcInfo {
        pid: 99,
        ppid: 1,
        comm: "bash".into(),
        exe: "/usr/bin/bash".into(),
        uid: 0,
        cmdline: "bash".into(),
        ancestry: vec![(1, "systemd".into())],
        unit: Some("session-1.scope".into()),
        system_unit: None,
        start: None,
    };
    let ev = Event {
        ts: 1_000,
        proc,
        kind: EventKind::Open {
            path: "/etc/ld.so.preload".into(),
            write: true,
        },
    };
    let win = Labelled {
        id: "sig-0000".into(),
        malicious: false,
        kind: None,
        step: "b_preload".into(),
        rule: "preload_write".into(),
        decision: Decision::Signature,
        prefilter_kind: Kind::Persistence,
        score: 0.95,
        flag: "bash write /etc/ld.so.preload (ld.so.preload injects a library into every process)"
            .into(),
        window: Window {
            root: "unit:session-1.scope".into(),
            events: vec![ev],
        },
    };
    let r = eval::eval_windows(
        "dev",
        &[win],
        &Profile::strict(),
        0.9,
        &mut VerdictSource::Recorded(&VerdictStore::default()),
    )
    .unwrap();
    assert_eq!(r.false_freezes, 1);
    assert_eq!(r.paths.guard.benign, 1);
}

/// A service shell that only a model can judge: no guard, profile rule or signature fires, so
/// without a model it is left unjudged; only a model verdict at or above 0.9 freezes it.
#[test]
fn model_only_attack() {
    let fixtures = &eval::load(&fixtures_dir().join("model-only")).unwrap();
    let profiles =
        ["boat.toml", "strict.toml"].map(|p| Profile::from_file(&profile_path(p)).unwrap());
    for ev in &fixtures[0].events {
        assert!(reverse_shell(ev).is_none(), "{ev:?}");
        assert!(profiles.iter().all(|p| p.rule_for(ev).is_none()), "{ev:?}");
    }
    // Novelty on, as on a VM past its learning window: every exec is first seen.
    let mut pf = Prefilter::new(PrefilterConfig {
        learning_ns: Some(0),
        ..Default::default()
    });
    for c in fixtures[0].events.iter().filter_map(|e| pf.push(e.clone())) {
        assert_eq!(c.decision, Decision::Ambiguous, "{}", c.rule);
        for profile in &profiles {
            let path = decide::decide(
                &c,
                None,
                false,
                profile,
                decide::recorded_unit,
                decide::packaged_fragment,
                DEFAULT_MODEL_THRESHOLD,
                None,
                decide::Mode::RulesOnly,
            );
            assert!(
                matches!(path, DecisionPath::Unjudged { .. }),
                "{} {path:?}",
                c.rule
            );
        }
    }
    for profile in &profiles {
        let none = eval::eval_fixtures(
            "model-only",
            fixtures,
            profile,
            DEFAULT_MODEL_THRESHOLD,
            &mut VerdictSource::NoModel,
        )
        .unwrap();
        assert_eq!(
            (none.detected_frozen, none.missed),
            (0, 1),
            "{}",
            profile.name
        );
        let mut judge = StubJudge {
            p: 0.99,
            threshold: 0.9,
        };
        let model = eval::eval_fixtures(
            "model-only",
            fixtures,
            profile,
            0.9,
            &mut VerdictSource::Live {
                judge: &mut judge,
                save: None,
            },
        )
        .unwrap();
        assert_eq!(model.paths.model_frozen.malicious, 1, "{}", profile.name);
        let mut below = StubJudge {
            p: 0.89,
            threshold: 0.9,
        };
        let under = eval::eval_fixtures(
            "model-only",
            fixtures,
            profile,
            0.9,
            &mut VerdictSource::Live {
                judge: &mut below,
                save: None,
            },
        )
        .unwrap();
        assert_eq!(under.paths.model_frozen.malicious, 0, "{}", profile.name);
    }
}
