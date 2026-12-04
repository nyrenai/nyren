use std::fs;
use std::path::PathBuf;

use nyren_proto::{
    CommandAction, Down, EventBody, EventType, Kind, LicenceState, OutboundSensor, Sensors, Up,
    decode_line, encode_line, trace_limits,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// parse -> serialize -> parse is lossless, and the wire form is one line.
fn round_trip<T: DeserializeOwned + Serialize + PartialEq + std::fmt::Debug>(name: &str) -> T {
    let text = fixture(name);
    let parsed: T = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
    let line = encode_line(&parsed);
    assert_eq!(line.last(), Some(&b'\n'));
    assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
    assert!(line.len() <= nyren_proto::MAX_LINE_BYTES);
    let again: T = decode_line(&line).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(parsed, again, "{name}");
    let original: Value = serde_json::from_str(&text).unwrap();
    let reencoded: Value = serde_json::from_slice(&line).unwrap();
    assert_eq!(original, reencoded, "{name}: no field lost or added");
    parsed
}

#[test]
fn heartbeat() {
    let Up::Heartbeat(h) = round_trip::<Up>("heartbeat.json") else {
        panic!("not a heartbeat")
    };
    assert!(h.enforcing);
}

#[test]
fn heartbeat_counters() {
    let Up::Heartbeat(h) = round_trip::<Up>("heartbeat-counters.json") else {
        panic!("not a heartbeat")
    };
    let c = h.counters.expect("counters");
    assert_eq!((c.events_watched, c.candidates_scanned), (182734, 311));
    assert_eq!(h.model.as_deref(), Some("nyren-1"));
    let Up::Heartbeat(old) = round_trip::<Up>("heartbeat.json") else {
        panic!("not a heartbeat")
    };
    assert!(old.counters.is_none() && old.model.is_none());
}

#[test]
fn events() {
    for name in [
        "event-signal_batch.json",
        "event-anomaly_detected.json",
        "event-anomaly_detected-minimal.json",
        "event-contained.json",
        "event-anomaly_detected-timings.json",
        "event-contained-timings.json",
        "event-anomaly_detected-guard.json",
        "event-contained-guard.json",
        "event-licence_state_changed.json",
        "event-contained-fp_check-thaw.json",
        "event-contained-fp_check-kept.json",
        "event-contained-fp_check-rule-kept.json",
        "event-contained-fp_check-no_answer.json",
        "event-contained-fp_check-refrozen.json",
        "event-contained-fp_check-prior.json",
    ] {
        let Up::Event(e) = round_trip::<Up>(name) else {
            panic!("{name}: not an event")
        };
        assert_eq!(e.event.workload_id, e.vm_id, "{name}");
    }
}

#[test]
fn anomaly_with_trace() {
    let Up::Event(e) = round_trip::<Up>("event-anomaly_detected.json") else {
        panic!("not an event")
    };
    let EventBody::AnomalyDetected(a) = e.event.body else {
        panic!("not anomaly_detected")
    };
    assert_eq!(a.kind, Kind::ReverseShell);
    assert!(a.frozen);
    let trace = a.trace.expect("trace");
    assert_eq!(trace.process_tree.last().unwrap().pid, a.target.pid);
    assert_eq!(trace.clone().bounded(), trace, "fixture is within bounds");
    assert!(trace.serialized_len() <= trace_limits::TRACE_BYTES);
}

#[test]
fn heartbeat_licence_state() {
    let Up::Heartbeat(h) = round_trip::<Up>("heartbeat-licence_state.json") else {
        panic!("not a heartbeat")
    };
    assert_eq!(h.licence_state, Some(LicenceState::Grace));
    let Up::Heartbeat(old) = round_trip::<Up>("heartbeat.json") else {
        panic!("not a heartbeat")
    };
    assert_eq!(old.licence_state, None, "absent on old builds");
}

#[test]
fn heartbeat_protection() {
    let Up::Heartbeat(h) = round_trip::<Up>("heartbeat-protection.json") else {
        panic!("not a heartbeat")
    };
    let p = h.protection.expect("protection");
    assert!(!p.lsm_enforcing && p.kill_switch);
    assert!(h.sensors.is_some_and(|s| s.lsm_bpf && s.self_protect));
    assert_eq!((p.tamper, p.undone), (2, 1));
    assert!(h.stopping);
    let Up::Heartbeat(old) = round_trip::<Up>("heartbeat.json") else {
        panic!("not a heartbeat")
    };
    assert_eq!(
        (old.protection, old.stopping),
        (None, false),
        "absent on old builds"
    );
}

#[test]
fn heartbeat_sensors() {
    let Up::Heartbeat(h) = round_trip::<Up>("heartbeat-sensors.json") else {
        panic!("not a heartbeat")
    };
    assert_eq!(
        h.sensors,
        Some(Sensors {
            lsm_bpf: false,
            outbound: OutboundSensor::Tracepoint,
            self_protect: false,
        })
    );
    let Up::Heartbeat(old) = round_trip::<Up>("heartbeat.json") else {
        panic!("not a heartbeat")
    };
    assert_eq!(old.sensors, None, "absent on old builds");
    let wire: Vec<Value> = [
        OutboundSensor::Lsm,
        OutboundSensor::Tracepoint,
        OutboundSensor::Off,
    ]
    .iter()
    .map(|s| serde_json::to_value(s).unwrap())
    .collect();
    assert_eq!(wire, ["lsm", "tracepoint", "off"]);
}

#[test]
fn licence_state_has_exactly_three_wire_values() {
    // A control plane rejects the whole heartbeat on any other value.
    let all = [
        LicenceState::Valid,
        LicenceState::Grace,
        LicenceState::Unlicensed,
    ];
    for s in all {
        // Exhaustive: a new variant fails to compile here.
        match s {
            LicenceState::Valid | LicenceState::Grace | LicenceState::Unlicensed => {}
        }
    }
    let wire: Vec<String> = all
        .iter()
        .map(|s| {
            serde_json::to_value(s)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(wire, ["valid", "grace", "unlicensed"]);
    assert!(serde_json::from_str::<LicenceState>("\"unknown\"").is_err());

    let hb = Up::heartbeat(
        "4c4c4544004d3510804bc4c04f565931",
        1,
        "2026-12-03T12:00:00.000Z",
        "0.0.7",
        true,
        0,
    );
    let line: Value = serde_json::from_slice(&encode_line(&hb)).unwrap();
    assert!(
        line.get("licence_state").is_none(),
        "gate off: the field is absent"
    );
}

#[test]
fn licence_state_changed() {
    let Up::Event(e) = round_trip::<Up>("event-licence_state_changed.json") else {
        panic!("not an event")
    };
    assert_eq!(e.event.event_type(), EventType::LicenceStateChanged);
    assert_eq!(e.event.incident_id, None);
    let EventBody::LicenceStateChanged(c) = e.event.body else {
        panic!("not licence_state_changed")
    };
    assert_eq!(
        (c.from, c.to),
        (LicenceState::Grace, LicenceState::Unlicensed)
    );
}

#[test]
fn reply() {
    round_trip::<Up>("reply.json");
}

#[test]
fn commands() {
    for (name, action) in [
        ("command-thaw.json", CommandAction::Thaw),
        ("command-kill.json", CommandAction::Kill),
        ("command-stop_unit.json", CommandAction::StopUnit),
    ] {
        let Down::Command(c) = round_trip::<Down>(name) else {
            panic!("{name}: not a command")
        };
        assert_eq!(c.action, action);
    }
}

#[test]
fn freeze_is_rejected() {
    let text = fixture("command-freeze-rejected.json");
    assert!(decode_line::<Down>(text.as_bytes()).is_err());
}

#[test]
fn up_and_down_do_not_cross() {
    assert!(decode_line::<Down>(fixture("heartbeat.json").as_bytes()).is_err());
    assert!(decode_line::<Up>(fixture("command-kill.json").as_bytes()).is_err());
}

#[test]
fn other_versions_are_rejected() {
    let line = fixture("command-kill.json").replace("\"v\": 1", "\"v\": 2");
    assert!(decode_line::<Down>(line.as_bytes()).is_err());
}

#[test]
fn constructors_match_fixtures() {
    let Up::Heartbeat(h) = round_trip::<Up>("heartbeat.json") else {
        panic!()
    };
    let built = Up::heartbeat(h.vm_id.clone(), 42, h.ts.clone(), "0.1.0", true, 0);
    assert_eq!(built, Up::Heartbeat(h));

    let Down::Command(c) = round_trip::<Down>("command-stop_unit.json") else {
        panic!()
    };
    let built = Down::command("cmd-0001", c.incident_id.clone(), CommandAction::StopUnit);
    assert_eq!(built, Down::Command(c));
}

#[test]
fn oversized_line_is_rejected() {
    let line = vec![b' '; nyren_proto::MAX_LINE_BYTES + 1];
    assert!(matches!(
        decode_line::<Up>(&line),
        Err(nyren_proto::DecodeError::TooLong(_))
    ));
}

#[test]
fn licence() {
    let Up::LicenceRequest(r) = round_trip::<Up>("licence_request.json") else {
        panic!("not a licence_request")
    };
    assert_eq!(r.licence_key, None);
    assert_eq!(
        Up::licence_request(r.vm_id.clone(), None),
        Up::LicenceRequest(r)
    );

    for (name, valid, grace) in [
        ("licence-valid.json", true, false),
        ("licence-invalid.json", false, true),
    ] {
        let Down::Licence(l) = round_trip::<Down>(name) else {
            panic!("{name}: not a licence")
        };
        assert_eq!((l.valid, l.grace), (valid, grace), "{name}");
        let built = Down::licence(l.vm_id.clone(), valid, grace, l.detail.clone());
        assert_eq!(built, Down::Licence(l));
    }
    assert!(decode_line::<Down>(fixture("licence_request.json").as_bytes()).is_err());
    assert!(decode_line::<Up>(fixture("licence-valid.json").as_bytes()).is_err());
}

#[test]
fn timings() {
    let Up::Event(e) = round_trip::<Up>("event-anomaly_detected-timings.json") else {
        panic!("not an event")
    };
    let EventBody::AnomalyDetected(a) = e.event.body else {
        panic!("not anomaly_detected")
    };
    let t = a.timings.unwrap();
    assert_eq!((t.path.as_str(), t.rule.as_deref()), ("model", None));
    assert!(t.judge_us.is_some() && t.event_to_freeze_us.is_some());
    assert_eq!(a.thawable, None, "the model path leaves thawable out");

    let Up::Event(e) = round_trip::<Up>("event-contained-timings.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    let t = c.timings.unwrap();
    assert_eq!(
        (t.path.as_str(), t.rule.as_deref()),
        ("guard", Some("no_exec_from_tmp"))
    );
    assert_eq!(t.hold_us, None);
}

#[test]
fn guard_freeze_is_not_thawable() {
    let Up::Event(e) = round_trip::<Up>("event-anomaly_detected-guard.json") else {
        panic!("not an event")
    };
    let EventBody::AnomalyDetected(a) = e.event.body else {
        panic!("not anomaly_detected")
    };
    assert_eq!(a.timings.unwrap().path, "guard");
    assert_eq!(a.thawable, Some(false));

    let Up::Event(e) = round_trip::<Up>("event-contained-guard.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    assert_eq!(c.timings.unwrap().path, "guard");
    assert_eq!(c.thawable, Some(false));
}

#[test]
fn licence_request_with_key() {
    let Up::LicenceRequest(r) = round_trip::<Up>("licence_request-with-key.json") else {
        panic!("not a licence_request")
    };
    assert_eq!(r.licence_key.as_deref(), Some("nyr_test_0000"));
    assert_eq!(
        Up::licence_request(r.vm_id.clone(), r.licence_key.clone()),
        Up::LicenceRequest(r)
    );
}

#[test]
fn evidence_requests() {
    for (name, op) in [
        ("evidence_request-fs_read.json", "fs_read"),
        ("evidence_request-proc_info.json", "proc_info"),
        ("evidence_request-trace_query.json", "trace_query"),
    ] {
        let Down::EvidenceRequest(r) = round_trip::<Down>(name) else {
            panic!("{name}: not an evidence_request")
        };
        assert_eq!(r.query.op(), op, "{name}");
        let built =
            Down::evidence_request(r.command_id.clone(), r.incident_id.clone(), r.query.clone());
        assert_eq!(built, Down::EvidenceRequest(r));
    }
    let Down::IncidentClosed(c) = round_trip::<Down>("incident_closed.json") else {
        panic!("not incident_closed")
    };
    assert_eq!(
        Down::incident_closed(c.command_id.clone(), c.incident_id.clone()),
        Down::IncidentClosed(c)
    );
    // Control-plane-only messages never parse as VM messages and the reverse.
    assert!(decode_line::<Up>(fixture("incident_closed.json").as_bytes()).is_err());
    assert!(decode_line::<Down>(fixture("evidence-ok.json").as_bytes()).is_err());
}

#[test]
fn evidence_answers() {
    let Up::Evidence(e) = round_trip::<Up>("evidence-ok.json") else {
        panic!("not evidence")
    };
    assert!(e.ok && e.error.is_none());
    assert_eq!(e.redactions, 1);
    let Up::Evidence(e) = round_trip::<Up>("evidence-denied.json") else {
        panic!("not evidence")
    };
    assert_eq!(e.error.unwrap().code, nyren_proto::ErrorCode::Denied);
    assert!(e.result.is_none());
}

#[test]
fn evidence_request_carries_command_id_for_old_daemons() {
    // A daemon without this feature fails to decode the line and answers a `reply` for
    // its `command_id`, so the control plane gets an answer instead of a timeout.
    let v: Value = serde_json::from_str(&fixture("evidence_request-proc_info.json")).unwrap();
    assert!(v.get("command_id").and_then(Value::as_str).is_some());
    let unknown = r#"{"v":1,"msg":"evidence_request","command_id":"c","incident_id":"i","query":{"op":"fs_write","path":"/x"}}"#;
    assert!(
        decode_line::<Down>(unknown.as_bytes()).is_err(),
        "no write op exists"
    );
}

#[test]
fn fp_check() {
    let Up::FpCheck(c) = round_trip::<Up>("fp_check.json") else {
        panic!("not an fp_check")
    };
    assert_eq!(c.context["incident"]["path"], "model");
    assert!(c.check_id.contains(&c.incident_id));
}

#[test]
fn fp_verdicts() {
    let Down::FpVerdict(v) = round_trip::<Down>("fp_verdict.json") else {
        panic!("not an fp_verdict")
    };
    assert!(v.approved);
    assert_eq!(v.verdict.as_deref(), Some("false_positive"));
    let Down::FpVerdict(v) = round_trip::<Down>("fp_verdict-refused.json") else {
        panic!("not an fp_verdict")
    };
    assert!(!v.approved);
    assert_eq!(v.refused.as_deref(), Some("verdict_likely_malicious"));
    let Down::FpVerdict(v) = round_trip::<Down>("fp_verdict-error.json") else {
        panic!("not an fp_verdict")
    };
    assert!(!v.approved && v.verdict.is_none() && v.error.is_some());
}

#[test]
fn fp_verdict_without_approved_is_not_approved() {
    let line = br#"{"v":1,"msg":"fp_verdict","check_id":"c","incident_id":"i","verdict":"false_positive","confidence":1.0}"#;
    let Down::FpVerdict(v) = decode_line::<Down>(line).unwrap() else {
        panic!("not an fp_verdict")
    };
    assert!(!v.approved);
}

#[test]
fn contained_fp_check() {
    let Up::Event(e) = round_trip::<Up>("event-contained-fp_check-thaw.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    assert_eq!(c.actor.as_deref(), Some("vm"));
    let f = c.fp_check.expect("fp_check");
    assert!(f.thawed);
    assert_eq!(f.freeze_to_thaw_ms, Some(2313));
}

#[test]
fn fp_check_retry_is_the_same_check() {
    let Up::FpCheck(first) = round_trip::<Up>("fp_check.json") else {
        panic!("not an fp_check")
    };
    assert_eq!(first.attempt, None);
    let Up::FpCheck(again) = round_trip::<Up>("fp_check-attempt2.json") else {
        panic!("not an fp_check")
    };
    assert_eq!(again.attempt, Some(2));
    assert_eq!(
        (again.check_id, again.context),
        (first.check_id, first.context)
    );
    let Down::FpVerdict(a) = round_trip::<Down>("fp_verdict.json") else {
        panic!("not an fp_verdict")
    };
    let Down::FpVerdict(b) = round_trip::<Down>("fp_verdict-attempt2.json") else {
        panic!("not an fp_verdict")
    };
    assert_eq!(a, b, "a repeated check_id gets the same verdict");
}

#[test]
fn fp_check_rule() {
    let Up::FpCheck(c) = round_trip::<Up>("fp_check-rule.json") else {
        panic!("not an fp_check")
    };
    let i = &c.context["incident"];
    assert_eq!(i["path"], "rule");
    assert_eq!(i["min_confidence"], 0.95);
    assert!(
        i["rule_text"]
            .as_str()
            .unwrap()
            .contains(i["rule"].as_str().unwrap())
    );
    let Up::Event(e) = round_trip::<Up>("event-contained-fp_check-rule-kept.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    assert_eq!((c.validated, c.thawable), (Some(true), Some(false)));
    assert_eq!(c.fp_check.unwrap().attempts, Some(1));
    let Up::Event(e) = round_trip::<Up>("event-contained-fp_check-no_answer.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    let f = c.fp_check.unwrap();
    assert_eq!(
        (f.thawed, f.blocked.as_deref(), f.attempts),
        (false, Some("no_answer"), Some(3))
    );
    assert_eq!(c.validated, None);
    let Up::Event(e) = round_trip::<Up>("event-contained-fp_check-refrozen.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    let f = c.fp_check.unwrap();
    assert_eq!(
        (f.thawed, f.blocked.as_deref(), f.attempts),
        (false, Some("refrozen"), Some(0))
    );
}

#[test]
fn fp_check_prior_checks() {
    let Up::FpCheck(c) = round_trip::<Up>("fp_check-prior_checks.json") else {
        panic!("not an fp_check")
    };
    let p = &c.context["prior_checks"][0];
    assert_eq!(
        (&p["verdict"], &p["thawed"]),
        (&"false_positive".into(), &true.into())
    );
    let Up::Event(e) = round_trip::<Up>("event-contained-fp_check-prior.json") else {
        panic!("not an event")
    };
    let EventBody::Contained(c) = e.event.body else {
        panic!("not contained")
    };
    let f = c.fp_check.unwrap();
    assert_eq!((f.thawed, f.prior), (true, Some(1)));
}
