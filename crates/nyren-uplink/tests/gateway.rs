use std::sync::{Arc, Mutex};
use std::time::Duration;

use nyren_proto::{
    CommandAction, Down, EventBody, LaneCounts, LicenceState, NyrenEvent, Reply, SignalBatch, Up,
    decode_line, encode_line,
};
use nyren_uplink::licence::{Gate, Timing, unix_now};
use nyren_uplink::{Call, Config, FpRetry, RecordingContain, Target, Uplink, Verdict};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::net::TcpListener;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(5);

fn cfg(addr: &str) -> Config {
    let mut c = Config::new(addr);
    c.heartbeat_every = Duration::from_millis(50);
    c.backoff_min = Duration::from_millis(20);
    c.backoff_max = Duration::from_millis(100);
    c.machine_id_path = "/nonexistent/machine-id".into();
    c.fallback_vm_id = "vm-test".into();
    c
}

struct Gw {
    lines: Lines<BufReader<OwnedReadHalf>>,
    w: OwnedWriteHalf,
}

impl Gw {
    async fn accept(l: &TcpListener) -> Gw {
        let (s, _) = timeout(WAIT, l.accept()).await.unwrap().unwrap();
        let (r, w) = s.into_split();
        Gw {
            lines: BufReader::new(r).lines(),
            w,
        }
    }

    async fn next(&mut self) -> Up {
        let line = timeout(WAIT, self.lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        decode_line(line.as_bytes()).unwrap()
    }

    async fn next_reply(&mut self) -> Reply {
        loop {
            if let Up::Reply(r) = self.next().await {
                return r;
            }
        }
    }

    async fn send_raw(&mut self, line: &[u8]) {
        self.w.write_all(line).await.unwrap();
    }

    async fn command(&mut self, id: &str, inc: &str, action: CommandAction) -> Reply {
        self.send_raw(&encode_line(&Down::command(id, inc, action)))
            .await;
        let r = self.next_reply().await;
        assert_eq!(r.command_id, id);
        r
    }
}

async fn listener() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    (l, addr)
}

fn recorder() -> Arc<Mutex<RecordingContain>> {
    Arc::new(Mutex::new(RecordingContain::default()))
}

fn batch(n: u64) -> NyrenEvent {
    NyrenEvent::new(
        format!("evt-{n}"),
        "2026-12-03T12:00:00.000Z",
        "vm-test",
        EventBody::SignalBatch(SignalBatch {
            window_ms: 250,
            counts: LaneCounts::default(),
            score: 0.1,
        }),
    )
}

fn heartbeat_seq(m: &Up) -> Option<u64> {
    match m {
        Up::Heartbeat(h) => Some(h.seq),
        _ => None,
    }
}

#[tokio::test]
async fn heartbeats_increase_and_survive_reconnect() {
    let (l, addr) = listener().await;
    let dir = std::env::temp_dir().join(format!("nyren-uplink-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mid = dir.join("machine-id");
    std::fs::write(&mid, "abc123\n").unwrap();
    let mut c = cfg(&addr);
    c.machine_id_path = mid;
    let up = Uplink::start(c, recorder());
    assert_eq!(up.vm_id(), "abc123");

    let mut gw = Gw::accept(&l).await;
    let mut seqs = Vec::new();
    while seqs.len() < 3 {
        if let Up::Heartbeat(h) = gw.next().await {
            assert_eq!(h.vm_id, "abc123");
            seqs.push(h.seq);
        }
    }
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");

    drop(gw);
    let mut gw = Gw::accept(&l).await;
    let seq = loop {
        if let Some(seq) = heartbeat_seq(&gw.next().await) {
            break seq;
        }
    };
    assert!(seq > seqs[2], "{seq} after {seqs:?}");
}

async fn next_heartbeat_json(gw: &mut Gw) -> serde_json::Value {
    loop {
        let line = timeout(WAIT, gw.lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        if v["msg"] == "heartbeat" {
            return v;
        }
    }
}

#[tokio::test]
async fn gate_off_heartbeat_has_no_licence_state() {
    let (l, addr) = listener().await;
    let _up = Uplink::start(cfg(&addr), recorder());
    let mut gw = Gw::accept(&l).await;
    let hb = next_heartbeat_json(&mut gw).await;
    assert!(hb.get("licence_state").is_none(), "{hb}");
}

#[tokio::test]
async fn heartbeat_carries_protection_and_goodbye_says_stopping() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let mut gw = Gw::accept(&l).await;
    let hb = next_heartbeat_json(&mut gw).await;
    assert!(
        hb.get("protection").is_none() && hb.get("stopping").is_none(),
        "{hb}"
    );
    up.set_protection(nyren_proto::Protection {
        lsm_enforcing: true,
        kill_switch: false,
        tamper: 3,
        undone: 1,
    });
    loop {
        let hb = next_heartbeat_json(&mut gw).await;
        if hb.get("protection").is_some() {
            assert_eq!(hb["protection"]["tamper"], 3, "{hb}");
            break;
        }
    }
    up.goodbye(WAIT).await;
    loop {
        let hb = next_heartbeat_json(&mut gw).await;
        if hb.get("stopping").is_some() {
            assert_eq!(hb["stopping"], true, "{hb}");
            break;
        }
    }
}

#[tokio::test]
async fn gate_on_heartbeat_carries_the_state() {
    let (l, addr) = listener().await;
    let mut c = cfg(&addr);
    c.licence_gate = Some(Gate::load(None, Timing::default(), unix_now()));
    let up = Uplink::start(c, recorder());
    let mut gw = Gw::accept(&l).await;
    assert_eq!(next_heartbeat_json(&mut gw).await["licence_state"], "grace");
    gw.send_raw(&encode_line(&Down::licence("vm-test", true, false, "ok")))
        .await;
    loop {
        if next_heartbeat_json(&mut gw).await["licence_state"] == "valid" {
            break;
        }
    }
    let changes = up.take_licence_changes();
    assert_eq!(changes.len(), 1);
    assert_eq!(
        (changes[0].from, changes[0].to),
        (LicenceState::Grace, LicenceState::Valid)
    );
}

#[tokio::test]
async fn events_queued_while_disconnected_arrive_after_connect() {
    let (l, addr) = listener().await;
    drop(l);
    let up = Uplink::start(cfg(&addr), recorder());
    up.send_event(batch(1));
    up.send_event(batch(2));
    tokio::time::sleep(Duration::from_millis(150)).await;

    let l = TcpListener::bind(&addr).await.unwrap();
    let mut gw = Gw::accept(&l).await;
    let mut ids = Vec::new();
    while ids.len() < 2 {
        if let Up::Event(e) = gw.next().await {
            assert_eq!(e.vm_id, "vm-test");
            ids.push(e.event.event_id);
        }
    }
    assert_eq!(ids, ["evt-1", "evt-2"]);
}

#[tokio::test]
async fn commands_act_and_reply() {
    let (l, addr) = listener().await;
    let rec = recorder();
    let up = Uplink::start(cfg(&addr), rec.clone());
    let mut gw = Gw::accept(&l).await;

    for (inc, pid) in [("inc-1", 100), ("inc-2", 200), ("inc-3", 300)] {
        let t = Target {
            pid: Some(pid),
            comm: Some("sh".into()),
            unit: Some("demo-api.service".into()),
            start: None,
        };
        up.freeze(inc, t).await.unwrap();
    }
    loop {
        if let Up::Heartbeat(h) = gw.next().await
            && h.frozen == 3
        {
            break;
        }
    }

    assert!(up.holds("inc-1") && up.holds("inc-2") && up.holds("inc-3"));
    assert!(gw.command("c1", "inc-1", CommandAction::Thaw).await.ok);
    assert!(gw.command("c2", "inc-2", CommandAction::Kill).await.ok);
    assert!(gw.command("c3", "inc-3", CommandAction::StopUnit).await.ok);
    // A thawed, killed or stopped incident is closed.
    assert!(!up.holds("inc-1") && !up.holds("inc-2") && !up.holds("inc-3"));
    let r = gw.command("c4", "inc-unknown", CommandAction::Kill).await;
    assert!(!r.ok);
    assert!(!r.detail.is_empty());

    let acts: Vec<_> = rec
        .lock()
        .unwrap()
        .calls
        .iter()
        .filter_map(|c| match c {
            Call::Act {
                incident_id,
                verdict,
                ..
            } => Some((incident_id.clone(), *verdict)),
            _ => None,
        })
        .collect();
    assert_eq!(
        acts,
        [
            ("inc-1".into(), Verdict::Thaw),
            ("inc-2".into(), Verdict::Kill),
            ("inc-3".into(), Verdict::StopUnit),
            ("inc-unknown".into(), Verdict::Kill),
        ]
    );
}

#[tokio::test]
async fn freeze_from_control_plane_never_freezes() {
    let (l, addr) = listener().await;
    let rec = recorder();
    let _up = Uplink::start(cfg(&addr), rec.clone());
    let mut gw = Gw::accept(&l).await;

    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../nyren-proto/fixtures/command-freeze-rejected.json"
    ))
    .unwrap();
    gw.send_raw(&encode_line(&fixture)).await;
    let r = gw.next_reply().await;
    assert_eq!(r.command_id, "cmd-0002");
    assert!(!r.ok);

    // No command_id to answer: dropped, and the next command is answered first.
    gw.send_raw(b"{\"msg\":\"command\",\"action\":\"freeze\"}\nnot json\n")
        .await;
    let r = gw.command("c9", "inc-1", CommandAction::Thaw).await;
    assert!(!r.ok);

    let calls = rec.lock().unwrap().calls.clone();
    assert!(
        !calls.iter().any(|c| matches!(c, Call::Freeze { .. })),
        "{calls:?}"
    );
    assert_eq!(calls.len(), 1, "only the thaw reached act: {calls:?}");
}

#[tokio::test]
async fn licence_requested_after_connect_and_answer_stored() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    assert!(up.licence().is_none());
    let mut gw = Gw::accept(&l).await;
    loop {
        if let Up::LicenceRequest(r) = gw.next().await {
            assert_eq!(r.vm_id, "vm-test");
            break;
        }
    }

    for (valid, grace, detail) in [(true, false, "ok"), (false, true, "expired")] {
        gw.send_raw(&encode_line(&Down::licence(
            "vm-test", valid, grace, detail,
        )))
        .await;
        timeout(WAIT, async {
            while up.licence().map(|l| l.detail) != Some(detail.into()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let l = up.licence().unwrap();
        assert_eq!((l.valid, l.grace), (valid, grace));
    }

    drop(gw);
    let mut gw = Gw::accept(&l).await;
    while !matches!(gw.next().await, Up::LicenceRequest(_)) {}
}

struct FakeEvidence {
    calls: Mutex<Vec<String>>,
}

impl nyren_uplink::EvidenceSource for FakeEvidence {
    fn query(&self, incident_id: &str, q: &nyren_proto::Query) -> nyren_proto::Evidence {
        self.calls
            .lock()
            .unwrap()
            .push(format!("query {incident_id} {}", q.op()));
        nyren_proto::Evidence {
            v: nyren_proto::V1,
            vm_id: String::new(),
            command_id: String::new(),
            incident_id: incident_id.into(),
            ok: true,
            result: Some(serde_json::json!({"pid": 4242})),
            error: None,
            truncated: false,
            redactions: 0,
            budget: nyren_proto::Budget::default(),
        }
    }
    fn close(&self, incident_id: &str) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("close {incident_id}"));
        Ok("deleted".into())
    }
}

async fn next_evidence(gw: &mut Gw) -> nyren_proto::Evidence {
    loop {
        if let Up::Evidence(e) = gw.next().await {
            return e;
        }
    }
}

#[tokio::test]
async fn evidence_requests_reach_the_source_never_containment() {
    let (l, addr) = listener().await;
    let fake = Arc::new(FakeEvidence {
        calls: Mutex::default(),
    });
    let mut c = cfg(&addr);
    c.evidence = Some(fake.clone());
    let contain = recorder();
    let _up = Uplink::start(c, contain.clone());
    let mut gw = Gw::accept(&l).await;
    let q = nyren_proto::Query::ProcInfo { pid: None };
    gw.send_raw(&encode_line(&Down::evidence_request("e-1", "inc-1", q)))
        .await;
    let e = next_evidence(&mut gw).await;
    assert_eq!(
        (e.command_id.as_str(), e.vm_id.as_str(), e.ok),
        ("e-1", "vm-test", true)
    );
    gw.send_raw(&encode_line(&Down::incident_closed("e-2", "inc-1")))
        .await;
    let r = gw.next_reply().await;
    assert_eq!((r.command_id.as_str(), r.ok), ("e-2", true));
    assert_eq!(
        *fake.calls.lock().unwrap(),
        ["query inc-1 proc_info", "close inc-1"]
    );
    assert!(contain.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn without_a_source_evidence_is_off() {
    let (l, addr) = listener().await;
    let _up = Uplink::start(cfg(&addr), recorder());
    let mut gw = Gw::accept(&l).await;
    let q = nyren_proto::Query::FsStat { path: "/".into() };
    gw.send_raw(&encode_line(&Down::evidence_request("e-1", "inc-1", q)))
        .await;
    let e = next_evidence(&mut gw).await;
    assert_eq!(e.error.unwrap().code, nyren_proto::ErrorCode::Off);
}

fn fp_verdict(check_id: &str, inc: &str, approved: bool) -> Vec<u8> {
    encode_line(&Down::FpVerdict(nyren_proto::FpVerdict {
        v: nyren_proto::V1,
        check_id: check_id.into(),
        incident_id: inc.into(),
        approved,
        verdict: Some("false_positive".into()),
        confidence: Some(0.95),
        reasons: "benign".into(),
        model: "m".into(),
        ms: 1,
        refused: None,
        error: None,
    }))
}

async fn next_non_heartbeat(gw: &mut Gw) -> Up {
    loop {
        match gw.next().await {
            Up::Heartbeat(_) | Up::LicenceRequest(_) => continue,
            m => return m,
        }
    }
}

/// A check goes up behind the event queued before it and ahead of the one queued after;
/// its answer reaches the waiter; the daemon's own thaw then releases the incident.
#[tokio::test]
async fn fp_check_order_answer_and_thaw() {
    let (l, addr) = listener().await;
    let contain = recorder();
    let up = Uplink::start(cfg(&addr), contain.clone());
    let mut gw = Gw::accept(&l).await;
    while !matches!(gw.next().await, Up::Heartbeat(_)) {}
    up.freeze("inc-1", Target::default()).await.unwrap();
    assert!(up.holds("inc-1"));

    up.send_event(batch(1).with_incident("inc-1"));
    let pending = up.fp_request("inc-1", serde_json::json!({"incident": {"path": "model"}}));
    up.send_event(batch(2).with_incident("inc-1"));

    let Up::Event(e) = next_non_heartbeat(&mut gw).await else {
        panic!("not the event")
    };
    assert_eq!(e.event.event_id, "evt-1");
    let Up::FpCheck(c) = next_non_heartbeat(&mut gw).await else {
        panic!("not the check")
    };
    assert_eq!(c.incident_id, "inc-1");
    assert_eq!(c.attempt, None, "the first attempt carries no number");
    let Up::Event(e) = next_non_heartbeat(&mut gw).await else {
        panic!("not the event")
    };
    assert_eq!(e.event.event_id, "evt-2");

    // An answer for another incident under this check's id, or an unknown id, is dropped.
    gw.send_raw(&fp_verdict(&c.check_id, "inc-other", true))
        .await;
    gw.send_raw(&fp_verdict("fp-unknown", "inc-1", true)).await;
    gw.send_raw(&fp_verdict(&c.check_id, "inc-1", true)).await;
    let (v, attempts) = pending.wait(retry(1, 5_000)).await;
    let v = v.unwrap();
    assert_eq!(attempts, 1);
    assert_eq!(v.incident_id, "inc-1");
    assert!(v.approved);

    up.thaw("inc-1").await.unwrap();
    assert!(!up.holds("inc-1"));
    assert!(up.thaw("inc-1").await.is_err(), "not held any more");
    let calls = contain.lock().unwrap().calls.clone();
    assert!(matches!(
        calls.last(),
        Some(Call::Act { verdict: Verdict::Thaw, incident_id, .. }) if incident_id == "inc-1"
    ));
}

fn retry(attempts: u32, budget_ms: u64) -> FpRetry {
    FpRetry {
        attempts,
        budget: Duration::from_millis(budget_ms),
        timeout: Duration::from_millis(300),
        backoff: Duration::from_millis(50),
    }
}

async fn next_check(gw: &mut Gw) -> nyren_proto::FpCheck {
    loop {
        if let Up::FpCheck(c) = next_non_heartbeat(gw).await {
            return c;
        }
    }
}

fn answer(c: &nyren_proto::FpCheck, f: impl FnOnce(&mut nyren_proto::FpVerdict)) -> Vec<u8> {
    let Down::FpVerdict(mut v) =
        decode_line::<Down>(&fp_verdict(&c.check_id, &c.incident_id, true)).unwrap()
    else {
        unreachable!()
    };
    f(&mut v);
    encode_line(&Down::FpVerdict(v))
}

async fn connected(l: &TcpListener) -> Gw {
    let mut gw = Gw::accept(l).await;
    while !matches!(gw.next().await, Up::Heartbeat(_)) {}
    gw
}

/// The first attempt gets no answer: the same check_id goes again as attempt 2, which is answered.
#[tokio::test]
async fn fp_check_answered_on_attempt_2() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let mut gw = connected(&l).await;
    let wait = tokio::spawn(
        up.fp_request("inc-1", serde_json::json!({}))
            .wait(retry(3, 5_000)),
    );
    let c1 = next_check(&mut gw).await;
    let c2 = next_check(&mut gw).await;
    assert_eq!(c2.check_id, c1.check_id);
    assert_eq!(c2.attempt, Some(2));
    gw.send_raw(&answer(&c2, |_| {})).await;
    let (v, attempts) = wait.await.unwrap();
    assert!(v.unwrap().approved);
    assert_eq!(attempts, 2);
}

/// An `error` answer is retried; the link drops and the reconnect resends at once; attempt 3 answers.
#[tokio::test]
async fn fp_check_answered_on_attempt_3_after_reconnect() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let mut gw = connected(&l).await;
    let mut r = retry(3, 5_000);
    r.timeout = Duration::from_secs(4);
    r.backoff = Duration::from_millis(10);
    let wait = tokio::spawn(up.fp_request("inc-1", serde_json::json!({})).wait(r));
    let c1 = next_check(&mut gw).await;
    gw.send_raw(&answer(&c1, |v| {
        v.approved = false;
        v.error = Some("provider timeout".into());
    }))
    .await;
    let c2 = next_check(&mut gw).await;
    assert_eq!(c2.attempt, Some(2));
    drop(gw);
    let mut gw = Gw::accept(&l).await;
    let c3 = next_check(&mut gw).await;
    assert_eq!(
        (c3.check_id.as_str(), c3.attempt),
        (c1.check_id.as_str(), Some(3))
    );
    gw.send_raw(&answer(&c3, |_| {})).await;
    let (v, attempts) = wait.await.unwrap();
    assert!(v.unwrap().approved);
    assert_eq!(attempts, 3);
}

/// Every attempt unanswered: three sends, then the waiter gives up; a later answer is dropped.
#[tokio::test]
async fn fp_check_all_attempts_fail_and_late_answer_dropped() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let mut gw = connected(&l).await;
    let (v, attempts) = up
        .fp_request("inc-1", serde_json::json!({}))
        .wait(retry(3, 5_000))
        .await;
    assert_eq!(v.unwrap_err(), "timeout");
    assert_eq!(attempts, 3);
    let c = next_check(&mut gw).await;
    assert_eq!(next_check(&mut gw).await.attempt, Some(2));
    assert_eq!(next_check(&mut gw).await.attempt, Some(3));
    // Late: nobody waits for it any more; it is dropped and the link stays up.
    gw.send_raw(&answer(&c, |_| {})).await;
    assert!(matches!(gw.next().await, Up::Heartbeat(_)));
    assert!(matches!(gw.next().await, Up::Heartbeat(_)));
}

/// The budget ends the attempts early.
#[tokio::test]
async fn fp_check_budget_caps_attempts() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let _gw = connected(&l).await;
    let (v, attempts) = up
        .fp_request("inc-1", serde_json::json!({}))
        .wait(retry(10, 500))
        .await;
    assert!(v.is_err());
    assert!(attempts < 10, "{attempts}");
}

/// A refusal is an answer: it is not retried.
#[tokio::test]
async fn fp_check_refusal_not_retried() {
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let mut gw = connected(&l).await;
    let wait = tokio::spawn(
        up.fp_request("inc-1", serde_json::json!({}))
            .wait(retry(3, 5_000)),
    );
    let c = next_check(&mut gw).await;
    gw.send_raw(&answer(&c, |v| {
        v.approved = false;
        v.refused = Some("thawable_false".into());
    }))
    .await;
    let (v, attempts) = wait.await.unwrap();
    assert_eq!(v.unwrap().refused.as_deref(), Some("thawable_false"));
    assert_eq!(attempts, 1);
}

/// Not connected at the start: the first attempt goes when the link comes up; with no link at
/// all the waiter gives up at the budget.
#[tokio::test]
async fn fp_check_waits_for_the_link() {
    let (closed, nowhere) = listener().await;
    drop(closed);
    let down = Uplink::start(cfg(&nowhere), recorder());
    let (v, attempts) = down
        .fp_request("inc-0", serde_json::json!({}))
        .wait(retry(3, 200))
        .await;
    assert_eq!((v.unwrap_err().as_str(), attempts), ("link down", 0));
    let (l, addr) = listener().await;
    let up = Uplink::start(cfg(&addr), recorder());
    let wait = tokio::spawn(
        up.fp_request("inc-1", serde_json::json!({}))
            .wait(retry(3, 5_000)),
    );
    let mut gw = Gw::accept(&l).await;
    let c = next_check(&mut gw).await;
    assert_eq!(c.incident_id, "inc-1");
    gw.send_raw(&answer(&c, |_| {})).await;
    assert!(wait.await.unwrap().0.unwrap().approved);
}
