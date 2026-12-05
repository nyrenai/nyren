use std::os::unix::fs::PermissionsExt;

use nyren_detect::{EventKind, ProcInfo};

use super::*;

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nyren-registry-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(std::fs::canonicalize(&d).unwrap())
}

fn now_ns() -> u64 {
    wall_ns(SystemTime::now())
}

fn ev(pid: u32, ppid: u32, kind: EventKind) -> Event {
    Event {
        ts: now_ns(),
        proc: ProcInfo {
            pid,
            ppid,
            comm: "sh".into(),
            exe: "/bin/sh".into(),
            uid: 33,
            cmdline: "sh -c curl --token hunter2 http://x".into(),
            ancestry: vec![(ppid, "node".into())],
            unit: None,
            system_unit: None,
            start: None,
        },
        kind,
    }
}

fn open(path: &str) -> EventKind {
    EventKind::Open {
        path: path.into(),
        write: false,
    }
}

fn registry(t: &Tmp, limits: Limits) -> Registry {
    Registry::new(&Settings::default(), t.0.join("store"), limits)
}

fn opened(id: &str, pid: u32) -> Opened {
    Opened {
        id: id.into(),
        target_pid: pid,
        target_uid: Some(33),
        ancestors: vec![100],
        ..Opened::default()
    }
}

fn trace(r: &Registry, id: &str, q: Query) -> Evidence {
    r.query(id, &q)
}

fn all() -> Query {
    Query::TraceQuery {
        pid: None,
        kind: None,
        since: None,
        until: None,
        path_prefix: None,
        cursor: None,
        limit: None,
    }
}

fn events(e: &Evidence) -> Vec<Value> {
    e.result.as_ref().unwrap()["events"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn only_open_incidents_answer() {
    let t = tmp("scope");
    let r = registry(&t, Limits::default());
    let q = Query::FsStat { path: "/".into() };
    assert_eq!(
        r.query("inc-x-1-1", &q).error.unwrap().code,
        ErrorCode::Closed
    );
    r.open(opened("inc-x-1-1", 4242));
    assert!(r.query("inc-x-1-1", &q).ok);
    assert_eq!(
        r.query("inc-x-1-2", &q).error.unwrap().code,
        ErrorCode::Closed
    );
    r.close("inc-x-1-1").unwrap();
    assert_eq!(
        r.query("inc-x-1-1", &q).error.unwrap().code,
        ErrorCode::Closed
    );
    assert!(r.close("inc-x-1-1").is_err());
}

/// An incident scoped on a system unit collects that unit's events (matched on the recorded
/// system unit), but must not sweep in a process whose display label merely collides with it (a
/// user/container unit named the same, `system_unit == None`). Fails without the system_unit match.
#[test]
fn evidence_scopes_by_the_system_unit_not_the_label() {
    let t = tmp("unitscope");
    let r = registry(&t, Limits::default());
    let mut o = opened("inc-u-1-1", 4242);
    o.unit = Some("system.slice/sshd.service".into());
    r.open(o);
    let rec = |pid, unit: Option<&str>, system_unit: Option<&str>, path: &str| {
        // ppid 1 and ancestry outside the scope, so only the unit match can pull the event in.
        let mut e = ev(pid, 1, open(path));
        e.proc.unit = unit.map(str::to_owned);
        e.proc.system_unit = system_unit.map(str::to_owned);
        r.record(&e);
    };
    // A genuine sshd.service process (recorded system unit) is collected.
    rec(
        5555,
        Some("sshd.service"),
        Some("system.slice/sshd.service"),
        "/genuine",
    );
    // A user unit whose label is sshd.service but has no system unit is NOT collected.
    rec(6666, Some("sshd.service"), None, "/userleaf");
    let a = trace(&r, "inc-u-1-1", all());
    assert!(a.ok);
    let paths: Vec<String> = events(&a)
        .iter()
        .map(|e| e["event"]["path"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paths, ["/genuine"]);
}

#[test]
fn proc_info_only_for_the_incidents_pids() {
    let t = tmp("procscope");
    let r = registry(&t, Limits::default()).with_proc_root(t.0.join("noproc"));
    r.open(opened("inc-x-1-1", 4242));
    let q = |pid| Query::ProcInfo { pid: Some(pid) };
    assert!(r.query("inc-x-1-1", &q(4242)).ok);
    assert!(r.query("inc-x-1-1", &q(100)).ok, "an ancestor");
    assert_eq!(
        r.query("inc-x-1-1", &q(999)).error.unwrap().code,
        ErrorCode::Denied
    );
    // A child seen after the incident opened joins its tree.
    r.record(&ev(5000, 4242, EventKind::Exit));
    assert!(r.query("inc-x-1-1", &q(5000)).ok);
    let a = r.query("inc-x-1-1", &Query::ProcInfo { pid: None });
    assert_eq!(
        a.result.unwrap()["exited"],
        true,
        "gone from /proc: says so"
    );
}

#[test]
fn store_records_the_tree_with_the_minutes_before_and_is_deleted() {
    let t = tmp("store");
    let r = registry(&t, Limits::default());
    r.record(&ev(4242, 100, open("/srv/app/before")));
    r.record(&ev(7777, 1, open("/other/process")));
    r.open(opened("inc-x-1-1", 4242));
    let dir = t.0.join("store/inc-x-1-1");
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    let mode = std::fs::metadata(dir.join("trace.jsonl"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    r.record(&ev(4243, 4242, open("/etc/passwd")));
    r.record(&ev(8888, 1, open("/unrelated")));
    let a = trace(&r, "inc-x-1-1", all());
    assert!(a.ok);
    let paths: Vec<String> = events(&a)
        .iter()
        .map(|e| e["event"]["path"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paths, ["/srv/app/before", "/etc/passwd"]);
    assert!(a.redactions >= 2, "cmdline tokens redacted");
    assert!(!serde_json::to_string(&a).unwrap().contains("hunter2"));

    let filtered = trace(
        &r,
        "inc-x-1-1",
        Query::TraceQuery {
            pid: Some(4243),
            kind: Some("open".into()),
            since: None,
            until: None,
            path_prefix: Some("/etc/".into()),
            cursor: None,
            limit: None,
        },
    );
    assert_eq!(events(&filtered).len(), 1);

    r.close("inc-x-1-1").unwrap();
    assert!(!dir.exists());
}

#[test]
fn trace_pages() {
    let t = tmp("pages");
    let r = registry(&t, Limits::default());
    r.open(opened("inc-x-1-1", 4242));
    for i in 0..5 {
        r.record(&ev(4242, 100, open(&format!("/f{i}"))));
    }
    let page = |cursor| {
        trace(
            &r,
            "inc-x-1-1",
            Query::TraceQuery {
                pid: None,
                kind: None,
                since: None,
                until: None,
                path_prefix: None,
                cursor,
                limit: Some(2),
            },
        )
    };
    let a = page(None);
    assert_eq!(events(&a).len(), 2);
    let next = a.result.unwrap()["next_cursor"].as_u64().unwrap();
    let b = page(Some(next));
    assert_eq!(events(&b)[0]["event"]["path"], "/f2");
}

#[test]
fn budgets() {
    let t = tmp("budget");
    let r = registry(
        &t,
        Limits {
            requests: 2,
            ..Limits::default()
        },
    );
    r.open(opened("inc-x-1-1", 4242));
    let q = Query::FsStat { path: "/".into() };
    assert!(r.query("inc-x-1-1", &q).ok);
    let a = r.query("inc-x-1-1", &q);
    assert_eq!(a.budget.requests_left, 0);
    assert_eq!(
        r.query("inc-x-1-1", &q).error.unwrap().code,
        ErrorCode::Budget
    );

    let r = registry(
        &t,
        Limits {
            bytes: 300,
            ..Limits::default()
        },
    );
    r.open(opened("inc-x-1-2", 4242));
    let a = r.query("inc-x-1-2", &q);
    assert!(a.ok);
    assert!(a.budget.bytes_left < 300);
    let list = Query::FsList {
        path: "/".into(),
        offset: None,
        limit: None,
    };
    assert_eq!(
        r.query("inc-x-1-2", &list).error.unwrap().code,
        ErrorCode::Budget
    );
}

#[test]
fn off_answers_off_and_keeps_nothing() {
    let t = tmp("off");
    let settings = Settings {
        access: EvidenceAccess::Off,
        ..Settings::default()
    };
    let r = Registry::new(&settings, t.0.join("store"), Limits::default());
    r.record(&ev(4242, 100, open("/x")));
    r.open(opened("inc-x-1-1", 4242));
    assert!(!t.0.join("store").exists());
    let a = r.query("inc-x-1-1", &Query::FsStat { path: "/".into() });
    assert_eq!(a.error.unwrap().code, ErrorCode::Off);
}

#[test]
fn expiry_and_restart_delete_stores() {
    let t = tmp("expiry");
    let r = registry(
        &t,
        Limits {
            max_age: Duration::ZERO,
            ..Limits::default()
        },
    );
    r.open(opened("inc-x-1-1", 4242));
    let dir = t.0.join("store/inc-x-1-1");
    assert!(dir.exists());
    std::thread::sleep(Duration::from_millis(2));
    r.tick();
    assert!(!dir.exists());
    assert!(!r.is_open("inc-x-1-1"));

    let r = registry(&t, Limits::default());
    r.open(opened("inc-x-1-2", 4242));
    assert!(t.0.join("store/inc-x-1-2").exists());
    drop(r);
    let _r = registry(&t, Limits::default());
    assert!(
        !t.0.join("store/inc-x-1-2").exists(),
        "a new run wipes leftovers"
    );
}

#[test]
fn oldest_incident_makes_room_and_ids_are_not_paths() {
    let t = tmp("maxopen");
    let r = registry(
        &t,
        Limits {
            max_open: 2,
            ..Limits::default()
        },
    );
    r.open(opened("inc-x-1-1", 10));
    std::thread::sleep(Duration::from_millis(2));
    r.open(opened("inc-x-1-2", 11));
    r.open(opened("inc-x-1-3", 12));
    assert!(!r.is_open("inc-x-1-1"));
    assert!(r.is_open("inc-x-1-3"));
    r.open(opened("../../etc", 13));
    assert!(!r.is_open("../../etc"));
}

#[test]
fn store_size_is_bounded() {
    let t = tmp("cap");
    let r = registry(
        &t,
        Limits {
            store_bytes: 600,
            ..Limits::default()
        },
    );
    r.open(opened("inc-x-1-1", 4242));
    for i in 0..20 {
        r.record(&ev(4242, 100, open(&format!("/f{i}"))));
    }
    let a = trace(&r, "inc-x-1-1", all());
    let v = a.result.unwrap();
    assert!(v["events_dropped_store_full"].as_u64().unwrap() > 0);
    assert!(
        std::fs::metadata(t.0.join("store/inc-x-1-1/trace.jsonl"))
            .unwrap()
            .len()
            <= 600
    );
}

#[test]
fn results_fit_the_wire() {
    let mut v = json!({"entries": vec!["x".repeat(500); 400], "data": "y".repeat(100_000)});
    assert!(fit(&mut v));
    assert!(serde_json::to_vec(&v).unwrap().len() <= MAX_RESULT_BYTES);
}
