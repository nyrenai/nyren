//! Real pidfds and the real /proc against a `sleep` child. Linux only; from the worktree root:
//! docker run --rm -v "$PWD":/w -w /w -e CARGO_TARGET_DIR=/w/target/linux rust:latest cargo test -p contain
//! Fixtures sit next to the test binary, never in /tmp: nyrend's boat profile freezes /tmp execs.
//! The cgroup test needs a writable cgroup v2 and skips without one; to run it, add
//! `--privileged --cgroupns=private` to that docker run.
#![cfg(target_os = "linux")]

use std::os::unix::fs::symlink;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;
use std::{fs, thread};

use contain::{Config, Contain, Target, Verdict};

/// Waits (up to ~2s) until /proc/<pid>/comm settles to `comm`, i.e. the child has finished
/// exec'ing. `freeze` reads comm and exe, which are not stable until then; waiting on that
/// observable state — not on a fixed sleep — is what keeps these tests from racing exec.
fn execed(pid: i32, comm: &str) -> bool {
    for _ in 0..200 {
        if fs::read_to_string(format!("/proc/{pid}/comm"))
            .unwrap_or_default()
            .trim_end()
            == comm
        {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

fn sleeper() -> (Child, i32) {
    let child = Command::new("sleep").arg("60").spawn().unwrap();
    let pid = child.id() as i32;
    assert!(execed(pid, "sleep"), "sleep did not exec");
    (child, pid)
}

fn target(pid: i32, comm: &str) -> Target {
    Target {
        pid: Some(pid),
        comm: Some(comm.into()),
        unit: None,
        start: None,
    }
}

/// An empty dir next to the test binary.
fn fixture(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let dir = exe
        .parent()
        .unwrap()
        .join(format!("contain-linux-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Waits until /proc/<pid>/stat does (or doesn't) say stopped ('T').
fn stopped(pid: i32, want: bool) -> bool {
    for _ in 0..200 {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.chars().next());
        if (state == Some('T')) == want {
            return true;
        }
        thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn freeze_thaw_freeze_kill_a_real_process() {
    let (mut child, pid) = sleeper();
    let mut c = Contain::new(Config::default());

    let r = c.freeze("i0", &target(pid, "bash"));
    assert!(r.is_err(), "{r:?}");
    assert!(stopped(pid, false));

    c.freeze("i1", &target(pid, "sleep")).unwrap();
    assert!(stopped(pid, true));
    c.act("i1", Verdict::Thaw, None).unwrap();
    assert!(stopped(pid, false));

    c.freeze("i2", &target(pid, "sleep")).unwrap();
    assert!(stopped(pid, true));
    c.act("i2", Verdict::Kill, Some(&target(pid, "sleep")))
        .unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
}

#[test]
fn a_held_pidfd_never_signals_whoever_gets_the_pid_next() {
    let (mut child, pid) = sleeper();
    let mut c = Contain::new(Config::default());
    c.freeze("i1", &target(pid, "sleep")).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let r = c.act("i1", Verdict::Kill, None);
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn kill_ends_a_cgroup_frozen_process() {
    let root = Path::new("/sys/fs/cgroup");
    let slice = root.join("system.slice");
    let made_slice = fs::create_dir(&slice).is_ok();
    let unit = format!("contain-test-{}.service", std::process::id());
    let dir = slice.join(&unit);
    if let Err(e) = fs::create_dir(&dir) {
        println!("skipping: no writable cgroup v2 ({e})");
        if made_slice {
            let _ = fs::remove_dir(&slice);
        }
        return;
    }
    let (mut child, pid) = sleeper();
    let moved = fs::write(dir.join("cgroup.procs"), pid.to_string());
    let mut c = Contain::new(Config {
        cgroup_root: root.into(),
        ..Config::default()
    });
    let t = Target {
        pid: Some(pid),
        comm: Some("sleep".into()),
        unit: Some(unit.clone()),
        start: None,
    };
    let frozen = c.freeze("i1", &t);
    let knob = fs::read_to_string(dir.join("cgroup.freeze")).unwrap_or_default();
    let killed = c.act("i1", Verdict::Kill, None);

    // End the child and remove the cgroup whatever happened, then assert.
    let mut status = None;
    for _ in 0..300 {
        if let Ok(Some(s)) = child.try_wait() {
            status = Some(s);
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    if status.is_none() {
        let _ = fs::write(dir.join("cgroup.freeze"), "0");
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir(&dir);
    if made_slice {
        let _ = fs::remove_dir(&slice);
    }

    moved.unwrap();
    assert!(frozen.is_ok(), "{frozen:?}");
    assert_eq!(knob.trim(), "1");
    assert!(killed.is_ok(), "{killed:?}");
    assert_eq!(status.and_then(|s| s.signal()), Some(9));
}

#[test]
fn a_core_binary_is_matched_by_its_inode() {
    // A fake root whose /usr/sbin/sshd is the real sleep. Run through a link of that name, the
    // child's comm is "sshd" and its exe link reads sleep's path, not a pin: only the inode
    // stat finds through /proc/<pid>/exe can match.
    let (mut probe, pid) = sleeper();
    let sleep = fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    probe.kill().unwrap();
    probe.wait().unwrap();
    let root = fixture("root");
    let sshd = root.join("usr/sbin/sshd");
    fs::create_dir_all(sshd.parent().unwrap()).unwrap();
    symlink(&sleep, &sshd).unwrap();
    let mut child = Command::new(&sshd).arg("60").spawn().unwrap();
    let pid = child.id() as i32;
    // Wait for the exec through the sshd-named link so comm is "sshd" and the exe link resolves
    // before the freeze reads them (otherwise the check races the exec under load).
    assert!(execed(pid, "sshd"), "sshd link did not exec");

    let mut c = Contain::new(Config {
        root: root.clone(),
        ..Config::default()
    });
    let refused = c.freeze("i1", &target(pid, "sshd"));
    // Where /usr/sbin/sshd isn't sleep, the same process is an impostor.
    fs::remove_file(&sshd).unwrap();
    fs::write(&sshd, "").unwrap();
    let mut c = Contain::new(Config {
        root: root.clone(),
        ..Config::default()
    });
    let frozen = c.freeze("i2", &target(pid, "sshd"));
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&root);

    let r = refused.unwrap_err().0;
    assert!(r.contains("protected process"), "{r}");
    assert!(frozen.is_ok(), "{frozen:?}");
}

#[test]
fn a_child_shares_our_mount_namespace() {
    // A fake /proc whose ns/mnt links lead to the real ones, for a child whose exe reads like an
    // upgraded sshd's: only the real namespaces being equal protects it.
    let (mut child, pid) = sleeper();
    let me = std::process::id();
    let proc = fixture("proc");
    let dir = proc.join(pid.to_string());
    fs::create_dir_all(dir.join("ns")).unwrap();
    fs::create_dir_all(proc.join(format!("{me}/ns"))).unwrap();
    fs::write(dir.join("comm"), "sshd\n").unwrap();
    fs::write(dir.join("cgroup"), "0::/\n").unwrap();
    symlink("/usr/sbin/sshd (deleted)", dir.join("exe")).unwrap();
    symlink(format!("/proc/{pid}/ns/mnt"), dir.join("ns/mnt")).unwrap();
    let ours = proc.join(format!("{me}/ns/mnt"));
    symlink(format!("/proc/{me}/ns/mnt"), &ours).unwrap();
    let cfg = Config {
        proc_root: proc.clone(),
        root: fixture("no-pins"),
        ..Config::default()
    };

    let refused = Contain::new(cfg.clone()).freeze("i1", &target(pid, "sshd"));
    // Our namespace unreadable: not the same, so the deleted path proves nothing.
    fs::remove_file(&ours).unwrap();
    let frozen = Contain::new(cfg.clone()).freeze("i2", &target(pid, "sshd"));
    let was_stopped = stopped(pid, true);
    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&proc);
    let _ = fs::remove_dir_all(&cfg.root);

    let r = refused.unwrap_err().0;
    assert!(r.contains("protected process"), "{r}");
    assert!(frozen.is_ok(), "{frozen:?}");
    assert!(was_stopped);
}
