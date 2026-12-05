//! `proc_info`: reads `/proc/<pid>` and nothing else. No ptrace, no `/proc/<pid>/mem`, no
//! signals: reading these files never resumes or changes a stopped or frozen process.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};

use crate::fs::{hex, rfc3339_secs};

const FDS: usize = 256;
const MAPS: usize = 256;
const CHAIN: usize = 32;
const EXE_HASH_MAX: u64 = 256 * 1024 * 1024;

pub fn proc_info(proc_root: &Path, pid: u32) -> Value {
    let dir = proc_root.join(pid.to_string());
    let Ok(stat) = fs::read_to_string(dir.join("stat")) else {
        return json!({"pid": pid, "exited": true, "note": "the process has exited; trace_query still has its history"});
    };
    let st = parse_stat(&stat);
    let status = fs::read_to_string(dir.join("status")).unwrap_or_default();
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|v| v.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
            .unwrap_or_default()
    };
    let cmdline = fs::read(dir.join("cmdline"))
        .map(|b| {
            b.split(|c| *c == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let link = |n: &str| {
        fs::read_link(dir.join(n))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    };
    let env_names: Vec<String> = fs::read(dir.join("environ"))
        .map(|b| {
            b.split(|c| *c == 0)
                .filter_map(|kv| kv.split(|c| *c == b'=').next())
                .filter(|k| !k.is_empty())
                .map(|k| String::from_utf8_lossy(k).into_owned())
                .collect()
        })
        .unwrap_or_default();
    let (fds, sockets) = fds(&dir);
    let cgroup = fs::read_to_string(dir.join("cgroup")).unwrap_or_default();
    let unit = cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .and_then(nyren_common::label_unit)
        .map(str::to_owned);
    let maps: Vec<Value> = fs::read_to_string(dir.join("maps"))
        .unwrap_or_default()
        .lines()
        .take(MAPS)
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            json!({"range": f.first(), "perms": f.get(1), "path": f.get(5..).map(|p| p.join(" "))})
        })
        .collect();
    json!({
        "pid": pid,
        "exited": false,
        "comm": st.comm,
        "state": st.state,
        "stopped": st.state == "T" || st.state == "t",
        "ppid": st.ppid,
        "start_time": start_time(proc_root, st.start_ticks),
        "cmdline": cmdline,
        "exe": link("exe"),
        "exe_sha256": exe_hash(&dir.join("exe")),
        "cwd": link("cwd"),
        "uid": field("Uid:"),
        "gid": field("Gid:"),
        "env_names": env_names,
        "fds": fds,
        "sockets": sockets,
        "maps": maps,
        "cgroup": cgroup.trim(),
        "unit": unit,
        "cgroup_frozen": cgroup_frozen(&cgroup),
        "parents": parents(proc_root, st.ppid),
        "children": children(proc_root, &dir),
    })
}

struct Stat {
    comm: String,
    state: String,
    ppid: u32,
    start_ticks: u64,
}

fn parse_stat(s: &str) -> Stat {
    let comm = s
        .find('(')
        .zip(s.rfind(')'))
        .map(|(a, b)| s[a + 1..b].to_owned())
        .unwrap_or_default();
    let rest: Vec<&str> = s
        .rsplit_once(") ")
        .map_or("", |(_, r)| r)
        .split_whitespace()
        .collect();
    Stat {
        comm,
        state: rest.first().copied().unwrap_or("").to_owned(),
        ppid: rest.get(1).and_then(|v| v.parse().ok()).unwrap_or(0),
        start_ticks: start_ticks(s).unwrap_or(0),
    }
}

/// Field 22 of a `/proc/<pid>/stat` line: the start time in clock ticks since boot. Exec keeps
/// it, pid reuse changes it. Fields are counted after the last `") "`, as comm may hold both.
pub fn start_ticks(stat: &str) -> Option<u64> {
    stat.rsplit_once(") ")?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

fn start_time(proc_root: &Path, ticks: u64) -> Option<String> {
    let btime: i64 = fs::read_to_string(proc_root.join("stat"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    // SAFETY: sysconf takes a plain integer.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    Some(rfc3339_secs(btime + (ticks / hz) as i64))
}

fn exe_hash(exe: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let f = fs::File::open(exe).ok()?;
    if f.metadata().ok()?.len() > EXE_HASH_MAX {
        return None;
    }
    let mut h = Sha256::new();
    std::io::copy(&mut f.take(EXE_HASH_MAX), &mut h).ok()?;
    Some(hex(&h.finalize()))
}

fn cgroup_frozen(cgroup: &str) -> Option<bool> {
    let path = cgroup.lines().find_map(|l| l.strip_prefix("0::"))?;
    let dir = format!("/sys/fs/cgroup{}", path.trim());
    // cgroup.events `frozen 1` reflects the EFFECTIVE freeze, including a freeze written on an
    // ancestor cgroup; a child's own cgroup.freeze stays 0 in that case. Fall back to the
    // cgroup.freeze knob if events is unavailable.
    if let Ok(events) = fs::read_to_string(format!("{dir}/cgroup.events")) {
        return Some(events.lines().any(|l| l.trim() == "frozen 1"));
    }
    let f = fs::read_to_string(format!("{dir}/cgroup.freeze")).ok()?;
    Some(f.trim() == "1")
}

fn fds(dir: &Path) -> (Vec<Value>, Vec<Value>) {
    let mut out = Vec::new();
    let mut inodes: HashMap<u64, String> = HashMap::new();
    let Ok(rd) = fs::read_dir(dir.join("fd")) else {
        return (out, Vec::new());
    };
    let mut fds: Vec<(u32, String)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let n: u32 = e.file_name().to_str()?.parse().ok()?;
            let t = fs::read_link(e.path()).ok()?.to_string_lossy().into_owned();
            Some((n, t))
        })
        .collect();
    fds.sort();
    for (n, t) in fds.into_iter().take(FDS) {
        if let Some(ino) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']'))
            && let Ok(i) = ino.parse()
        {
            inodes.insert(i, format!("fd {n}"));
        }
        out.push(json!({"fd": n, "target": t}));
    }
    let mut sockets = Vec::new();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        for line in fs::read_to_string(dir.join("net").join(proto))
            .unwrap_or_default()
            .lines()
            .skip(1)
        {
            let f: Vec<&str> = line.split_whitespace().collect();
            let Some(ino) = f.get(9).and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            if let Some(fd) = inodes.get(&ino) {
                sockets.push(json!({
                    "fd": fd,
                    "proto": proto,
                    "local": f.get(1).map(|a| addr(a)),
                    "peer": f.get(2).map(|a| addr(a)),
                    "state": f.get(3).map(|s| tcp_state(proto, s)),
                }));
            }
        }
    }
    for line in fs::read_to_string(dir.join("net/unix"))
        .unwrap_or_default()
        .lines()
        .skip(1)
    {
        let f: Vec<&str> = line.split_whitespace().collect();
        let Some(ino) = f.get(6).and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        if let Some(fd) = inodes.get(&ino) {
            sockets.push(json!({"fd": fd, "proto": "unix", "path": f.get(7)}));
        }
    }
    (out, sockets)
}

/// `0100007F:1F90` -> `127.0.0.1:8080`; IPv6 the same in four little-endian words.
fn addr(a: &str) -> String {
    let Some((ip, port)) = a.split_once(':') else {
        return a.to_owned();
    };
    let port = u16::from_str_radix(port, 16).unwrap_or(0);
    let bytes: Vec<u8> = (0..ip.len() / 2)
        .filter_map(|i| u8::from_str_radix(&ip[2 * i..2 * i + 2], 16).ok())
        .collect();
    let words: Vec<u8> = bytes
        .chunks(4)
        .flat_map(|w| w.iter().rev().copied())
        .collect();
    match words.len() {
        4 => format!("{}.{}.{}.{}:{port}", words[0], words[1], words[2], words[3]),
        16 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&words);
            format!("[{}]:{port}", std::net::Ipv6Addr::from(o))
        }
        _ => a.to_owned(),
    }
}

fn tcp_state(proto: &str, s: &str) -> String {
    if !proto.starts_with("tcp") {
        return s.to_owned();
    }
    match s {
        "01" => "established",
        "02" => "syn_sent",
        "03" => "syn_recv",
        "04" => "fin_wait1",
        "05" => "fin_wait2",
        "06" => "time_wait",
        "07" => "close",
        "08" => "close_wait",
        "09" => "last_ack",
        "0A" => "listen",
        "0B" => "closing",
        _ => s,
    }
    .to_owned()
}

fn parents(proc_root: &Path, mut ppid: u32) -> Vec<Value> {
    let mut out = Vec::new();
    while ppid > 0 && out.len() < CHAIN {
        let d = proc_root.join(ppid.to_string());
        let Ok(stat) = fs::read_to_string(d.join("stat")) else {
            break;
        };
        let st = parse_stat(&stat);
        let exe = fs::read_link(d.join("exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        out.push(json!({"pid": ppid, "comm": st.comm, "exe": exe}));
        ppid = st.ppid;
    }
    out
}

fn children(proc_root: &Path, dir: &Path) -> Vec<Value> {
    let mut pids: Vec<u32> = fs::read_dir(dir.join("task"))
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .filter_map(|e| fs::read_to_string(e.path().join("children")).ok())
        .flat_map(|s| {
            s.split_whitespace()
                .filter_map(|p| p.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids.into_iter()
        .take(CHAIN)
        .map(|p| {
            let comm =
                fs::read_to_string(proc_root.join(p.to_string()).join("comm")).unwrap_or_default();
            json!({"pid": p, "comm": comm.trim()})
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_spaces_in_comm() {
        let s = "4242 (my (odd) proc) T 77 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 123456 1000 10";
        let st = parse_stat(s);
        assert_eq!(
            (st.comm.as_str(), st.state.as_str(), st.ppid, st.start_ticks),
            ("my (odd) proc", "T", 77, 123456)
        );
        assert_eq!(start_ticks("4242 (x) S 1 4242"), None);
    }

    #[test]
    fn addresses() {
        assert_eq!(addr("0100007F:1F90"), "127.0.0.1:8080");
        assert_eq!(addr("00000000000000000000000001000000:0050"), "[::1]:80");
    }

    #[test]
    fn exited_process() {
        let v = proc_info(Path::new("/nonexistent-proc"), 4242);
        assert_eq!(v["exited"], true);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn own_process() {
        let v = proc_info(Path::new("/proc"), std::process::id());
        assert_eq!(v["exited"], false);
        assert!(v["exe_sha256"].as_str().is_some_and(|h| h.len() == 64));
        assert!(
            v["env_names"]
                .as_array()
                .unwrap()
                .iter()
                .all(|n| !n.as_str().unwrap().contains('='))
        );
        assert!(!v["fds"].as_array().unwrap().is_empty());
        assert!(!v["parents"].as_array().unwrap().is_empty());
    }
}
