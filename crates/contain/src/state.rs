//! The on-disk record of what the executor holds, so a restarted nyrend can take its holds
//! back instead of orphaning them. The file is written (atomically, fsync'd) BEFORE a hold
//! takes effect and rewritten when one is released, so a crash can only ever leave a record of
//! a target that is not yet (or no longer) held — which reconciliation drops, never signals.
//!
//! SECURITY: a record stores ONLY values nyren controls and has validated — a pid, its start
//! time (clock ticks), a cgroup inode, and names (incident id, unit) checked against a narrow
//! charset on write. It never stores the process's `comm`: comm is set by the process itself
//! (prctl) and may hold spaces, newlines or the field separator, so storing it in this line
//! format would be record injection — a held process could forge or corrupt lines and, via
//! "corrupt file moved aside", drop every legitimate record and orphan all holds on purpose.
//! Identity on re-adopt is pid + start time (unit: name + cgroup inode); the live comm is read
//! then, only for the protected-process check, never trusted from disk.
//!
//! Format: a one-line version header, then one whitespace-delimited record per line. Name
//! fields (incident id, unit name) are HEX-ENCODED, so every hold is always recordable —
//! including real systemd instance names (`foo@bar\x2dbaz.service`) — while the on-disk line
//! still contains only `[0-9a-f]` tokens that read back unambiguously and cannot inject. A
//! hand-rolled, versioned text format keeps the library free of a wire/serde dependency (see
//! Cargo.toml). A bad header or an unreadable file is moved aside and reported once (never
//! retried in a loop); a single unparseable line is dropped and counted, so one bad line can
//! never discard the rest.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const HEADER: &str = "nyren-held 1";

/// `O_NOFOLLOW` for the temp-file open. The daemon is Linux-only, but the crate still has to
/// compile on other platforms for development (`libc` is a Linux-only dependency), so fall back
/// to 0 (a no-op flag) off Linux.
#[cfg(target_os = "linux")]
fn o_nofollow() -> i32 {
    libc::O_NOFOLLOW
}
#[cfg(not(target_os = "linux"))]
fn o_nofollow() -> i32 {
    0
}
/// A hard cap on the file read in, so a bloated or hostile file cannot OOM the daemon at
/// startup before the per-record cap applies. Comfortably above MAX_RECORDS full-length lines.
const MAX_BYTES: u64 = 4 << 20;
/// A bound on how many holds we persist and take back, so an edited or runaway file cannot make
/// the daemon open an unbounded number of pidfds at startup (incident cap × per-incident cap).
pub(crate) const MAX_RECORDS: usize = 4096;
/// The longest a decoded name field (incident id, unit) may be; a line whose field decodes to
/// more is dropped (defends the parser, never the whole file). Systemd unit names and nyren
/// incident ids are well under this.
const NAME_MAX: usize = 512;

/// One held target as persisted. A pid-only incident writes one line per held pid (the primary
/// and each absorbed sibling share the incident id); a unit incident writes one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Record {
    /// A SIGSTOP'd process: its pid and start time (a reused pid has another). No comm: identity
    /// on re-adopt is pid + start, and a `None` start is never re-adopted (can't prove identity).
    Pid {
        incident: String,
        pid: i32,
        start: Option<u64>,
    },
    /// A frozen unit: the unit name and its cgroup inode at the freeze (a restarted unit gets a
    /// new inode, so a stale record never matches the new instance).
    Unit {
        incident: String,
        unit: String,
        cgroup_ino: u64,
    },
}

/// Lowercase-hex encoding of a name field: any bytes become a `[0-9a-f]` token, so the line
/// stays unambiguous and uninjectable whatever the name contains (spaces, newlines, `\x2d`).
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((b & 0xf) as u32, 16).unwrap());
    }
    out
}

/// Decodes a hex name token back to a bounded UTF-8 string; `None` if it is not even-length
/// hex, decodes to invalid UTF-8, or exceeds [`NAME_MAX`] (that line is then dropped).
fn dec(tok: &str) -> Option<String> {
    let bytes = tok.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) || bytes.len() / 2 > NAME_MAX {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    String::from_utf8(out).ok()
}

impl Record {
    pub(crate) fn incident(&self) -> &str {
        match self {
            Record::Pid { incident, .. } | Record::Unit { incident, .. } => incident,
        }
    }

    /// The line to write. Name fields are hex-encoded, so this never fails on content; a hold
    /// is always recordable (the caller treats only an I/O failure of the whole file as "this
    /// hold will not survive a restart").
    fn to_line(&self) -> String {
        match self {
            Record::Pid {
                incident,
                pid,
                start,
            } => {
                let s = start.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
                format!("pid {} {pid} {s}", enc(incident))
            }
            Record::Unit {
                incident,
                unit,
                cgroup_ino,
            } => format!("unit {} {} {cgroup_ino}", enc(incident), enc(unit)),
        }
    }

    fn parse(line: &str) -> Option<Record> {
        let mut f = line.split(' ');
        let kind = f.next()?;
        let incident = dec(f.next()?)?;
        match kind {
            "pid" => {
                let pid: i32 = f.next()?.parse().ok()?;
                let start = match f.next()? {
                    "-" => None,
                    v => Some(v.parse().ok()?),
                };
                if f.next().is_some() {
                    return None;
                }
                Some(Record::Pid {
                    incident,
                    pid,
                    start,
                })
            }
            "unit" => {
                let unit = dec(f.next()?)?;
                let cgroup_ino: u64 = f.next()?.parse().ok()?;
                if f.next().is_some() {
                    return None;
                }
                Some(Record::Unit {
                    incident,
                    unit,
                    cgroup_ino,
                })
            }
            _ => None,
        }
    }
}

/// The outcome of loading the state file.
#[derive(Default)]
pub(crate) struct Loaded {
    pub records: Vec<Record>,
    /// Lines past a valid header that did not parse (dropped individually), for reporting.
    pub dropped_lines: usize,
    /// Set when the whole file was unusable (bad header / unreadable) and moved here.
    pub moved_aside: Option<PathBuf>,
    /// The file is from a PREVIOUS boot (right format, different boot id): its `records` name
    /// holds that did not survive the reboot. They are NOT taken back (the processes are gone),
    /// but are reported as lost so the control plane sees the incidents' targets are running.
    pub from_prior_boot: bool,
}

/// Reads and parses the state file. A missing file is empty. A wrong header or an unreadable
/// file is moved aside (fail safe: reconciliation then holds nothing new, and nothing is ever
/// signalled from a file we cannot trust). With a valid header, each line is parsed on its own:
/// an unparseable line is dropped and counted, never discarding the others; reading stops at
/// `MAX_RECORDS`.
pub(crate) fn load(path: &Path, boot_id: &str) -> Loaded {
    let aside = || Loaded {
        moved_aside: Some(move_aside(path)),
        ..Default::default()
    };
    // Read raw bytes (not UTF-8) so one stray byte can't make the whole file "unreadable" and
    // orphan every legitimate hold; bounded so a bloated file can't OOM us.
    match fs::metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::default(),
        Err(_) => return aside(),
        Ok(m) if m.len() > MAX_BYTES => return aside(),
        Ok(_) => {}
    }
    let Ok(raw) = fs::read(path) else {
        return aside();
    };
    let mut lines = raw.split(|&b| b == b'\n');
    let header = lines.next().unwrap_or(b"");
    // Header is "nyren-held 1 <boot-id>". A matching boot id → take the holds back. A right-
    // format header with a DIFFERENT boot id → a previous boot's file: its holds died at the
    // reboot, so they are not taken back, but they are still reported (from_prior_boot) so the
    // control plane learns the incidents' targets are running again. A header that is not our
    // versioned format at all is corruption: move it aside.
    // Our format is exactly `HEADER` (no boot id) or `HEADER " " <boot-id>` — nothing else, so a
    // future version like "nyren-held 10" is corruption, not a prior boot.
    let our_format =
        header == HEADER.as_bytes() || header.starts_with(format!("{HEADER} ").as_bytes());
    let from_prior_boot = if header == header_line(boot_id).as_bytes() {
        false
    } else if our_format {
        true
    } else {
        return aside();
    };
    let mut records = Vec::new();
    let mut dropped_lines = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if records.len() >= MAX_RECORDS {
            dropped_lines += 1;
            continue;
        }
        match std::str::from_utf8(line).ok().and_then(Record::parse) {
            Some(r) => records.push(r),
            None => dropped_lines += 1,
        }
    }
    Loaded {
        records,
        dropped_lines,
        moved_aside: None,
        from_prior_boot,
    }
}

/// The header line for a given boot id: the version, then a space and the boot id when known.
/// Binding the file to the boot means a reboot's dead holds are never taken back.
fn header_line(boot_id: &str) -> String {
    if boot_id.is_empty() {
        HEADER.to_owned()
    } else {
        format!("{HEADER} {boot_id}")
    }
}

/// Renames the file aside to `.corrupt` (or removes it if that fails, so the next start never
/// loops on it). Returns where it went (or would have).
fn move_aside(path: &Path) -> PathBuf {
    let aside = path.with_extension("corrupt");
    if fs::rename(path, &aside).is_err() {
        let _ = fs::remove_file(path);
    }
    aside
}

/// Writes `records` to `path` atomically and durably: a 0600 temp file, fsync'd, renamed over
/// the target, then the directory fsync'd, so a crash leaves either the old file or the new one
/// whole — never a half-written one. Returns an error without touching `path` if it cannot
/// write; the caller then still applies the hold (containment first) and reports once that
/// this hold will not survive a restart.
pub(crate) fn save(path: &Path, records: &[Record], boot_id: &str) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = path.with_extension("tmp");
    let mut body = String::with_capacity(64 + records.len().min(MAX_RECORDS) * 40);
    body.push_str(&header_line(boot_id));
    body.push('\n');
    // Never write more than the reader accepts, so no hold is silently truncated on load. Hitting
    // this cap means something is pathologically wrong (thousands of live holds): warn loudly
    // rather than drop records without a trace.
    if records.len() > MAX_RECORDS {
        eprintln!(
            "nyrend: WARNING {} held records exceed the {} cap; {} will not be persisted",
            records.len(),
            MAX_RECORDS,
            records.len() - MAX_RECORDS
        );
    }
    for r in records.iter().take(MAX_RECORDS) {
        body.push_str(&r.to_line());
        body.push('\n');
    }
    // A fresh 0600 temp, never following a symlink and never inheriting an existing file's mode
    // (O_EXCL via create_new; remove any stale temp first).
    let _ = fs::remove_file(&tmp);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(o_nofollow())
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    // fsync the directory so the rename is durable; a failure here means we cannot promise the
    // write survives a crash, so report it as a write failure (the caller holds anyway).
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_name_bytes_round_trip_through_hex() {
        // '@' and a '\x2d' backslash escape (systemd instance names), a space, a newline and the
        // field separator: all survive, so a hold is always recordable and never injects.
        for s in [
            "i1",
            r"getty@tty\x2d1.service",
            r"foo@bar\x2dbaz.service",
            "has space",
            "nl\nand sep",
        ] {
            assert_eq!(dec(&enc(s)).as_deref(), Some(s), "{s:?}");
        }
    }

    #[test]
    fn save_load_round_trips_records_with_nasty_names() {
        let dir = std::env::temp_dir().join(format!("nyren-state-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("held.state");
        let recs = vec![
            Record::Pid {
                incident: "inc\n evil sep".into(),
                pid: 42,
                start: Some(9),
            },
            Record::Unit {
                incident: "i2".into(),
                unit: r"getty@tty\x2d1.service".into(),
                cgroup_ino: 7,
            },
        ];
        save(&path, &recs, "boot1").unwrap();
        let body = fs::read_to_string(&path).unwrap();
        // Header (with the boot id) plus hex-token lines only; no raw name bytes leak to disk.
        assert!(body.starts_with("nyren-held 1 boot1\n"));
        assert!(!body.contains("getty") && !body.contains("evil"));
        let loaded = load(&path, "boot1");
        assert!(loaded.moved_aside.is_none() && loaded.dropped_lines == 0);
        assert_eq!(loaded.records, recs);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_bad_header_moves_aside_but_a_bad_line_is_only_dropped() {
        let dir = std::env::temp_dir().join(format!("nyren-state-hdr-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("a.state");
        fs::write(&bad, "wrong header\npid 6931 1 1\n").unwrap();
        assert!(load(&bad, "").moved_aside.is_some());
        // A valid header with one unparseable line keeps the good records, drops the bad one.
        let good = dir.join("b.state");
        fs::write(
            &good,
            "nyren-held 1\npid 6931 1 1\nnonsense\npid 6932 2 2\n",
        )
        .unwrap();
        let l = load(&good, "");
        assert!(l.moved_aside.is_none() && l.records.len() == 2 && l.dropped_lines == 1);
        fs::remove_dir_all(&dir).ok();
    }
}
