//! `fs_stat`, `fs_list`, `fs_read`, `fs_grep`: read-only, regular files only, every path
//! classified after resolution.

use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use nyren_proto::ErrorCode;
use regex::RegexBuilder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::policy::{Class, Policy, resolve};

pub type Fail = (ErrorCode, String);

pub const READ_MAX: u32 = 32 * 1024;
const LIST_MAX: u32 = 200;
const GREP_MATCHES_MAX: u32 = 200;
const GREP_FILES: u32 = 2_000;
const GREP_BYTES: u64 = 64 * 1024 * 1024;
const GREP_TIME: Duration = Duration::from_secs(2);
const GREP_DEPTH: usize = 8;
const GREP_LINE: usize = 256;
/// Binary files at most this big come back as hex; bigger ones as metadata and sha256.
const BINARY_HEX_MAX: u64 = 4 * 1024;
const HASH_MAX: u64 = 256 * 1024 * 1024;
const SNIFF: usize = 8 * 1024;

pub struct Ctx<'a> {
    pub policy: &'a Policy,
    /// The frozen target's uid: its own shell history is readable.
    pub target_uid: Option<u32>,
}

fn io_fail(e: io::Error) -> Fail {
    match e.kind() {
        io::ErrorKind::NotFound => (ErrorCode::NotFound, e.to_string()),
        _ => (ErrorCode::Io, e.to_string()),
    }
}

impl Ctx<'_> {
    /// Resolves and classifies a requested path (lexical and canonical form).
    fn check(&self, requested: &str) -> Result<(PathBuf, Metadata, Class), Fail> {
        let (lexical, canonical) = resolve(requested).map_err(|e| {
            if e.contains("No such file") {
                (ErrorCode::NotFound, e)
            } else {
                (ErrorCode::Invalid, e)
            }
        })?;
        let meta = std::fs::symlink_metadata(&canonical).map_err(io_fail)?;
        let owner = Some(meta.uid());
        let mut class = Class::Allow;
        for p in [&lexical, &canonical] {
            match self.policy.classify(p, owner, self.target_uid) {
                Class::Deny(why) => return Err((ErrorCode::Denied, why)),
                Class::MetadataOnly(why) => class = Class::MetadataOnly(why),
                Class::Allow => {}
            }
        }
        Ok((canonical, meta, class))
    }

    pub fn stat(&self, requested: &str) -> Result<Value, Fail> {
        let (canonical, meta, class) = self.check(requested)?;
        let mut v = describe(&canonical, &meta);
        if canonical != Path::new(requested) {
            v["requested"] = json!(requested);
        }
        if let Class::MetadataOnly(why) = class {
            v["content"] = json!(format!("metadata only: {why}"));
        }
        Ok(v)
    }

    pub fn list(&self, requested: &str, offset: u32, limit: u32) -> Result<(Value, bool), Fail> {
        let (dir, meta, _) = self.check(requested)?;
        if !meta.is_dir() {
            return Err((
                ErrorCode::Invalid,
                format!("{} is not a directory", dir.display()),
            ));
        }
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .map_err(io_fail)?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();
        names.sort();
        let limit = limit.clamp(1, LIST_MAX) as usize;
        let total = names.len();
        let entries: Vec<Value> = names
            .iter()
            .skip(offset as usize)
            .take(limit)
            .map(|n| {
                let p = dir.join(n);
                match std::fs::symlink_metadata(&p) {
                    Ok(m) => {
                        let mut v = describe(&p, &m);
                        v["access"] =
                            json!(
                                match self.policy.classify(&p, Some(m.uid()), self.target_uid) {
                                    Class::Allow => "ok",
                                    Class::MetadataOnly(_) => "metadata_only",
                                    Class::Deny(_) => "denied",
                                }
                            );
                        v
                    }
                    Err(e) => json!({"path": p, "error": e.to_string()}),
                }
            })
            .collect();
        let end = offset as usize + entries.len();
        let mut v = json!({"path": dir, "total": total, "entries": entries});
        if end < total {
            v["next_offset"] = json!(end);
        }
        Ok((v, false))
    }

    pub fn read(&self, requested: &str, offset: u64, len: u32) -> Result<(Value, bool), Fail> {
        let (path, meta, class) = self.check(requested)?;
        if !meta.is_file() {
            return Err((
                ErrorCode::Invalid,
                format!("{} is not a regular file", path.display()),
            ));
        }
        let mut f = open_checked(&path, &meta).map_err(io_fail)?;
        let mut v = describe(&path, &meta);
        if let Class::MetadataOnly(why) = class {
            v["sha256"] = json!(sha256(&mut f, meta.len()));
            v["content"] = json!(format!("withheld, metadata only: {why}"));
            return Ok((v, false));
        }
        let mut head = vec![0; SNIFF.min(meta.len() as usize)];
        f.read_exact(&mut head).map_err(io_fail)?;
        if head.contains(&0) {
            v["binary"] = json!(true);
            if meta.len() <= BINARY_HEX_MAX {
                v["hex"] = json!(hex(&head));
            } else {
                v["sha256"] = json!(sha256(&mut f, meta.len()));
                v["content"] = json!(format!(
                    "withheld: binary file over {BINARY_HEX_MAX} bytes, metadata and sha256 only"
                ));
            }
            return Ok((v, false));
        }
        let len = len.clamp(1, READ_MAX) as u64;
        f.seek(SeekFrom::Start(offset)).map_err(io_fail)?;
        let mut buf = Vec::with_capacity(len as usize);
        f.take(len).read_to_end(&mut buf).map_err(io_fail)?;
        let end = offset + buf.len() as u64;
        v["offset"] = json!(offset);
        v["eof"] = json!(end >= meta.len());
        v["binary"] = json!(false);
        v["data"] = json!(String::from_utf8_lossy(&buf));
        Ok((v, end < meta.len()))
    }

    pub fn grep(&self, requested: &str, pattern: &str, max: u32) -> Result<(Value, bool), Fail> {
        let re = RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .dfa_size_limit(1 << 20)
            .build()
            .map_err(|e| (ErrorCode::Invalid, format!("pattern: {e}")))?;
        let (root, meta, _) = self.check(requested)?;
        let max = max.clamp(1, GREP_MATCHES_MAX) as usize;
        let mut g = Grep {
            ctx: self,
            re,
            dev: meta.dev(),
            start: Instant::now(),
            matches: Vec::new(),
            max,
            files: 0,
            bytes: 0,
            skipped: 0,
            stopped: None,
        };
        g.walk(&root, &meta, 0);
        let stopped = g.stopped;
        Ok((
            json!({
                "path": root,
                "matches": g.matches,
                "files_scanned": g.files,
                "bytes_scanned": g.bytes,
                "skipped_by_policy": g.skipped,
                "stopped_by": stopped,
            }),
            stopped.is_some(),
        ))
    }
}

struct Grep<'a> {
    ctx: &'a Ctx<'a>,
    re: regex::Regex,
    dev: u64,
    start: Instant,
    matches: Vec<Value>,
    max: usize,
    files: u32,
    bytes: u64,
    skipped: u32,
    stopped: Option<&'static str>,
}

impl Grep<'_> {
    fn walk(&mut self, path: &Path, meta: &Metadata, depth: usize) {
        if self.stopped.is_some() {
            return;
        }
        if self.start.elapsed() > GREP_TIME {
            self.stopped = Some("time");
            return;
        }
        if meta.dev() != self.dev || meta.file_type().is_symlink() {
            return;
        }
        if let Class::Deny(_) | Class::MetadataOnly(_) =
            self.ctx
                .policy
                .classify(path, Some(meta.uid()), self.ctx.target_uid)
        {
            self.skipped += 1;
            return;
        }
        if meta.is_dir() {
            if depth >= GREP_DEPTH {
                return;
            }
            let Ok(rd) = std::fs::read_dir(path) else {
                return;
            };
            let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                if let Ok(m) = std::fs::symlink_metadata(&p) {
                    self.walk(&p, &m, depth + 1);
                }
            }
        } else if meta.is_file() {
            self.file(path, meta);
        }
    }

    fn file(&mut self, path: &Path, meta: &Metadata) {
        if self.files >= GREP_FILES {
            self.stopped = Some("files");
            return;
        }
        if self.bytes >= GREP_BYTES {
            self.stopped = Some("bytes");
            return;
        }
        let Ok(f) = open_checked(path, meta) else {
            return;
        };
        self.files += 1;
        let mut buf = Vec::new();
        let left = GREP_BYTES - self.bytes;
        if f.take(left).read_to_end(&mut buf).is_err() {
            return;
        }
        self.bytes += buf.len() as u64;
        if buf[..buf.len().min(SNIFF)].contains(&0) {
            return;
        }
        let text = String::from_utf8_lossy(&buf);
        for (i, line) in text.lines().enumerate() {
            if self.re.is_match(line) {
                let mut l = line.to_owned();
                cut(&mut l, GREP_LINE);
                self.matches
                    .push(json!({"path": path, "line_no": i + 1, "line": l}));
                if self.matches.len() >= self.max {
                    self.stopped = Some("matches");
                    return;
                }
            }
        }
    }
}

/// Opens a regular file read-only without following a symlink, without blocking and without
/// touching its atime, and checks it is the inode that was classified.
pub fn open_checked(path: &Path, meta: &Metadata) -> io::Result<File> {
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let base = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let open = |flags| {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
    };
    #[cfg(target_os = "linux")]
    let f = match open(base | libc::O_NOATIME) {
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => open(base),
        r => r,
    }?;
    #[cfg(not(target_os = "linux"))]
    let f = open(base)?;
    let now = f.metadata()?;
    if now.dev() != meta.dev() || now.ino() != meta.ino() || !now.is_file() {
        return Err(io::Error::other("file changed while it was checked"));
    }
    Ok(f)
}

pub fn sha256(f: &mut File, size: u64) -> Option<String> {
    if size > HASH_MAX {
        return None;
    }
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut h = Sha256::new();
    io::copy(&mut f.take(HASH_MAX), &mut h).ok()?;
    Some(hex(&h.finalize()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

fn kind(m: &Metadata) -> &'static str {
    let t = m.file_type();
    if t.is_dir() {
        "dir"
    } else if t.is_file() {
        "file"
    } else if t.is_symlink() {
        "symlink"
    } else {
        "other"
    }
}

pub fn rfc3339_secs(secs: i64) -> String {
    let t = UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64);
    humantime::format_rfc3339_seconds(t).to_string()
}

fn describe(path: &Path, m: &Metadata) -> Value {
    let mut v = json!({
        "path": path,
        "type": kind(m),
        "size": m.len(),
        "mode": format!("{:o}", m.mode() & 0o7777),
        "uid": m.uid(),
        "gid": m.gid(),
        "mtime": rfc3339_secs(m.mtime()),
        "ctime": rfc3339_secs(m.ctime()),
    });
    if m.file_type().is_symlink()
        && let Ok(t) = std::fs::read_link(path)
    {
        v["link"] = json!(t);
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn tmp() -> Tmp {
        let d = std::env::temp_dir().join(format!(
            "nyren-evidence-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Canonical: macOS's temp dir is behind a symlink.
        Tmp(std::fs::canonicalize(&d).unwrap())
    }

    fn ctx(p: &Policy) -> Ctx<'_> {
        Ctx {
            policy: p,
            target_uid: None,
        }
    }

    #[test]
    fn symlink_and_dotdot_escapes_are_denied() {
        let t = tmp();
        let d = &t.0;
        std::fs::create_dir_all(d.join(".aws")).unwrap();
        std::fs::write(d.join(".aws/credentials"), "x").unwrap();
        std::fs::write(d.join("ok.txt"), "hello").unwrap();
        symlink(d.join(".aws/credentials"), d.join("innocent.txt")).unwrap();
        symlink(d.join(".aws"), d.join("dir")).unwrap();
        let p = Policy::default();
        let c = ctx(&p);
        let s = |p: &Path| p.to_str().unwrap().to_owned();
        assert_eq!(
            c.read(&s(&d.join("innocent.txt")), 0, 100).unwrap_err().0,
            ErrorCode::Denied
        );
        assert_eq!(
            c.read(&s(&d.join("dir/credentials")), 0, 100)
                .unwrap_err()
                .0,
            ErrorCode::Denied
        );
        let dotdot = format!("{}/x/../.aws/credentials", s(d));
        std::fs::create_dir_all(d.join("x")).unwrap();
        assert_eq!(c.read(&dotdot, 0, 100).unwrap_err().0, ErrorCode::Denied);
        assert_eq!(
            c.read("relative/path", 0, 1).unwrap_err().0,
            ErrorCode::Invalid
        );
        let (v, _) = c.read(&s(&d.join("ok.txt")), 0, 100).unwrap();
        assert_eq!(v["data"], "hello");
        assert_eq!(
            c.read(&s(&d.join("nope")), 0, 1).unwrap_err().0,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn fifo_is_refused_before_open() {
        let t = tmp();
        let f = t.0.join("fifo");
        let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
        // SAFETY: mkfifo with a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let p = Policy::default();
        // Would block forever if it were opened for reading without O_NONBLOCK.
        let e = ctx(&p).read(f.to_str().unwrap(), 0, 10).unwrap_err();
        assert_eq!(e.0, ErrorCode::Invalid);
    }

    #[test]
    fn ranged_read_and_binary_and_metadata_only() {
        let t = tmp();
        let d = &t.0;
        std::fs::write(d.join("a.txt"), "0123456789").unwrap();
        std::fs::write(d.join("small.bin"), [0u8, 1, 2]).unwrap();
        std::fs::write(d.join("big.bin"), vec![0u8; 10_000]).unwrap();
        std::fs::write(d.join("app.sqlite"), "SQLite format 3").unwrap();
        let p = Policy::default();
        let c = ctx(&p);
        let s = |n: &str| d.join(n).to_str().unwrap().to_owned();
        let (v, more) = c.read(&s("a.txt"), 2, 3).unwrap();
        assert_eq!(
            (v["data"].as_str(), v["eof"].as_bool(), more),
            (Some("234"), Some(false), true)
        );
        let (v, _) = c.read(&s("small.bin"), 0, 100).unwrap();
        assert_eq!(v["hex"], "000102");
        let (v, _) = c.read(&s("big.bin"), 0, 100).unwrap();
        assert!(v.get("data").is_none() && v.get("hex").is_none());
        assert_eq!(v["sha256"].as_str().unwrap().len(), 64);
        let (v, _) = c.read(&s("app.sqlite"), 0, 100).unwrap();
        assert!(v.get("data").is_none());
        assert!(v["content"].as_str().unwrap().starts_with("withheld"));
    }

    #[test]
    fn grep_skips_denied_and_stops_at_max() {
        let t = tmp();
        let d = &t.0;
        std::fs::create_dir_all(d.join(".kube")).unwrap();
        std::fs::write(d.join(".kube/config"), "needle\n").unwrap();
        std::fs::write(d.join("a.txt"), "needle\nhay\nneedle\nneedle\n").unwrap();
        symlink(d.join(".kube/config"), d.join("link")).unwrap();
        let p = Policy::default();
        let (v, stopped) = ctx(&p).grep(d.to_str().unwrap(), "need", 2).unwrap();
        let m = v["matches"].as_array().unwrap();
        assert_eq!(m.len(), 2);
        assert!(
            m.iter()
                .all(|x| x["path"].as_str().unwrap().ends_with("a.txt"))
        );
        assert!(stopped);
        assert_eq!(v["stopped_by"], "matches");
        assert_eq!(v["skipped_by_policy"], 1);
    }

    #[test]
    fn list_marks_access() {
        let t = tmp();
        let d = &t.0;
        std::fs::write(d.join("x.pem"), "k").unwrap();
        std::fs::write(d.join("y.txt"), "k").unwrap();
        let p = Policy::default();
        let (v, _) = ctx(&p).list(d.to_str().unwrap(), 0, 10).unwrap();
        let e = v["entries"].as_array().unwrap();
        assert_eq!(e[0]["access"], "denied");
        assert_eq!(e[1]["access"], "ok");
    }
}
