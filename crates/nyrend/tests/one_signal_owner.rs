//! Build-failing guard for the "one owner" invariant: every SIGSTOP / SIGCONT / SIGKILL, every
//! pidfd signal, every `kill`/`pkill`/mutating `systemctl`, and every write to a cgroup freezer/
//! kill/procs knob must live in the ONE owner module (`crates/contain/src/lib.rs`). Nothing else
//! in the workspace's Rust may signal or thaw, so the resume/thaw gate can never be bypassed.
//!
//! LIMITS (stated honestly): this is a TEXTUAL backstop over Rust source. It cannot prove that a
//! caller passes a CHECKED identity to the owner's public primitives — that guarantee lives in
//! the primitives themselves (they verify pid+start and gate resume internally). It also does not
//! scan shell/other-language harnesses, and sufficiently obfuscated calls (a signal number built
//! arithmetically, a binary chosen through several indirections) can evade a text scan. It DOES
//! catch the ordinary ways to signal or write a freezer knob, including split and aliased forms.
//!
//! An intentional exception must carry `// one-owner-exempt: <reason>` on its line; every
//! exemption found is printed so a new one surfaces in review.

use std::path::{Path, PathBuf};

/// The one module allowed to signal or write a freezer knob.
const OWNER: &str = "crates/contain/src/lib.rs";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

/// The code part of a line (before a real `//` comment — one whose preceding text has an even
/// number of `"`, so a `//` inside a string literal does not truncate the scan).
fn code_of(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quotes = 0usize;
    let mut i = 0;
    while i + 1 < bytes.len() {
        match bytes[i] {
            b'"' => quotes += 1,
            b'/' if bytes[i + 1] == b'/' && quotes.is_multiple_of(2) => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// (open, close) brace counts in `code`, ignoring braces inside string, raw-string (`r#"…"#`) and
/// char literals, so an unbalanced brace in any literal cannot desync the `#[cfg(test)]` skip.
/// (`code` is already a single line with comments stripped.)
fn braces(code: &str) -> (i32, i32) {
    let b = code.as_bytes();
    let (mut open, mut close) = (0, 0);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'r' if i + 1 < b.len() && (b[i + 1] == b'"' || b[i + 1] == b'#') => {
                // Raw string r"…" / r#"…"# / r##"…"## : skip to the closing quote + same #count.
                let mut hashes = 0;
                let mut j = i + 1;
                while j < b.len() && b[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < b.len() && b[j] == b'"' {
                    j += 1;
                    i = skip_raw(b, j, hashes);
                    continue;
                }
                i += 1;
            }
            b'"' => i = skip_quoted(b, i + 1),
            b'\'' => i = skip_char(b, i + 1),
            b'{' => {
                open += 1;
                i += 1;
            }
            b'}' => {
                close += 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (open, close)
}

/// Index just past a `"…"` string that began at `start` (after the opening quote).
fn skip_quoted(b: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            _ => i += 1,
        }
    }
    i
}

/// Index just past the closing `"` + `hashes` `#` of a raw string whose body began at `start`.
fn skip_raw(b: &[u8], start: usize, hashes: usize) -> usize {
    let mut i = start;
    while i < b.len() {
        if b[i] == b'"'
            && b[i + 1..]
                .iter()
                .take(hashes)
                .filter(|&&c| c == b'#')
                .count()
                == hashes
        {
            return i + 1 + hashes;
        }
        i += 1;
    }
    i
}

/// Index just past a `'x'` / `'\n'` char literal that began at `start` (after the opening quote).
/// Falls back gracefully on a lifetime tick (`'a`) by stopping at the next non-ident byte.
fn skip_char(b: &[u8], start: usize) -> usize {
    if start < b.len() && b[start] == b'\\' {
        // '\n', '\'', '\\', … : two chars then closing quote.
        return (start + 3).min(b.len());
    }
    if start + 1 < b.len() && b[start + 1] == b'\'' {
        return start + 2; // 'x'
    }
    start // a lifetime like 'a — not a literal; resume scanning after the quote
}

fn mutating_verb(window: &str) -> bool {
    [
        "\"stop\"",
        "\"kill\"",
        "\"freeze\"",
        "\"thaw\"",
        "\"isolate\"",
        "\"start\"",
        "\"restart\"",
        "\"reload\"",
        "\"reload-or-restart\"",
        "\"mask\"",
        "\"disable\"",
        "\"poweroff\"",
        "\"reboot\"",
    ]
    .iter()
    .any(|v| window.contains(v))
}

fn violation(line: &str, window: &str) -> Option<&'static str> {
    let has = |n: &str| line.contains(n);
    if has("libc::kill") || has("use libc::kill") || has("kill as ") {
        return Some("libc::kill (or alias)");
    }
    if has("pidfd_send_signal") || has("pidfd_open") || has("SYS_pidfd") {
        return Some("pidfd syscall");
    }
    if has("SYS_kill") || has("SYS_tgkill") || has("SYS_tkill") {
        return Some("raw kill syscall");
    }
    if has("nix::sys::signal") || (has("nix::") && has("kill")) {
        return Some("nix signal");
    }
    if has("rustix::") && (has("kill") || has("pidfd")) {
        return Some("rustix signal/pidfd");
    }
    if has("SIGSTOP") || has("SIGCONT") || has("SIGKILL") {
        return Some("bare stop/cont/kill signal constant");
    }
    if has(".kill()") || has(".start_kill()") || has("kill_on_drop") {
        return Some("Child kill");
    }
    if has("Command::new(\"kill\")") || has("Command::new(\"pkill\")") {
        return Some("kill/pkill command");
    }
    // A Command whose nearby args mutate systemctl — whether the binary is a literal or a variable
    // (so a configured systemctl path does not slip through). `systemctl show/status/...` is a read.
    if (window.contains("Command::new(\"systemctl\")")
        || (window.contains("Command::new(") && window.contains("systemctl")))
        && mutating_verb(window)
    {
        return Some("mutating systemctl command");
    }
    // A freezer/kill/procs knob used as a PATH (join/open/write/create), not CLEARLY a read:
    // catches a write on the same line AND a bare `join("cgroup.freeze")` path-build whose write
    // is on a later line, while leaving descriptive string literals alone.
    let knob = has("cgroup.freeze") || has("cgroup.kill") || has("cgroup.procs");
    let path_ctx = has("join(")
        || has("push(")
        || has("write")
        || has("OpenOptions")
        || has("create")
        || has("open(");
    let is_read = has("read_to_string")
        || has("read(")
        || has("exists")
        || has("try_exists")
        || has("metadata");
    if knob && path_ctx && !is_read {
        return Some("cgroup freezer/kill/procs knob (write or path-build)");
    }
    None
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if !matches!(name, "target" | ".git" | "node_modules") {
                rust_files(&p, out);
            }
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

#[test]
fn only_the_owner_signals_or_thaws() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(
        files.len() > 5,
        "found too few source files: {}",
        files.len()
    );

    let mut violations = Vec::new();
    let mut exemptions = Vec::new();
    for file in &files {
        let rel = file.strip_prefix(&root).unwrap_or(file);
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if rel_str == OWNER || rel_str.contains("/tests/") || rel_str.ends_with("tests.rs") {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(file) else {
            continue;
        };
        // Skip #[cfg(test)] items by brace depth (so a mid-file test item does not blind the scan
        // to production code below it).
        let raws: Vec<&str> = src.lines().collect();
        let codes: Vec<&str> = raws.iter().map(|l| code_of(l)).collect();
        let mut depth: i32 = 0;
        let mut pending_cfg_test = false;
        let mut test_block: Option<i32> = None;
        for i in 0..raws.len() {
            let raw = raws[i];
            let code = codes[i];
            let (open, close) = braces(code);
            let net = open - close;

            if let Some(base) = test_block {
                depth += net;
                if depth <= base {
                    test_block = None;
                }
                continue;
            }
            let trimmed = code.trim_start();
            if pending_cfg_test {
                if open > 0 {
                    // A real opening brace. If it also closes on this line (`fn x() {}`), it is a
                    // one-liner — skip just this line; otherwise its body spans until depth returns.
                    if net > 0 {
                        test_block = Some(depth);
                    }
                    pending_cfg_test = false;
                } else if !trimmed.is_empty() {
                    pending_cfg_test = false; // attribute on a non-block item; resume scanning
                }
                depth += net;
                continue;
            }
            if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[test]") {
                pending_cfg_test = true;
                depth += net;
                continue;
            }

            let end = (i + 6).min(codes.len());
            let window = codes[i..end].join("\n");
            if let Some(reason) = violation(code, &window) {
                if raw.contains("one-owner-exempt") {
                    exemptions.push(format!("{rel_str}:{}: {}", i + 1, raw.trim()));
                } else {
                    violations.push(format!(
                        "{rel_str}:{}: {reason}  ::  {}",
                        i + 1,
                        code.trim()
                    ));
                }
            }
            depth += net;
        }
    }

    if !exemptions.is_empty() {
        eprintln!(
            "one-owner-exempt lines (review each):\n{}",
            exemptions.join("\n")
        );
    }
    assert!(
        violations.is_empty(),
        "signal/freeze outside the owner module ({OWNER}); move it there (or mark a genuine \
         exception `// one-owner-exempt: <reason>`) or it bypasses the resume/thaw gate:\n{}",
        violations.join("\n")
    );
}

/// The declared name of a `fn` on this (comment-stripped) line, if it starts one.
fn fn_name(code: &str) -> Option<String> {
    let mut t = code.trim_start();
    for kw in ["pub ", "async ", "unsafe ", "const ", "extern ", "\"C\" "] {
        t = t.strip_prefix(kw).unwrap_or(t);
    }
    let rest = t.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

/// (name, body) for each function in `src`, chunked from one `fn` line to the next (a conservative
/// over-approximation; good enough to catch a function that takes two specific locks). Bodies are
/// comment-stripped.
fn functions(src: &str) -> Vec<(String, String)> {
    let codes: Vec<&str> = src.lines().map(code_of).collect();
    let starts: Vec<(usize, String)> = codes
        .iter()
        .enumerate()
        .filter_map(|(i, l)| fn_name(l).map(|n| (i, n)))
        .collect();
    (0..starts.len())
        .map(|k| {
            let (i, ref name) = starts[k];
            let end = starts.get(k + 1).map_or(codes.len(), |s| s.0);
            (name.clone(), codes[i..end].join("\n"))
        })
        .collect()
}

#[test]
fn only_resume_gated_takes_both_locks() {
    // Mechanical backstop for the one lock order: exactly ONE function (`resume_gated`) may take
    // both the pre-verdict lock and the executor lock. Any other function holding both is how a
    // deadlock or an out-of-order acquisition gets written, so fail the build if it appears.
    let root = workspace_root();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    let mut offenders = Vec::new();
    for file in &files {
        let rel = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") || rel.ends_with("tests.rs") {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(file) else {
            continue;
        };
        for (name, body) in functions(&src) {
            // Flatten whitespace so a lock call split across lines (`self.preverdict\n.lock(`) is
            // still matched.
            let flat: String = body.split_whitespace().collect();
            let pre = flat.contains("preverdict.lock(");
            let exec = flat.contains("contain.lock(") || flat.contains("contain.try_lock(");
            if pre && exec && name != "resume_gated" {
                offenders.push(format!("{rel}: fn {name}"));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "only `resume_gated` may hold both the pre-verdict and executor locks; these hold both \
         (route them through resume_gated):\n{}",
        offenders.join("\n")
    );
}
