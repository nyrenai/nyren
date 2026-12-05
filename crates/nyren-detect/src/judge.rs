//! Verdicts on candidate windows and the labelled trace log.

use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::event::{Event, EventKind};
use crate::prefilter::{Candidate, Decision, Kind};
use crate::window::Window;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

/// Scores windows. Prompts come from [`verdict_prompt`] and [`summary_prompt`].
pub trait Judge {
    fn name(&self) -> &str;
    /// `p_malicious` at or above this is malicious.
    fn threshold(&self) -> f64;
    /// Probability the window in the prompt is malicious, 0..1.
    fn score(&mut self, prompt: &str) -> Result<f64, Error>;
    /// One line describing the window.
    fn summarize(&mut self, prompt: &str) -> Result<String, Error>;
    /// Index of the option the model most likely answers with.
    fn choose(&mut self, _prompt: &str, _options: &[&str]) -> Result<usize, Error> {
        Err("choose is not supported by this judge".into())
    }
}

/// A fixed probability: for tests and when no model is configured.
pub struct StubJudge {
    pub p: f64,
    pub threshold: f64,
}

impl Judge for StubJudge {
    fn name(&self) -> &str {
        "stub"
    }

    fn threshold(&self) -> f64 {
        self.threshold
    }

    fn score(&mut self, _: &str) -> Result<f64, Error> {
        Ok(self.p)
    }

    fn summarize(&mut self, _: &str) -> Result<String, Error> {
        Ok(String::new())
    }

    fn choose(&mut self, _: &str, _: &[&str]) -> Result<usize, Error> {
        Ok(0)
    }
}

/// The model judge's settings. Swapping models is a change of `model_path`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeConfig {
    /// A GGUF file.
    pub model_path: PathBuf,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default = "default_n_ctx")]
    pub n_ctx: u32,
    /// Defaults to the available cores.
    #[serde(default)]
    pub threads: Option<i32>,
    #[serde(default = "default_summary_tokens")]
    pub summary_tokens: usize,
}

/// The threshold for a model with no entry of its own in `decide::model_threshold`.
fn default_threshold() -> f64 {
    0.9
}
fn default_n_ctx() -> u32 {
    4096
}
fn default_summary_tokens() -> usize {
    80
}

impl JudgeConfig {
    pub fn new(model_path: impl Into<PathBuf>) -> Self {
        JudgeConfig {
            model_path: model_path.into(),
            threshold: default_threshold(),
            n_ctx: default_n_ctx(),
            threads: None,
            summary_tokens: default_summary_tokens(),
        }
    }
}

/// The final call on one candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Judgement {
    /// `None` for signatures, which freeze without a verdict.
    pub p_malicious: Option<f64>,
    pub malicious: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip)]
    pub verdict_ms: Option<f64>,
    #[serde(skip)]
    pub summary_ms: Option<f64>,
}

fn timed<T>(f: impl FnOnce() -> Result<T, Error>) -> Result<(T, f64), Error> {
    let t = std::time::Instant::now();
    Ok((f()?, t.elapsed().as_secs_f64() * 1e3))
}

/// Signatures are malicious; ambiguous candidates go to the judge. Positives get a summary.
pub fn judge(c: &Candidate, j: &mut dyn Judge) -> Result<Judgement, Error> {
    judge_on_host(c, j, None)
}

/// [`judge`], with a description of the host (what is expected on it) before each prompt.
pub fn judge_on_host(
    c: &Candidate,
    j: &mut dyn Judge,
    host: Option<&str>,
) -> Result<Judgement, Error> {
    let with_host = |prompt: String| match host {
        Some(h) => format!("{h}\n\n{prompt}"),
        None => prompt,
    };
    let scored = match c.decision {
        Decision::Signature => None,
        Decision::Ambiguous => Some(timed(|| {
            j.score(&with_host(verdict_prompt(&c.window, Some(&flag(c)))))
        })?),
    };
    let p = scored.map(|(p, _)| p);
    let malicious = p.is_none_or(|p| p >= j.threshold());
    let summarized = if malicious {
        Some(timed(|| {
            j.summarize(&with_host(summary_prompt(&c.window)))
        })?)
    } else {
        None
    };
    Ok(Judgement {
        p_malicious: p,
        malicious,
        summary: summarized
            .as_ref()
            .map(|(s, _)| s.clone())
            .filter(|s| !s.is_empty()),
        verdict_ms: scored.map(|(_, ms)| ms),
        summary_ms: summarized.map(|(_, ms)| ms),
    })
}

pub const MAX_LINES: usize = 40;
const MAX_LINE: usize = 200;

/// The question asked about a window. `flag` is the prefilter's reason, if any.
pub fn verdict_prompt(window: &Window, flag: Option<&str>) -> String {
    let mut s = String::from(
        "You are a Linux intrusion detector. Below are kernel events from one process tree on a server, oldest first.\n",
    );
    if let Some(flag) = flag {
        let _ = writeln!(s, "A rule flagged: {flag}.");
    }
    s.push_str("\nEvents:\n");
    s.push_str(&render(&window.events));
    s.push_str(
        "\nIs this activity malicious or benign? Answer with one word: malicious or benign.",
    );
    s
}

pub fn summary_prompt(window: &Window) -> String {
    format!(
        "Below are kernel events from one process tree on a Linux server, oldest first.\n\nEvents:\n{}\nDescribe the attack in one short sentence.",
        render(&window.events)
    )
}

/// Byte length of the first sentence when it is complete: up to `.`, `!` or `?` followed by whitespace.
pub fn sentence_end(s: &str) -> Option<usize> {
    s.char_indices()
        .zip(s.chars().skip(1))
        .find(|((_, c), next)| matches!(c, '.' | '!' | '?') && next.is_whitespace())
        .map(|((i, _), _)| i + 1)
}

/// Cuts generated text that stopped mid-sentence: back to the last full sentence,
/// else to the last whole word without dangling punctuation.
pub fn trim_summary(s: &str) -> String {
    let s = s.trim();
    if s.ends_with(['.', '!', '?']) {
        return s.to_string();
    }
    let last_end = s
        .char_indices()
        .zip(s.chars().skip(1))
        .filter(|((_, c), next)| matches!(c, '.' | '!' | '?') && next.is_whitespace())
        .map(|((i, _), _)| i + 1)
        .last();
    if let Some(end) = last_end {
        return s[..end].to_string();
    }
    let words = match s.rfind(char::is_whitespace) {
        Some(i) => &s[..i],
        None => s,
    };
    words
        .trim_end_matches(|c: char| c.is_whitespace() || (c.is_ascii_punctuation() && c != ')'))
        .to_string()
}

pub fn flag(c: &Candidate) -> String {
    if c.reason.is_empty() {
        c.signal.clone()
    } else {
        format!("{} ({})", c.signal, c.reason)
    }
}

/// One line per event, newest [`MAX_LINES`], each at most [`MAX_LINE`] chars.
pub fn render(events: &[Event]) -> String {
    let start = events.first().map_or(0, |e| e.ts);
    let skip = events.len().saturating_sub(MAX_LINES);
    let mut s = String::new();
    for e in &events[skip..] {
        let p = &e.proc;
        let what = match &e.kind {
            EventKind::Exec { filename, argv } => format!("exec {filename}: {}", argv.join(" ")),
            EventKind::Exit => "exit".into(),
            EventKind::Connect { proto, dst } => format!("connect {proto:?} {dst}").to_lowercase(),
            EventKind::Open { path, write } => {
                format!("{} {path}", if *write { "write" } else { "read" })
            }
            EventKind::Ptrace { target_pid } => format!("ptrace pid {target_pid}"),
            EventKind::ModuleLoad { name } => format!("load kernel module {name}"),
            EventKind::Bpf { cmd } => format!("bpf cmd {cmd}"),
            EventKind::SetUid { from, to } => format!("setuid {from} -> {to}"),
        };
        let parents: Vec<&str> = p.ancestry.iter().take(3).map(|(_, c)| c.as_str()).collect();
        let mut line = format!(
            "+{:.2}s {} uid={} parents={} {}",
            e.ts.saturating_sub(start) as f64 / 1e9,
            p.comm,
            p.uid,
            parents.join("<"),
            what
        );
        if let Some(u) = &p.unit {
            let _ = write!(line, " [{u}]");
        }
        if let Some((i, _)) = line.char_indices().nth(MAX_LINE) {
            line.truncate(i);
        }
        s.push_str(&line);
        s.push('\n');
    }
    s
}

/// One judged window: a labelled example for a later fine-tune.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceRecord {
    pub model: String,
    pub decision: Decision,
    pub kind: Kind,
    pub rule: String,
    pub prefilter_score: f64,
    pub p_malicious: Option<f64>,
    pub threshold: f64,
    pub malicious: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub window: Window,
}

impl TraceRecord {
    pub fn new(model: &str, threshold: f64, c: &Candidate, j: &Judgement) -> Self {
        TraceRecord {
            model: model.into(),
            decision: c.decision,
            kind: c.kind,
            rule: c.rule.clone(),
            prefilter_score: c.score,
            p_malicious: j.p_malicious,
            threshold,
            malicious: j.malicious,
            summary: j.summary.clone(),
            window: c.window.clone(),
        }
    }
}

/// Appends [`TraceRecord`]s as JSON lines.
pub struct Recorder {
    file: File,
}

impl Recorder {
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Recorder {
            file: OpenOptions::new().create(true).append(true).open(path)?,
        })
    }

    pub fn append(&mut self, r: &TraceRecord) -> io::Result<()> {
        let mut line = serde_json::to_vec(r).map_err(io::Error::other)?;
        line.push(b'\n');
        self.file.write_all(&line)
    }
}

/// Judges a candidate and records it.
pub fn judge_and_record(
    c: &Candidate,
    j: &mut dyn Judge,
    rec: Option<&mut Recorder>,
) -> Result<Judgement, Error> {
    let out = judge(c, j)?;
    if let Some(rec) = rec {
        rec.append(&TraceRecord::new(j.name(), j.threshold(), c, &out))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sentence_end_needs_following_space() {
        assert_eq!(sentence_end("Runs /tmp/x.sh as root"), None);
        assert_eq!(sentence_end("Drops a shell. Then"), Some(14));
        assert_eq!(sentence_end("Is it bad? Yes"), Some(10));
        assert_eq!(sentence_end("Done."), None);
    }

    #[test]
    fn trims_to_full_sentence_or_word() {
        assert_eq!(trim_summary("A reverse shell."), "A reverse shell.");
        assert_eq!(
            trim_summary("A reverse shell. It then downloads a pay"),
            "A reverse shell."
        );
        assert_eq!(
            trim_summary("A process downloads a script from 10.0.0.5 and pip"),
            "A process downloads a script from 10.0.0.5 and"
        );
        assert_eq!(
            trim_summary("Curl fetches /tmp/x.sh, then chm"),
            "Curl fetches /tmp/x.sh, then"
        );
        assert_eq!(trim_summary("  single "), "single");
    }
}
