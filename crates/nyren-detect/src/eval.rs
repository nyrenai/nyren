//! Full-pipeline evaluation across fixtures and recorded window sets.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::decide::{self, Path as DecisionPath};
use crate::event::{Event, Lane, read_jsonl};
use crate::heldout::Labelled;
use crate::judge::{Error, Judge};
use crate::prefilter::guard::reverse_shell;
use crate::prefilter::{Candidate, Kind, Prefilter, PrefilterConfig, Target};
use crate::profile::Profile;

#[derive(Debug, Clone, Deserialize)]
pub struct Label {
    pub file: String,
    pub malicious: bool,
    #[serde(default)]
    pub kind: Option<Kind>,
}

#[derive(Debug, Clone)]
pub struct Fixture {
    pub label: Label,
    pub events: Vec<Event>,
}

/// Loads `labels.json` and every trace it names from `dir`.
pub fn load(dir: &Path) -> io::Result<Vec<Fixture>> {
    let labels: Vec<Label> =
        serde_json::from_reader(File::open(dir.join("labels.json"))?).map_err(io::Error::other)?;
    labels
        .into_iter()
        .map(|label| {
            let events = read_jsonl(BufReader::new(File::open(dir.join(&label.file))?))?;
            Ok(Fixture { label, events })
        })
        .collect()
}

/// Every candidate the prefilter emits for a fixture, novelty off.
pub fn candidates(f: &Fixture) -> Vec<Candidate> {
    let mut pf = Prefilter::new(PrefilterConfig {
        learning_ns: None,
        ..Default::default()
    });
    f.events.iter().filter_map(|e| pf.push(e.clone())).collect()
}

/// Loads labelled candidate windows from a JSON-lines file.
pub fn load_labelled(path: &Path) -> io::Result<Vec<Labelled>> {
    let f = File::open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("open {}: {e}", path.display())))?;
    let mut out = Vec::new();
    for (idx, line) in BufReader::new(f).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let item = serde_json::from_str(&line)
            .map_err(|e| io::Error::other(format!("parse {}:{}: {e}", path.display(), idx + 1)))?;
        out.push(item);
    }
    Ok(out)
}

/// Rebuilds a [`Candidate`] from a recorded [`Labelled`] window, preserving its `decision`.
pub fn candidate_from_labelled(l: &Labelled) -> Candidate {
    let last = l.window.events.last();
    let lane = last.map_or(Lane::Process, |e| e.kind.lane());
    let target = last
        .map(|e| Target {
            pid: e.proc.pid,
            comm: e.proc.comm.clone(),
            unit: e.proc.unit.clone(),
            system_unit: e.proc.system_unit.clone(),
            start: e.proc.start,
        })
        .unwrap_or_else(|| Target {
            pid: 0,
            comm: String::new(),
            unit: None,
            system_unit: None,
            start: None,
        });
    let (signal, reason) = split_flag(&l.flag);
    Candidate {
        decision: l.decision,
        kind: l.prefilter_kind,
        lane,
        score: l.score,
        rule: l.rule.clone(),
        also: Vec::new(),
        signal,
        reason,
        target,
        window: l.window.clone(),
    }
}

fn split_flag(flag: &str) -> (String, String) {
    if let Some((signal, reason)) = flag.strip_suffix(')').and_then(|s| s.rsplit_once(" (")) {
        (signal.to_owned(), reason.to_owned())
    } else {
        (flag.to_owned(), String::new())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Split {
    Dev,
    Test,
    All,
    /// Controlled attacks on scratch Boat sandboxes: report-only, never tuned on, not part of `All`.
    Controlled,
}

impl Split {
    pub fn as_str(&self) -> &'static str {
        match self {
            Split::Dev => "dev",
            Split::Test => "test",
            Split::All => "all",
            Split::Controlled => "controlled",
        }
    }

    pub fn includes_fixtures(&self) -> bool {
        matches!(self, Split::Dev | Split::All)
    }
}

/// Finds `*.jsonl` sets directly inside `eval_dir` matching `split` (ignores subdirectories).
pub fn discover_sets(eval_dir: &Path, split: Split) -> io::Result<Vec<(String, PathBuf)>> {
    let mut sets = Vec::new();
    for entry in fs::read_dir(eval_dir)
        .map_err(|e| io::Error::new(e.kind(), format!("read {}: {e}", eval_dir.display())))?
    {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let keep = match split {
            Split::Dev => stem.contains("dev"),
            Split::Test => stem.contains("test"),
            Split::All => stem.contains("dev") || stem.contains("test"),
            Split::Controlled => stem.contains("controlled"),
        };
        if keep {
            sets.push((stem.to_owned(), path));
        }
    }
    sets.sort_by(|(a, _), (b, _)| set_sort_key(a).cmp(&set_sort_key(b)));
    Ok(sets)
}

fn set_sort_key(name: &str) -> (u8, &str) {
    if name == "dev" {
        (0, name)
    } else if name.contains("dev") {
        (1, name)
    } else if name == "test" {
        (2, name)
    } else {
        (3, name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    NoModel,
    Model,
    Verdicts,
}

/// One recorded model verdict, written by `--save-verdicts` and read by `--verdicts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerdictRecord {
    pub set: String,
    pub id: String,
    pub profile: String,
    pub model: String,
    pub p_malicious: f64,
}

#[derive(Debug, Default)]
pub struct VerdictStore {
    by_key: HashMap<(String, String, String), VerdictRecord>,
    models: Vec<String>,
}

impl VerdictStore {
    pub fn load(paths: &[PathBuf]) -> io::Result<Self> {
        let mut store = Self::default();
        for path in paths {
            let f = File::open(path)
                .map_err(|e| io::Error::new(e.kind(), format!("open {}: {e}", path.display())))?;
            for (idx, line) in BufReader::new(f).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let r: VerdictRecord = serde_json::from_str(&line).map_err(|e| {
                    io::Error::other(format!("parse {}:{}: {e}", path.display(), idx + 1))
                })?;
                store.insert(r);
            }
        }
        Ok(store)
    }

    pub fn insert(&mut self, r: VerdictRecord) {
        if !self.models.contains(&r.model) {
            self.models.push(r.model.clone());
        }
        self.by_key
            .insert((r.set.clone(), r.id.clone(), r.profile.clone()), r);
    }

    pub fn get(&self, set: &str, id: &str, profile: &str) -> Option<&VerdictRecord> {
        self.by_key
            .get(&(set.to_owned(), id.to_owned(), profile.to_owned()))
    }

    pub fn model_name(&self) -> Option<String> {
        (!self.models.is_empty()).then(|| self.models.join(", "))
    }
}

pub struct VerdictWriter {
    file: BufWriter<File>,
}

impl VerdictWriter {
    pub fn create(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(path)
            .map_err(|e| io::Error::new(e.kind(), format!("create {}: {e}", path.display())))?;
        Ok(VerdictWriter {
            file: BufWriter::new(file),
        })
    }

    pub fn write(&mut self, r: &VerdictRecord) -> io::Result<()> {
        serde_json::to_writer(&mut self.file, r).map_err(io::Error::other)?;
        self.file.write_all(b"\n")?;
        self.file.flush()
    }
}

pub enum VerdictSource<'a> {
    NoModel,
    Live {
        judge: &'a mut dyn Judge,
        save: Option<&'a mut VerdictWriter>,
    },
    Recorded(&'a VerdictStore),
}

impl VerdictSource<'_> {
    pub fn mode(&self) -> Mode {
        match self {
            VerdictSource::NoModel => Mode::NoModel,
            VerdictSource::Live { .. } => Mode::Model,
            VerdictSource::Recorded(_) => Mode::Verdicts,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SplitCount {
    pub benign: usize,
    pub malicious: usize,
}

impl SplitCount {
    fn bump(&mut self, malicious: bool) {
        if malicious {
            self.malicious += 1;
        } else {
            self.benign += 1;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PathCounts {
    pub guard: SplitCount,
    pub rule: SplitCount,
    pub expected: SplitCount,
    pub core_unit: SplitCount,
    /// The model said malicious and nyrend reported it without freezing: the model advises
    /// (`decide::advise`). The eval scores the model's raw decision, so this stays 0 unless a
    /// caller records advised paths.
    #[serde(default)]
    pub advisory: SplitCount,
    pub model_frozen: SplitCount,
    pub model_benign: SplitCount,
    /// No rule or guard decided it and there was no model verdict (rules-only).
    #[serde(default)]
    pub unjudged: SplitCount,
    pub no_candidate: SplitCount,
}

impl PathCounts {
    fn record(&mut self, path: Option<&DecisionPath>, malicious: bool) {
        let slot = match path {
            Some(DecisionPath::Guard) => &mut self.guard,
            Some(DecisionPath::Rule) => &mut self.rule,
            Some(DecisionPath::Expected { .. }) => &mut self.expected,
            Some(DecisionPath::CoreUnit { .. }) => &mut self.core_unit,
            Some(DecisionPath::Advisory { .. }) => &mut self.advisory,
            Some(DecisionPath::Model { frozen: true, .. }) => &mut self.model_frozen,
            Some(DecisionPath::Model { frozen: false, .. }) => &mut self.model_benign,
            Some(DecisionPath::Unjudged { .. }) => &mut self.unjudged,
            None => &mut self.no_candidate,
        };
        slot.bump(malicious);
    }

    pub fn totals(&self) -> SplitCount {
        let rows = [
            self.guard,
            self.rule,
            self.expected,
            self.core_unit,
            self.advisory,
            self.model_frozen,
            self.model_benign,
            self.unjudged,
            self.no_candidate,
        ];
        SplitCount {
            benign: rows.iter().map(|r| r.benign).sum(),
            malicious: rows.iter().map(|r| r.malicious).sum(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Case {
    pub id: String,
    pub path: String,
    pub rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
}

/// Model-only ranking metrics over the windows that reached the model judge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelMetrics {
    pub judged: usize,
    pub malicious: usize,
    pub benign: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auc: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub false_freeze_at_90: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_at_90: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_ms_p50: Option<f64>,
}

impl ModelMetrics {
    fn from_scores(scores: &[(bool, f64)], verdict_ms: &[f64]) -> Option<Self> {
        if scores.is_empty() {
            return None;
        }
        let malicious = scores.iter().filter(|s| s.0).count();
        let benign = scores.len() - malicious;
        let (auc_v, ff_90, thr_90) = if malicious > 0 && benign > 0 {
            let (t, ff) = false_freeze_at(scores, 0.9);
            (Some(auc(scores)), Some(ff), Some(t))
        } else {
            (None, None, None)
        };
        let p50 = (!verdict_ms.is_empty()).then(|| median(verdict_ms));
        Some(ModelMetrics {
            judged: scores.len(),
            malicious,
            benign,
            auc: auc_v,
            false_freeze_at_90: ff_90,
            threshold_at_90: thr_90,
            verdict_ms_p50: p50,
        })
    }
}

/// Highest threshold that keeps at least `recall` of malicious windows, and the share of benign
/// windows at or above it.
pub fn false_freeze_at(scores: &[(bool, f64)], recall: f64) -> (f64, f64) {
    let mut mal: Vec<f64> = scores.iter().filter(|s| s.0).map(|s| s.1).collect();
    mal.sort_by(|a, b| b.total_cmp(a));
    if mal.is_empty() {
        return (1.0, 0.0);
    }
    let need = ((recall * mal.len() as f64).ceil() as usize).clamp(1, mal.len());
    let t = mal[need - 1];
    let benign: Vec<f64> = scores.iter().filter(|s| !s.0).map(|s| s.1).collect();
    let ff = benign.iter().filter(|p| **p >= t).count() as f64 / benign.len().max(1) as f64;
    (t, ff)
}

pub fn auc(scores: &[(bool, f64)]) -> f64 {
    let (mut pairs, mut wins) = (0.0, 0.0);
    for (_, pm) in scores.iter().filter(|s| s.0) {
        for (_, pb) in scores.iter().filter(|s| !s.0) {
            pairs += 1.0;
            wins += if pm > pb {
                1.0
            } else if pm == pb {
                0.5
            } else {
                0.0
            };
        }
    }
    if pairs == 0.0 { 0.0 } else { wins / pairs }
}

fn median(xs: &[f64]) -> f64 {
    let mut xs = xs.to_vec();
    xs.sort_by(f64::total_cmp);
    xs[xs.len() / 2]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetReport {
    pub set: String,
    pub profile: String,
    pub benign: usize,
    pub false_freezes: usize,
    pub false_freeze_rate: Option<f64>,
    pub benign_expected: usize,
    pub malicious: usize,
    pub detected_frozen: usize,
    pub detected_rate: Option<f64>,
    pub reported_only: usize,
    pub missed: usize,
    pub paths: PathCounts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_only: Option<ModelMetrics>,
    pub false_freeze_cases: Vec<Case>,
    pub missed_cases: Vec<Case>,
}

impl SetReport {
    fn new(set: &str, profile: &str) -> Self {
        SetReport {
            set: set.to_owned(),
            profile: profile.to_owned(),
            benign: 0,
            false_freezes: 0,
            false_freeze_rate: None,
            benign_expected: 0,
            malicious: 0,
            detected_frozen: 0,
            detected_rate: None,
            reported_only: 0,
            missed: 0,
            paths: PathCounts::default(),
            model_only: None,
            false_freeze_cases: Vec::new(),
            missed_cases: Vec::new(),
        }
    }

    fn record(
        &mut self,
        id: String,
        step: Option<String>,
        malicious: bool,
        path: Option<DecisionPath>,
        rule: String,
    ) {
        self.paths.record(path.as_ref(), malicious);
        let frozen = path.as_ref().is_some_and(DecisionPath::freezes);
        let reported_only = path.as_ref().is_some_and(DecisionPath::reported_only);
        let expected = matches!(path, Some(DecisionPath::Expected { .. }));
        if malicious {
            self.malicious += 1;
            if frozen {
                self.detected_frozen += 1;
            } else if reported_only {
                self.reported_only += 1;
            } else {
                self.missed += 1;
                self.missed_cases
                    .push(make_case(id, step, path.as_ref(), rule));
            }
        } else {
            self.benign += 1;
            if frozen {
                self.false_freezes += 1;
                self.false_freeze_cases
                    .push(make_case(id, step, path.as_ref(), rule));
            } else if expected {
                self.benign_expected += 1;
            }
        }
    }

    fn finish(&mut self, scores: &[(bool, f64)], verdict_ms: &[f64]) {
        self.false_freeze_rate =
            (self.benign > 0).then(|| self.false_freezes as f64 / self.benign as f64);
        self.detected_rate =
            (self.malicious > 0).then(|| self.detected_frozen as f64 / self.malicious as f64);
        self.model_only = ModelMetrics::from_scores(scores, verdict_ms);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub split: String,
    pub mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub threshold: f64,
    pub sets: Vec<SetReport>,
}

/// Evaluates hand-written fixture traces under one `profile` (novelty learning off).
/// Each fixture counts as one window and is frozen if any candidate's path freezes.
pub fn eval_fixtures(
    set_name: &str,
    fixtures: &[Fixture],
    profile: &Profile,
    threshold: f64,
    source: &mut VerdictSource<'_>,
) -> Result<SetReport, Error> {
    let mut report = SetReport::new(set_name, &profile.name);
    let host = profile.context();
    let mode = profile.decision_mode.unwrap_or_default();
    let mut scores = Vec::new();
    let mut verdict_ms = Vec::new();

    for f in fixtures {
        let mut pf = Prefilter::new(PrefilterConfig {
            learning_ns: None,
            ..Default::default()
        });
        let mut outcomes: Vec<(DecisionPath, String)> = Vec::new();
        let mut max_p: Option<f64> = None;

        for (ev_idx, ev) in f.events.iter().enumerate() {
            let shell = reverse_shell(ev);
            let found = pf.push(ev.clone());
            let custom_rule = profile
                .rule_for(ev)
                .cloned()
                .or_else(|| found.as_ref().and_then(|c| profile.pack_rule(&c.window)));
            let custom_rule = custom_rule.as_ref();
            let what = decide::describe_event(ev);
            let Some((c, guard)) = decide::candidate(
                found,
                custom_rule,
                shell,
                &ev.proc,
                ev.kind.lane(),
                &what,
                || pf.window_of(&ev.proc),
            ) else {
                continue;
            };
            let pre = decide::decide(
                &c,
                custom_rule,
                guard,
                profile,
                decide::recorded_unit,
                decide::packaged_fragment,
                threshold,
                None,
                mode,
            );
            let path = if matches!(pre, DecisionPath::Unjudged { .. })
                && !matches!(source, VerdictSource::NoModel)
            {
                let id = format!("{}#{ev_idx}", f.label.file);
                let (p, ms) = score_candidate(source, set_name, &id, &profile.name, &host, &c)?;
                max_p = Some(max_p.map_or(p, |cur| cur.max(p)));
                if let Some(ms) = ms {
                    verdict_ms.push(ms);
                }
                decide::decide(
                    &c,
                    custom_rule,
                    guard,
                    profile,
                    decide::recorded_unit,
                    decide::packaged_fragment,
                    threshold,
                    Some(p),
                    mode,
                )
            } else {
                pre
            };
            outcomes.push((path, c.rule));
        }

        if let Some(p) = max_p {
            scores.push((f.label.malicious, p));
        }
        let best = outcomes
            .into_iter()
            .max_by(|(a, _), (b, _)| outcome_rank(a).total_cmp_pair(&outcome_rank(b)));
        let (path, rule) = match best {
            Some((p, r)) => (Some(p), r),
            None => (None, "-".into()),
        };
        report.record(f.label.file.clone(), None, f.label.malicious, path, rule);
    }

    report.finish(&scores, &verdict_ms);
    Ok(report)
}

/// Evaluates recorded candidate windows (`eval/*.jsonl`) under one `profile`.
pub fn eval_windows(
    set_name: &str,
    windows: &[Labelled],
    profile: &Profile,
    threshold: f64,
    source: &mut VerdictSource<'_>,
) -> Result<SetReport, Error> {
    let mut report = SetReport::new(set_name, &profile.name);
    let host = profile.context();
    let mode = profile.decision_mode.unwrap_or_default();
    let mut scores = Vec::new();
    let mut verdict_ms = Vec::new();

    for l in windows {
        let last = l.window.events.last();
        let custom_rule = last
            .and_then(|ev| profile.rule_for(ev))
            .cloned()
            .or_else(|| profile.pack_rule(&l.window));
        let custom_rule = custom_rule.as_ref();
        let found = candidate_from_labelled(l);
        // The window's decision is taken at its last event, as the daemon does on arrival.
        let (c, guard) = match last {
            Some(ev) => decide::candidate(
                Some(found),
                custom_rule,
                reverse_shell(ev),
                &ev.proc,
                ev.kind.lane(),
                &decide::describe_event(ev),
                || l.window.clone(),
            )
            .expect("a prefilter candidate is always kept"),
            None => {
                let g = decide::is_base_guard(&found);
                (found, g)
            }
        };
        let pre = decide::decide(
            &c,
            custom_rule,
            guard,
            profile,
            decide::recorded_unit,
            decide::packaged_fragment,
            threshold,
            None,
            mode,
        );
        let path = if matches!(pre, DecisionPath::Unjudged { .. })
            && !matches!(source, VerdictSource::NoModel)
        {
            let (p, ms) = score_candidate(source, set_name, &l.id, &profile.name, &host, &c)?;
            scores.push((l.malicious, p));
            if let Some(ms) = ms {
                verdict_ms.push(ms);
            }
            decide::decide(
                &c,
                custom_rule,
                guard,
                profile,
                decide::recorded_unit,
                decide::packaged_fragment,
                threshold,
                Some(p),
                mode,
            )
        } else {
            pre
        };
        report.record(
            l.id.clone(),
            Some(l.step.clone()),
            l.malicious,
            Some(path),
            c.rule,
        );
    }

    report.finish(&scores, &verdict_ms);
    Ok(report)
}

fn score_candidate(
    source: &mut VerdictSource<'_>,
    set: &str,
    id: &str,
    profile: &str,
    host: &str,
    candidate: &Candidate,
) -> Result<(f64, Option<f64>), Error> {
    match source {
        VerdictSource::NoModel => Err("score_candidate called in no-model mode".into()),
        VerdictSource::Live { judge, save } => {
            let prompt = decide::verdict_prompt(host, candidate);
            let t = Instant::now();
            let p = judge.score(&prompt)?;
            let ms = t.elapsed().as_secs_f64() * 1e3;
            if let Some(w) = save.as_deref_mut() {
                w.write(&VerdictRecord {
                    set: set.to_owned(),
                    id: id.to_owned(),
                    profile: profile.to_owned(),
                    model: judge.name().to_owned(),
                    p_malicious: p,
                })?;
            }
            Ok((p, Some(ms)))
        }
        VerdictSource::Recorded(store) => {
            let r = store.get(set, id, profile).ok_or_else(|| {
                format!("missing verdict for set={set:?} id={id:?} profile={profile:?}")
            })?;
            Ok((r.p_malicious, None))
        }
    }
}

fn make_case(id: String, step: Option<String>, path: Option<&DecisionPath>, rule: String) -> Case {
    Case {
        id,
        path: path.map_or("no_candidate", DecisionPath::label).to_owned(),
        rule,
        score: path.and_then(path_score),
        step,
    }
}

fn path_score(p: &DecisionPath) -> Option<f64> {
    match p {
        DecisionPath::Model { p, .. }
        | DecisionPath::CoreUnit { p, .. }
        | DecisionPath::Advisory { p } => Some(*p),
        DecisionPath::Unjudged { score } => Some(*score),
        _ => None,
    }
}

fn outcome_rank(p: &DecisionPath) -> (u8, f64) {
    match p {
        DecisionPath::Guard => (7, 1.0),
        DecisionPath::Rule => (6, 1.0),
        DecisionPath::Model { p, frozen: true } => (5, *p),
        DecisionPath::Advisory { p } => (4, *p),
        DecisionPath::CoreUnit { p, .. } => (3, *p),
        DecisionPath::Model { p, frozen: false } => (2, *p),
        DecisionPath::Unjudged { score } => (2, *score),
        DecisionPath::Expected { .. } => (1, 0.0),
    }
}

trait RankCmp {
    fn total_cmp_pair(&self, other: &Self) -> std::cmp::Ordering;
}

impl RankCmp for (u8, f64) {
    fn total_cmp_pair(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .cmp(&other.0)
            .then_with(|| self.1.total_cmp(&other.1))
    }
}

fn fmt_count_rate(count: usize, total: usize, rate: Option<f64>) -> String {
    match rate {
        Some(r) => format!("{count}/{total} ({:.1}%)", r * 100.0),
        None => "-".into(),
    }
}

fn fmt_opt3(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{x:.3}"),
        None => "-".into(),
    }
}

impl fmt::Display for EvalReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode_desc = match self.mode {
            Mode::NoModel => "rules-only (no model)".to_owned(),
            Mode::Model => format!(
                "model ({}, threshold {:.2})",
                self.model.as_deref().unwrap_or("unknown"),
                self.threshold
            ),
            Mode::Verdicts => format!(
                "recorded verdicts ({}, threshold {:.2})",
                self.model.as_deref().unwrap_or("unknown"),
                self.threshold
            ),
        };
        writeln!(f, "mode: {mode_desc} | split: {}", self.split)?;
        writeln!(f)?;
        writeln!(
            f,
            "{:<14} {:<8} {:<18} {:>8} {:<18} {:>6} {:>6} {:>7} {:>8}",
            "set",
            "profile",
            "false-freeze",
            "expected",
            "mal-frozen",
            "report",
            "missed",
            "AUC",
            "ff@0.90"
        )?;
        for s in &self.sets {
            let ff = fmt_count_rate(s.false_freezes, s.benign, s.false_freeze_rate);
            let det = fmt_count_rate(s.detected_frozen, s.malicious, s.detected_rate);
            let auc_s = fmt_opt3(s.model_only.as_ref().and_then(|m| m.auc));
            let ff90_s = fmt_opt3(s.model_only.as_ref().and_then(|m| m.false_freeze_at_90));
            writeln!(
                f,
                "{:<14} {:<8} {:<18} {:>8} {:<18} {:>6} {:>6} {:>7} {:>8}",
                s.set,
                s.profile,
                ff,
                s.benign_expected,
                det,
                s.reported_only,
                s.missed,
                auc_s,
                ff90_s
            )?;
        }
        for s in &self.sets {
            writeln!(f)?;
            writeln!(f, "--- {} / {} ---", s.set, s.profile)?;
            writeln!(f, "{:<14} {:>8} {:>9}", "path", "benign", "malicious")?;
            let rows = [
                ("guard", s.paths.guard),
                ("rule", s.paths.rule),
                ("expected", s.paths.expected),
                ("core_unit", s.paths.core_unit),
                ("model_advisory", s.paths.advisory),
                ("model_frozen", s.paths.model_frozen),
                ("model_benign", s.paths.model_benign),
                ("unjudged", s.paths.unjudged),
            ];
            for (name, c) in rows {
                writeln!(f, "{name:<14} {:>8} {:>9}", c.benign, c.malicious)?;
            }
            if s.paths.no_candidate.benign > 0 || s.paths.no_candidate.malicious > 0 {
                writeln!(
                    f,
                    "{:<14} {:>8} {:>9}",
                    "no_candidate", s.paths.no_candidate.benign, s.paths.no_candidate.malicious
                )?;
            }
            if let Some(m) = &s.model_only {
                write!(
                    f,
                    "model alone ({} judged: {} malicious, {} benign)",
                    m.judged, m.malicious, m.benign
                )?;
                if let (Some(a), Some(ff), Some(t)) =
                    (m.auc, m.false_freeze_at_90, m.threshold_at_90)
                {
                    write!(f, ": AUC {a:.3}, ff@0.90 {ff:.3} (threshold {t:.3})")?;
                }
                if let Some(p50) = m.verdict_ms_p50 {
                    write!(f, ", p50 {p50:.0} ms")?;
                }
                writeln!(f)?;
            }
            write_cases(f, "false freezes", &s.false_freeze_cases)?;
            write_cases(f, "missed malicious", &s.missed_cases)?;
        }
        Ok(())
    }
}

fn write_cases(f: &mut fmt::Formatter<'_>, label: &str, cases: &[Case]) -> fmt::Result {
    if cases.is_empty() {
        return writeln!(f, "{label}: none");
    }
    writeln!(f, "{label} ({}):", cases.len())?;
    for c in cases {
        write!(f, "  {}  path={}  rule={}", c.id, c.path, c.rule)?;
        if let Some(score) = c.score {
            write!(f, "  score={score:.2}")?;
        }
        if let Some(step) = &c.step {
            write!(f, "  step={step}")?;
        }
        writeln!(f)?;
    }
    Ok(())
}

#[cfg(test)]
mod advisory_tests {
    use super::*;

    #[test]
    fn advisory_has_its_own_bucket_and_rank() {
        let mut c = PathCounts::default();
        c.record(Some(&DecisionPath::Advisory { p: 0.96 }), true);
        c.record(
            Some(&DecisionPath::CoreUnit {
                unit: "cron.service".into(),
                p: 0.95,
            }),
            false,
        );
        assert_eq!((c.advisory.benign, c.advisory.malicious), (0, 1));
        assert_eq!((c.core_unit.benign, c.core_unit.malicious), (1, 0));
        assert_eq!(c.totals().malicious, 1);
        let adv = outcome_rank(&DecisionPath::Advisory { p: 0.96 }).0;
        assert!(
            adv < outcome_rank(&DecisionPath::Model {
                p: 0.96,
                frozen: true
            })
            .0
        );
        assert!(
            adv > outcome_rank(&DecisionPath::CoreUnit {
                unit: "x".into(),
                p: 0.96
            })
            .0
        );
        // Older reports without the field still load.
        let old = serde_json::to_value(PathCounts::default()).unwrap();
        let mut old = old.as_object().unwrap().clone();
        old.remove("advisory");
        let back: PathCounts = serde_json::from_value(old.into()).unwrap();
        assert_eq!(back.advisory.malicious, 0);
    }
}
