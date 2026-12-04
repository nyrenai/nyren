//! The control plane's live-view event shape, limited to what the VM sends.

use serde::{Deserialize, Serialize};

use crate::{FpCheckOutcome, LicenceState, Trace};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NyrenEvent {
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident_id: Option<String>,
    /// RFC 3339.
    pub ts: String,
    pub mode: Mode,
    /// The VM's `vm_id`.
    pub workload_id: String,
    #[serde(flatten)]
    pub body: EventBody,
}

/// `type` and `data` of the events the VM sends.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum EventBody {
    SignalBatch(SignalBatch),
    AnomalyDetected(AnomalyDetected),
    Contained(Contained),
    LicenceStateChanged(LicenceStateChanged),
}

/// Every event type of the live view, including those the VM never sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    SignalBatch,
    AnomalyDetected,
    Contained,
    InvestigationStarted,
    EvidenceFound,
    PatchProposed,
    ValidationResult,
    Deployed,
    Recovered,
    FixFailed,
    Billing,
    LicenceStateChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Live,
    Replay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lane {
    Process,
    File,
    Network,
    Memory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    ReverseShell,
    SuspiciousExec,
    CredentialAccess,
    PrivilegeEscalation,
    KernelTamper,
    Persistence,
    Exfiltration,
    Anomaly,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalBatch {
    pub window_ms: u64,
    pub counts: LaneCounts,
    /// 0..1.
    pub score: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LaneCounts {
    pub process: u64,
    pub file: u64,
    pub network: u64,
    pub memory: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyDetected {
    pub lane: Lane,
    pub signal: String,
    pub process: String,
    /// 0..1.
    pub score: f64,
    pub detector: String,
    pub reason: String,
    pub kind: Kind,
    pub target: Target,
    pub frozen: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<Trace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timings: Option<Timings>,
    /// `false`: a guard or rule froze it and triage must not thaw it on a benign verdict.
    /// Absent: the control plane's own rules apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thawable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub pid: u32,
    pub comm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Contained {
    pub action: String,
    /// e.g. `pid 4242 (sh)` or the unit.
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<Trace>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timings: Option<Timings>,
    /// `false`: a guard or rule froze it and triage must not thaw it on a benign verdict.
    /// Absent: the control plane's own rules apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thawable: Option<bool>,
    /// Who acted: `vm` for the daemon's false-positive check (core's `ResponseAudit.actor`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fp_check: Option<FpCheckOutcome>,
    /// A rule freeze the daemon's check validated: `true` kept frozen, `false` thawed. Absent when
    /// no check ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated: Option<bool>,
}

/// The daemon's licence gate moved; one event per transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenceStateChanged {
    pub from: LicenceState,
    pub to: LicenceState,
    /// Why, e.g. the control plane's `detail`.
    pub reason: String,
    /// RFC 3339: when `to` began.
    pub since: String,
}

/// Per-stage times of one incident, from the trigger event's kernel timestamp, all on the
/// monotonic clock. A key is absent when its stage did not happen.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Timings {
    /// Kernel timestamp of the trigger event (`bpf_ktime_get_ns`, CLOCK_MONOTONIC).
    pub event_ns: u64,
    /// Trigger event to candidate picked or rule matched (ring buffer, enrich, rules).
    pub prefilter_us: u64,
    /// What froze it: `rule` (no model), `guard` (a direct-freeze rule) or `model`.
    pub path: String,
    /// The rule or guard, for `rule` and `guard`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// Trigger event to the provisional hold (`--hold`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_us: Option<u64>,
    /// Candidate queued to the model starting on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_wait_us: Option<u64>,
    /// The model's verdict time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_us: Option<u64>,
    /// Decision to freeze confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_us: Option<u64>,
    /// Trigger event to freeze confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_to_freeze_us: Option<u64>,
}

impl NyrenEvent {
    /// A live event without an incident.
    pub fn new(
        event_id: impl Into<String>,
        ts: impl Into<String>,
        workload_id: impl Into<String>,
        body: EventBody,
    ) -> Self {
        NyrenEvent {
            event_id: event_id.into(),
            incident_id: None,
            ts: ts.into(),
            mode: Mode::Live,
            workload_id: workload_id.into(),
            body,
        }
    }

    pub fn with_incident(mut self, incident_id: impl Into<String>) -> Self {
        self.incident_id = Some(incident_id.into());
        self
    }

    pub fn event_type(&self) -> EventType {
        match self.body {
            EventBody::SignalBatch(_) => EventType::SignalBatch,
            EventBody::AnomalyDetected(_) => EventType::AnomalyDetected,
            EventBody::Contained(_) => EventType::Contained,
            EventBody::LicenceStateChanged(_) => EventType::LicenceStateChanged,
        }
    }
}
