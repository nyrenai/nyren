//! Wire types for the VM <-> control plane uplink: NDJSON over TCP, the VM dials out.
//! One JSON object per line, tagged by `msg`, every message carrying `"v": 1`.

mod codec;
mod event;
mod evidence;
mod fp;
mod trace;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use codec::{DecodeError, MAX_LINE_BYTES, decode_line, encode_line};
pub use event::{
    AnomalyDetected, Contained, EventBody, EventType, Kind, Lane, LaneCounts, LicenceStateChanged,
    Mode, NyrenEvent, SignalBatch, Target, Timings,
};
pub use evidence::{
    Budget, ErrorCode, Evidence, EvidenceError, EvidenceRequest, IncidentClosed, MAX_RESULT_BYTES,
    Query,
};
pub use fp::{FpCheck, FpCheckOutcome, FpVerdict, MAX_CONTEXT_BYTES as FP_MAX_CONTEXT_BYTES};
pub use trace::{
    Action, FileAccess, FileOp, NetConn, ProcNode, Proto, Trace, Trigger, limits as trace_limits,
};

/// The protocol version. Serializes as `1`; any other value fails to deserialize.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct V1;

impl Serialize for V1 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(1)
    }
}

impl<'de> Deserialize<'de> for V1 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match u64::deserialize(d)? {
            1 => Ok(V1),
            v => Err(serde::de::Error::custom(format!(
                "unsupported protocol version {v}"
            ))),
        }
    }
}

/// VM -> control plane.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum Up {
    Heartbeat(Heartbeat),
    Event(EventMsg),
    Reply(Reply),
    LicenceRequest(LicenceRequest),
    FpCheck(FpCheck),
    Evidence(Evidence),
}

/// Control plane -> VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum Down {
    Command(Command),
    Licence(Licence),
    FpVerdict(FpVerdict),
    EvidenceRequest(EvidenceRequest),
    IncidentClosed(IncidentClosed),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub v: V1,
    /// `/etc/machine-id`.
    pub vm_id: String,
    /// Monotonic per daemon run.
    pub seq: u64,
    /// RFC 3339.
    pub ts: String,
    pub agent_version: String,
    /// Self-protection is on.
    pub enforcing: bool,
    /// Targets currently frozen.
    pub frozen: u32,
    /// The daemon's licence gate; absent on builds without one or with the gate off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licence_state: Option<LicenceState>,
    /// Self-protection as the daemon sees it; absent from older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection: Option<Protection>,
    /// The daemon is shutting down on request (SIGTERM): the silence that follows is an
    /// orderly stop, not a lost connection.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopping: bool,
    /// Which kernel sensors run; absent on daemons before 0.1.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensors: Option<Sensors>,
    /// What the daemon handled since it started; absent on daemons before 0.1.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counters: Option<Counters>,
    /// The model deciding candidates on this VM; absent when none is loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

/// Cumulative since `started_at`; a new `started_at` means the daemon restarted from zero.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    /// RFC 3339.
    pub started_at: String,
    /// Kernel events the sensor handed to the pipeline.
    pub events_watched: u64,
    /// Events that became a candidate for a rule or model decision.
    pub candidates_scanned: u64,
}

/// What guards the daemon right now and how often it was tampered with this run. Live, unlike
/// [`Sensors`] (fixed at start): `sensors.self_protect` says denials are configured,
/// `lsm_enforcing` that they run now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Protection {
    /// The BPF-LSM denials run now: bpf LSM active, `--enforce`, no kill switch, licensed.
    pub lsm_enforcing: bool,
    /// `/run/nyren/disable-enforce` exists.
    pub kill_switch: bool,
    /// Tamper events this run: writes to nyren's files, ptrace of nyrend, the kill switch
    /// appearing while enforcing, freezes found undone.
    pub tamper: u64,
    /// Freezes found undone (thawed or moved out by someone else) and re-applied this run.
    pub undone: u64,
}

/// The kernel sensors the daemon runs, from the active LSM list at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sensors {
    /// `bpf` is in `/sys/kernel/security/lsm`.
    pub lsm_bpf: bool,
    pub outbound: OutboundSensor,
    /// Self-protection can deny: bpf LSM active and `--enforce` given.
    pub self_protect: bool,
}

/// Where outbound connections are seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundSensor {
    /// `lsm/socket_connect`.
    Lsm,
    /// `syscalls/sys_enter_connect`, when the bpf LSM is off.
    Tracepoint,
    /// Not seen.
    Off,
}

/// Where the daemon's licence gate stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenceState {
    /// Licensed: full protection.
    Valid,
    /// Not confirmed valid, still fully protected (no answer yet, outage, or the control plane's grace).
    Grace,
    /// Confirmed unlicensed: no detection, no freezing, self-protection released.
    Unlicensed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventMsg {
    pub v: V1,
    pub vm_id: String,
    pub event: NyrenEvent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub v: V1,
    pub vm_id: String,
    pub command_id: String,
    pub ok: bool,
    pub detail: String,
}

/// Asks the control plane whether this VM's licence is valid.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LicenceRequest {
    pub v: V1,
    pub vm_id: String,
    /// The key the host was set up with; absent when none is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licence_key: Option<String>,
}

/// The control plane's answer to a [`LicenceRequest`]; nyrend's licence gate acts on it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Licence {
    pub v: V1,
    pub vm_id: String,
    pub valid: bool,
    /// Invalid or expired, but still inside the grace period.
    pub grace: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Command {
    pub v: V1,
    pub command_id: String,
    pub incident_id: String,
    pub action: CommandAction,
}

/// What the control plane may ask for. There is deliberately no `freeze`: only the VM freezes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandAction {
    Thaw,
    Kill,
    StopUnit,
}

impl Up {
    pub fn heartbeat(
        vm_id: impl Into<String>,
        seq: u64,
        ts: impl Into<String>,
        agent_version: impl Into<String>,
        enforcing: bool,
        frozen: u32,
    ) -> Self {
        Up::Heartbeat(Heartbeat {
            v: V1,
            vm_id: vm_id.into(),
            seq,
            ts: ts.into(),
            agent_version: agent_version.into(),
            enforcing,
            frozen,
            licence_state: None,
            protection: None,
            stopping: false,
            sensors: None,
            counters: None,
            model: None,
        })
    }

    pub fn event(vm_id: impl Into<String>, event: NyrenEvent) -> Self {
        Up::Event(EventMsg {
            v: V1,
            vm_id: vm_id.into(),
            event,
        })
    }

    pub fn reply(
        vm_id: impl Into<String>,
        command_id: impl Into<String>,
        ok: bool,
        detail: impl Into<String>,
    ) -> Self {
        Up::Reply(Reply {
            v: V1,
            vm_id: vm_id.into(),
            command_id: command_id.into(),
            ok,
            detail: detail.into(),
        })
    }
}

impl Up {
    pub fn licence_request(vm_id: impl Into<String>, licence_key: Option<String>) -> Self {
        Up::LicenceRequest(LicenceRequest {
            v: V1,
            vm_id: vm_id.into(),
            licence_key,
        })
    }
}

impl Down {
    pub fn evidence_request(
        command_id: impl Into<String>,
        incident_id: impl Into<String>,
        query: Query,
    ) -> Self {
        Down::EvidenceRequest(EvidenceRequest {
            v: V1,
            command_id: command_id.into(),
            incident_id: incident_id.into(),
            query,
        })
    }

    pub fn incident_closed(command_id: impl Into<String>, incident_id: impl Into<String>) -> Self {
        Down::IncidentClosed(IncidentClosed {
            v: V1,
            command_id: command_id.into(),
            incident_id: incident_id.into(),
        })
    }

    pub fn licence(
        vm_id: impl Into<String>,
        valid: bool,
        grace: bool,
        detail: impl Into<String>,
    ) -> Self {
        Down::Licence(Licence {
            v: V1,
            vm_id: vm_id.into(),
            valid,
            grace,
            detail: detail.into(),
        })
    }

    pub fn command(
        command_id: impl Into<String>,
        incident_id: impl Into<String>,
        action: CommandAction,
    ) -> Self {
        Down::Command(Command {
            v: V1,
            command_id: command_id.into(),
            incident_id: incident_id.into(),
            action,
        })
    }
}
