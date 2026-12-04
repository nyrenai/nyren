//! Read-only questions from the control plane about one open incident, and their answers.

use serde::{Deserialize, Serialize};

use crate::V1;

/// Longest serialized `result` in an [`Evidence`] answer, so the line stays under
/// [`MAX_LINE_BYTES`](crate::MAX_LINE_BYTES).
pub const MAX_RESULT_BYTES: usize = 48 * 1024;

/// Control plane -> VM: one read-only question about an open incident.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRequest {
    pub v: V1,
    pub command_id: String,
    pub incident_id: String,
    pub query: Query,
}

/// Control plane -> VM: the fix agent is done; the VM deletes the incident's store and answers
/// with a [`Reply`](crate::Reply).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentClosed {
    pub v: V1,
    pub command_id: String,
    pub incident_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Query {
    FsStat {
        path: String,
    },
    FsList {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    FsRead {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offset: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        len: Option<u32>,
    },
    FsGrep {
        path: String,
        /// A regular expression (linear time).
        pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_matches: Option<u32>,
    },
    /// Default: the frozen target.
    ProcInfo {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    TraceQuery {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        /// `exec`, `exit`, `connect`, `open`, `ptrace`, `module_load`, `bpf`, `set_uid`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kind: Option<String>,
        /// RFC 3339.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        since: Option<String>,
        /// RFC 3339.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<String>,
        /// Matches an open's path or an exec's filename.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
}

impl Query {
    pub fn op(&self) -> &'static str {
        match self {
            Query::FsStat { .. } => "fs_stat",
            Query::FsList { .. } => "fs_list",
            Query::FsRead { .. } => "fs_read",
            Query::FsGrep { .. } => "fs_grep",
            Query::ProcInfo { .. } => "proc_info",
            Query::TraceQuery { .. } => "trace_query",
        }
    }
}

/// VM -> control plane: the answer to an [`EvidenceRequest`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub v: V1,
    pub vm_id: String,
    pub command_id: String,
    pub incident_id: String,
    pub ok: bool,
    /// Op-specific; at most [`MAX_RESULT_BYTES`] serialized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<EvidenceError>,
    pub truncated: bool,
    /// Secrets replaced by `<redacted>` in `result`.
    pub redactions: u32,
    pub budget: Budget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceError {
    pub code: ErrorCode,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Switched off in the host profile.
    Off,
    /// No open incident with this id on this VM.
    Closed,
    /// The deny-list, the profile's allow-list or the incident's scope refused it.
    Denied,
    NotFound,
    /// The incident's request or byte budget is spent.
    Budget,
    Invalid,
    Io,
}

/// What is left of the incident's budget after this answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Budget {
    pub requests_left: u32,
    pub bytes_left: u64,
}
