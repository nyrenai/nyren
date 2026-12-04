//! The daemon's false-positive check: the VM asks, the control plane answers from a large model.

use serde::{Deserialize, Serialize};

use crate::V1;

/// The longest `context` the VM sends, serialized, so the line stays under
/// [`MAX_LINE_BYTES`](crate::MAX_LINE_BYTES).
pub const MAX_CONTEXT_BYTES: usize = 48 * 1024;

/// VM -> control plane: judge whether this freeze (model path, or a host owner's rule with
/// validation on) is a false positive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FpCheck {
    pub v: V1,
    pub vm_id: String,
    pub check_id: String,
    pub incident_id: String,
    /// 1 for the first send; a retry re-sends the same `check_id` with the next number. The control
    /// plane answers a repeated `check_id` with the verdict it gave the first time. Absent = 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u32>,
    /// What the model sees: the window, the history, processes, unit, files, profile.
    /// Machine data, attacker-controlled in parts.
    pub context: serde_json::Value,
}

/// Control plane -> VM: the large model's answer to an [`FpCheck`], or why there is none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FpVerdict {
    pub v: V1,
    pub check_id: String,
    pub incident_id: String,
    /// The control plane's thaw policy allows a thaw. The daemon thaws only when this is true and
    /// its own checks pass.
    #[serde(default)]
    pub approved: bool,
    /// `false_positive`, `likely_malicious` or `unclear`; anything else counts as `unclear`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    /// 0..1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub reasons: String,
    #[serde(default)]
    pub model: String,
    /// Gateway time for the model call.
    #[serde(default)]
    pub ms: u64,
    /// Why the control plane did not approve: an open set (`thawable_false`, `low_confidence`,
    /// `unknown_incident`, `triage_started`, ...); any value means stay frozen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// Set when there is no verdict (provider error, timeout, malformed answer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What the check did, on the `contained` event that reports it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FpCheckOutcome {
    /// `false_positive`, `likely_malicious` or `unclear` (also for no answer).
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    pub thawed: bool,
    /// Why it was not thawed: `unclear`, `low_confidence`, `not_approved:<why>`,
    /// `hard_indicator:<what>`, `timeout`, `error`, `no_answer` (every attempt failed), `not_held`,
    /// `thaw_failed`. With `attempts: 0` no check was sent, and why: `refrozen` (thawed by the
    /// check within the re-arm window), `rule_refrozen` (the rule froze the target too often),
    /// `human_only:<guard>`, `thawable_false`, `rule_unknown`. `refrozen` now means the further checks
    /// (`[fp_check] refreeze_checks`, default 3) within the window are spent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
    /// Freeze confirmed to the answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_to_answer_ms: Option<u64>,
    /// Answer to the thaw done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_to_thaw_ms: Option<u64>,
    /// Freeze confirmed to the thaw done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_to_thaw_ms: Option<u64>,
    /// Sends of the check (retries included); absent on older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
    /// A further check of a target the check thawed within the window: how many earlier
    /// answers went with it in `context.prior_checks`. Absent for a first check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<u32>,
}
