//! Enriched kernel events, per-tree windows, the prefilter that picks windows for a verdict, and the verdict.

pub mod decide;
pub mod eval;
pub mod event;
pub mod fpcheck;
pub mod heldout;
pub mod judge;
#[cfg(feature = "llama")]
pub mod llama;
pub mod prefilter;
pub mod profile;
pub mod window;

pub use decide::{HOST_GUARDS, decide};
pub use event::{Event, EventKind, Lane, ProcInfo, Proto};
pub use judge::{Judge, JudgeConfig, Judgement, Recorder, StubJudge, TraceRecord};
pub use prefilter::{Baseline, Candidate, Decision, Kind, Prefilter, PrefilterConfig, Target};
pub use profile::{Expect, Profile, Rule};
pub use window::{Window, WindowConfig, Windows};
