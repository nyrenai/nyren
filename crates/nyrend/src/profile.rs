//! The host profile: re-exported from `nyren-detect`.

pub const DEFAULT_PATH: &str = "/etc/nyren/profile.toml";

#[allow(unused_imports)]
pub use nyren_detect::profile::{Core, Expect, Profile, Rule, matches};
