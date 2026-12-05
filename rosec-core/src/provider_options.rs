//! Configuration options declared by a provider policy.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OptionsPolicy {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub optional: Vec<String>,
    /// Default values for optional options, applied via
    /// the host before `resolve()` and before
    /// forwarding to the guest. Templates support `$home`, `$xdg_data_home`,
    /// `$xdg_config_home`; `$option:` refs are rejected to avoid dependency
    /// cycles between option resolution.
    ///
    /// Defaults must reference keys declared in `optional` — putting a
    /// default on a `required` key would mean it isn't really required.
    #[serde(default)]
    pub defaults: HashMap<String, String>,
}
