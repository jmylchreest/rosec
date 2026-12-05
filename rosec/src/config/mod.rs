//! `rosec config` — read/write config.toml.

use anyhow::Result;

use crate::cli::ConfigCommands;

pub mod get;
pub mod set;
pub mod show;

use rosec_core::config_keys::{CONFIG_KEYS, config_get_value};

pub fn dispatch(action: Option<ConfigCommands>) -> Result<()> {
    match action {
        None => show::run(false),
        Some(ConfigCommands::Show { show_defaults }) => show::run(show_defaults),
        Some(ConfigCommands::Get { key }) => get::run(&key),
        Some(ConfigCommands::Set { key, value }) => set::run(&key, &value),
    }
}

/// Validate a config value before writing it, giving the user a clear error
/// rather than silently writing a value the daemon will reject on reload.
pub(super) fn validate_config_value(key: &str, value: &str) -> Result<()> {
    match key {
        "service.dedup_strategy" if !matches!(value, "newest" | "priority") => {
            anyhow::bail!("{key}: expected 'newest' or 'priority'");
        }
        "service.dedup_time_fallback" if !matches!(value, "created" | "none") => {
            anyhow::bail!("{key}: expected 'created' or 'none'");
        }
        "autolock.on_logout" | "autolock.on_session_lock" if !matches!(value, "true" | "false") => {
            anyhow::bail!("{key}: expected 'true' or 'false'");
        }
        "service.refresh_interval_secs"
        | "autolock.idle_timeout_minutes"
        | "autolock.max_unlocked_minutes" => {
            value
                .parse::<u64>()
                .map_err(|_| anyhow::anyhow!("{key}: expected a non-negative integer"))?;
        }
        _ => {}
    }
    Ok(())
}
