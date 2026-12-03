use std::collections::HashMap;

use crate::WasmProviderConfig;
use rosec_core::config::ProviderEntry;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) fn registration_field(kind: &str) -> Option<&'static str> {
    match kind {
        "protonpass" => Some("personal_access_token"),
        _ => None,
    }
}

fn identity(id: &str, kind: &str, options: &HashMap<String, Value>) -> Option<[u8; 32]> {
    match kind {
        "bitwarden-pm" => {
            let option = |name| options.get(name).and_then(Value::as_str);
            let server = match (option("api_url"), option("identity_url")) {
                (Some(api), Some(identity)) => ("custom", api, identity),
                _ => match option("base_url") {
                    Some(base) => ("base_url", base, ""),
                    None => ("region", option("region").unwrap_or("us"), ""),
                },
            };
            let identity =
                serde_json::to_vec(&(id, kind, option("email"), option("device_id"), server))
                    .ok()?;
            Some(Sha256::digest(identity).into())
        }
        "protonpass" => {
            let endpoint = options
                .get("api_url")
                .and_then(Value::as_str)
                .unwrap_or("https://pass-api.proton.me");
            Some(Sha256::digest(serde_json::to_vec(&(id, kind, endpoint)).ok()?).into())
        }
        _ => None,
    }
}

pub(crate) fn configured_binding(entry: &ProviderEntry) -> Option<[u8; 32]> {
    identity(
        &entry.id,
        &entry.kind,
        &crate::policy::guest_options_for_entry(entry),
    )
}

/// Resolve the cache identity of a retired account without creating a device ID.
pub(crate) fn snapshot_binding(
    entry: &ProviderEntry,
    configured: [u8; 32],
) -> anyhow::Result<[u8; 32]> {
    if entry.kind != "bitwarden-pm" {
        return Ok(configured);
    }
    let mut options = crate::policy::guest_options_for_entry(entry);
    if let std::collections::hash_map::Entry::Vacant(device) = options.entry("device_id".into()) {
        match crate::bounded_file::read(&crate::cache::data_directory()?.join("device_id"), 8192) {
            Ok(bytes) => {
                let id = std::str::from_utf8(&bytes)?.trim();
                if !id.is_empty() {
                    device.insert(Value::String(id.into()));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
    }
    Ok(identity(&entry.id, &entry.kind, &options).unwrap_or(configured))
}

pub(crate) fn binding(config: &WasmProviderConfig) -> Option<[u8; 32]> {
    if config.kind == "bitwarden-pm"
        && ["email", "device_id"].iter().any(|key| {
            config
                .options
                .get(*key)
                .and_then(Value::as_str)
                .is_none_or(str::is_empty)
        })
    {
        return None;
    }
    identity(&config.id, &config.kind, &config.options)
}
