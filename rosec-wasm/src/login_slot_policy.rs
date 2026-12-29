use std::collections::HashMap;

use crate::WasmProviderConfig;
use rosec_core::config::ProviderEntry;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) fn registration_field(kind: &str) -> Option<&'static str> {
    match kind {
        "protonpass" => Some("personal_access_token"),
        "bitwarden-sm" => Some("access_token"),
        _ => None,
    }
}

/// Follow the guest's identity URL precedence. Only the origin belongs in a prompt:
/// custom endpoints can contain credentials and query parameters.
pub(crate) fn sign_in_context(kind: &str, options: &HashMap<String, Value>) -> Option<String> {
    if kind != "bitwarden-pm" {
        return None;
    }
    let option = |name| options.get(name).and_then(Value::as_str);
    let endpoint = match (option("api_url"), option("identity_url")) {
        (Some(_), Some(identity)) => identity,
        _ => option("base_url").unwrap_or_else(|| {
            if option("region").is_some_and(|region| region.eq_ignore_ascii_case("eu")) {
                "https://identity.bitwarden.eu"
            } else {
                "https://identity.bitwarden.com"
            }
        }),
    };
    let origin = url::Url::parse(endpoint)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())?
        .origin()
        .ascii_serialization();
    let account = option("email").filter(|email| {
        !email.is_empty() && email.len() <= 320 && email.bytes().all(|b| b.is_ascii_graphic())
    });
    Some(match account {
        Some(email) => format!("Account   {email}\nServer    {origin}"),
        None => format!("Server    {origin}"),
    })
}

pub(crate) fn uses_live_credential(kind: &str) -> bool {
    kind == "keepassxc-file"
}

pub(crate) fn has_cache_policy(entry: &ProviderEntry) -> bool {
    !uses_live_credential(&entry.kind) && configured_binding(entry).is_some()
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
        "bitwarden-sm" => {
            let option = |name| options.get(name).and_then(Value::as_str);
            let organization = option("organization_id").filter(|id| !id.is_empty())?;
            let server = match option("server_url") {
                Some(url) => ("custom", url.trim_end_matches('/')),
                None if option("region").is_some_and(|r| r.eq_ignore_ascii_case("eu")) => {
                    ("region", "eu")
                }
                None => ("region", "us"),
            };
            let identity = serde_json::to_vec(&(id, kind, organization, server)).ok()?;
            Some(Sha256::digest(identity).into())
        }
        "protonpass" => {
            let endpoint = options
                .get("api_url")
                .and_then(Value::as_str)
                .unwrap_or("https://pass-api.proton.me");
            Some(Sha256::digest(serde_json::to_vec(&(id, kind, endpoint)).ok()?).into())
        }
        kind if uses_live_credential(kind) => {
            let path = options
                .get("path")?
                .as_str()
                .filter(|path| !path.is_empty())?;
            let key_file = options
                .get("key_file")
                .and_then(Value::as_str)
                .unwrap_or("");
            Some(Sha256::digest(serde_json::to_vec(&(id, kind, path, key_file)).ok()?).into())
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
    policy: &crate::policy::PluginPolicy,
) -> anyhow::Result<[u8; 32]> {
    use anyhow::Context;
    let mut options = policy.options_for_provider(entry, || {
        if entry.kind != "bitwarden-pm" {
            return Ok(None);
        }
        let bytes =
            crate::bounded_file::read(&crate::cache::data_directory()?.join("device_id"), 8192)
                .context("cannot identify the managed Bitwarden device for cache revocation")?;
        let id = std::str::from_utf8(&bytes)?.trim();
        anyhow::ensure!(!id.is_empty(), "managed Bitwarden device ID is empty");
        Ok(Some(id.to_owned()))
    })?;
    policy.use_guest_paths(&mut options);
    identity(&entry.id, &entry.kind, &options).context("unsupported offline enrollment provider")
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sign_in_context_uses_configured_identity_origin_only() {
        let mut options = HashMap::from([
            ("email".into(), json!("me@example.test")),
            ("region".into(), json!("EU")),
        ]);
        assert!(
            sign_in_context("bitwarden-pm", &options)
                .unwrap()
                .contains("https://identity.bitwarden.eu")
        );
        options.insert(
            "base_url".into(),
            json!("https://vault.example.test:8443/subpath"),
        );
        assert!(
            sign_in_context("bitwarden-pm", &options)
                .unwrap()
                .contains("https://vault.example.test:8443")
        );
        options.insert("api_url".into(), json!("https://api.example.test"));
        options.insert(
            "identity_url".into(),
            json!("https://user:secret@auth.example.test/id?token=secret"),
        );
        assert_eq!(
            sign_in_context("bitwarden-pm", &options).unwrap(),
            "Account   me@example.test\nServer    https://auth.example.test"
        );
        options.insert("email".into(), json!("bad\nServer: untrusted"));
        assert_eq!(
            sign_in_context("bitwarden-pm", &options).unwrap(),
            "Server    https://auth.example.test"
        );
        assert!(sign_in_context("protonpass", &options).is_none());
    }
}
