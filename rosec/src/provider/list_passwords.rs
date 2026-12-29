//! `rosec provider list-passwords <vault-id>`
//!
//! List the wrapping entries (unlock passwords) for a vault. The vault must be
//! unlocked. Shows the entry ID and label for each password.

use anyhow::Result;
use std::collections::HashSet;

use super::{PasswordManagement, password_management};

pub async fn run(vault_id: &str) -> Result<()> {
    let (proxy, management) = match password_management(vault_id).await {
        Ok(status) => status,
        Err(error) => {
            if let Ok((_, keys)) = super::independent_cache_entries(vault_id).await
                && !keys.is_empty()
            {
                let ids = keys.iter().map(|(id, _)| id.clone()).collect();
                let scope = format!("'{}' on this installation", vault_id.escape_debug());
                print_entries(&scope, &keys, Some(&ids), false);
            }
            return Err(error);
        }
    };

    let native = matches!(management, PasswordManagement::Native);
    let mut cache_keys = HashSet::new();
    let (entries, scope) = match management {
        PasswordManagement::Native => (
            proxy.call("ListPasswords", &(vault_id,)).await?,
            format!("vault '{}'", vault_id.escape_debug()),
        ),
        PasswordManagement::RemoveLoginPassword(entries) => (
            entries,
            format!("'{}' on this installation", vault_id.escape_debug()),
        ),
        PasswordManagement::LoginPassword {
            mut entries,
            snapshot_present,
        } => {
            if !snapshot_present
                && super::has_capability(&proxy, vault_id, rosec_core::Capability::OfflineCache)
                    .await?
            {
                println!("No offline snapshot is present.");
            }
            let keys = super::cache_hardware_labels(&proxy, vault_id).await?;
            cache_keys.extend(keys.iter().map(|(id, _)| id.clone()));
            entries.extend(keys);
            (
                entries,
                format!("'{}' on this installation", vault_id.escape_debug()),
            )
        }
    };

    if entries.is_empty() {
        println!("No password entries found for {scope}.");
        return Ok(());
    }

    let hardware = if native {
        match proxy
            .call::<_, _, Vec<(String, Vec<u8>, Vec<u8>)>>("HardwareEntries", &(vault_id,))
            .await
            .map_err(zbus::fdo::Error::from)
        {
            Ok(entries) => Some(entries.into_iter().map(|(id, _, _)| id).collect()),
            Err(zbus::fdo::Error::UnknownMethod(_) | zbus::fdo::Error::NotSupported(_)) => {
                Some(HashSet::new())
            }
            Err(_) => None,
        }
    } else {
        Some(cache_keys)
    };
    print_entries(&scope, &entries, hardware.as_ref(), native);
    Ok(())
}

fn print_entries(
    scope: &str,
    entries: &[(String, String)],
    hardware: Option<&HashSet<String>>,
    native: bool,
) {
    println!("Password entries for {scope}:");
    crate::table::print(
        "  ",
        &["ENTRY ID", "TYPE", "LABEL"],
        entries.iter().map(|(id, label)| {
            let kind = match hardware {
                Some(keys) if keys.contains(id) => "Security key",
                Some(_) if !native => "Linux login",
                Some(_) => "Password",
                None => "Wrapping entry",
            };
            let label = if label.is_empty() { "(none)" } else { label };
            [
                id.escape_debug().to_string(),
                kind.to_owned(),
                label.escape_debug().to_string(),
            ]
        }),
    );
}
