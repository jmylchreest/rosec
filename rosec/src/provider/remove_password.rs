//! `rosec provider remove-password <vault-id> <entry-id>`
//!
//! Remove an unlock password from a vault. The vault must be unlocked and must
//! have at least 2 passwords.

use anyhow::{Context, Result};

use crate::cli::ProviderRemovePasswordArgs;
use crate::prompt_field;

use super::{PasswordManagement, password_management};

pub async fn run(args: &ProviderRemovePasswordArgs) -> Result<()> {
    let vault_id = args.id.as_str();
    let entry_id = args.entry_id.as_str();

    let (proxy, entries, local) = match password_management(vault_id).await {
        Ok((proxy, PasswordManagement::Native)) => {
            let proxy = rosec_pam::verified_daemon_proxy(
                proxy.connection().clone(),
                rosec_pam::system_identity::identify,
            )
            .await
            .context("verify rosecd before removing a native wrapping entry")?;
            let entries = proxy.call("ListPasswords", &(vault_id,)).await?;
            (proxy, entries, false)
        }
        Ok((proxy, PasswordManagement::LoginPassword { mut entries, .. })) => {
            entries.extend(super::cache_hardware_labels(&proxy, vault_id).await?);
            (proxy, entries, true)
        }
        Err(password_error) => {
            // Hardware entries live in the cache owner and remain removable
            // when the separate login-password file cannot be read.
            let Ok(proxy) =
                super::password_proxy(vault_id, rosec_core::Capability::LoginPassword).await
            else {
                return Err(password_error);
            };
            let entries = super::cache_hardware_labels(&proxy, vault_id).await?;
            if !entries.iter().any(|(id, _)| id == entry_id) {
                return Err(password_error);
            }
            (proxy, entries, true)
        }
    };

    let target = entries
        .iter()
        .find(|(id, _)| id == entry_id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "password entry '{}' not found in vault '{}'",
                entry_id.escape_debug(),
                vault_id.escape_debug()
            )
        })?;

    let label_display = if target.1.is_empty() {
        "(no label)"
    } else {
        target.1.as_str()
    };

    println!(
        "Removing password entry: {} {}",
        entry_id.escape_debug(),
        label_display.escape_debug()
    );

    if local {
        super::configure_login_password(proxy.connection(), vault_id, "", entry_id).await?;
        println!(
            "Removed local unlock entry '{}' for '{}' on this installation.",
            entry_id.escape_debug(),
            vault_id.escape_debug()
        );
        return Ok(());
    }

    let current = prompt_field("Current vault password", "", "password").await?;
    anyhow::ensure!(
        current.len() <= 4096,
        "Recovery password exceeds the 4096-byte pipe limit"
    );
    let fd = crate::password_to_pipe_fd(current.as_bytes())?;
    let _: () = proxy
        .call("RemovePasswordFromPipe", &(vault_id, fd, entry_id))
        .await
        .map_err(zbus::fdo::Error::from)
        .map_err(|error| match error {
            zbus::fdo::Error::UnknownMethod(_) => anyhow::anyhow!(
                "Upgrade rosecd to remove native wrapping entries using a private password pipe"
            ),
            other => other.into(),
        })?;

    println!(
        "Removed password entry '{}' from vault '{}'.",
        entry_id.escape_debug(),
        vault_id.escape_debug()
    );
    Ok(())
}
