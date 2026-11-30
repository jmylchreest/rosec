//! `rosec provider remove-password <vault-id> <entry-id>`
//!
//! Remove an unlock password from a vault. The vault must be unlocked and must
//! have at least 2 passwords.

use anyhow::Result;

use crate::cli::ProviderRemovePasswordArgs;
use crate::{open_tty_owned_fd, prompt_field};

use super::{PasswordManagement, password_management};

pub async fn run(args: &ProviderRemovePasswordArgs) -> Result<()> {
    let vault_id = args.id.as_str();
    let entry_id = args.entry_id.as_str();

    let (proxy, management) = password_management(vault_id).await?;

    let (entries, local) = match management {
        PasswordManagement::Native => (proxy.call("ListPasswords", &(vault_id,)).await?, false),
        PasswordManagement::LoginPassword { entries, .. } => (entries, true),
    };

    let target = entries
        .iter()
        .find(|(id, _)| id == entry_id)
        .ok_or_else(|| {
            anyhow::anyhow!("password entry '{entry_id}' not found in vault '{vault_id}'")
        })?;

    let label_display = if target.1.is_empty() {
        "(no label)".to_string()
    } else {
        target.1.clone()
    };

    println!("Removing password entry: {entry_id} {label_display}");

    if local {
        let tty = open_tty_owned_fd()?;
        let _: String = proxy
            .call("ConfigureLoginPassword", &(vault_id, tty, "", entry_id))
            .await?;
        println!(
            "Removed Linux login password entry '{entry_id}' for '{vault_id}' on this installation."
        );
        return Ok(());
    }

    let current = prompt_field("Current vault password", "", "password").await?;
    let _: () = proxy
        .call("RemovePassword", &(vault_id, current.as_bytes(), entry_id))
        .await?;

    println!("Removed password entry '{entry_id}' from vault '{vault_id}'.");
    Ok(())
}
