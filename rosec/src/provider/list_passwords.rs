//! `rosec provider list-passwords <vault-id>`
//!
//! List the wrapping entries (unlock passwords) for a vault. The vault must be
//! unlocked. Shows the entry ID and label for each password.

use anyhow::Result;

use super::{PasswordManagement, password_management};

pub async fn run(vault_id: &str) -> Result<()> {
    let (proxy, management) = password_management(vault_id).await?;

    let (entries, scope) = match management {
        PasswordManagement::Native => (
            proxy.call("ListPasswords", &(vault_id,)).await?,
            format!("vault '{vault_id}'"),
        ),
        PasswordManagement::LoginPassword {
            entries,
            snapshot_present,
        } => {
            if !snapshot_present {
                println!("No offline snapshot is present.");
            }
            (
                entries,
                format!("'{vault_id}' on this installation (Linux login password)"),
            )
        }
    };

    if entries.is_empty() {
        println!("No password entries found for {scope}.");
        return Ok(());
    }

    println!("Password entries for {scope}:\n");
    println!("  {:<40} LABEL", "ENTRY ID");
    println!("  {:<40} -----", "--------");
    for (id, label) in &entries {
        let display_label = if label.is_empty() { "(none)" } else { label };
        println!("  {:<40} {}", id, display_label);
    }

    Ok(())
}
