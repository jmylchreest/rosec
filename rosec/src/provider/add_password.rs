//! `rosec provider add-password <id> [--label <label>]`
//!
//! Add a new unlock password to a vault. The vault must be unlocked (running in
//! rosecd).

use anyhow::{Result, bail};

use crate::cli::ProviderAddPasswordArgs;
use crate::prompt_field;

use super::default_password_label;

pub async fn run(args: ProviderAddPasswordArgs) -> Result<()> {
    let vault_id = args.id.as_str();
    let proxy = super::password_proxy(vault_id, rosec_core::Capability::KeyWrapping).await?;

    // Default label: user@hostname
    let label = args.label.unwrap_or_else(default_password_label);

    let current = prompt_field("Current vault password", "", "password").await?;
    let pw = prompt_field("New password", "", "password").await?;
    if pw.is_empty() {
        bail!("password cannot be empty");
    }
    let pw_confirm = prompt_field("Confirm password", "", "password").await?;
    if pw.as_str() != pw_confirm.as_str() {
        bail!("passwords do not match");
    }

    let entry_id: String = proxy
        .call(
            "AddPassword",
            &(vault_id, current.as_bytes(), pw.as_bytes(), &label),
        )
        .await?;

    println!("Added password entry {entry_id} (label: {label}) to vault '{vault_id}'.");
    Ok(())
}
