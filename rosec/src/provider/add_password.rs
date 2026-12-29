//! `rosec provider <id> password add [--login-password] [--label <label>]`
//!
//! Add a native vault wrapping entry or enroll a local Linux login password.

use anyhow::{Result, bail};

use crate::cli::ProviderAddPasswordArgs;
use crate::prompt_field;

use super::{PasswordManagement, default_password_label, password_management};

pub async fn run(args: ProviderAddPasswordArgs) -> Result<()> {
    let vault_id = args.id.as_str();

    if let Some(device) = args.fido2 {
        return crate::hardware::enroll(vault_id, device.as_deref(), args.label).await;
    }

    let label = args.label.unwrap_or_else(default_password_label);
    let (proxy, management) = password_management(vault_id).await?;

    if matches!(management, PasswordManagement::RemoveLoginPassword(_)) {
        bail!(
            "Enrollment requires a master password. You can still remove the existing login entry for '{vault_id}'."
        );
    }
    if let PasswordManagement::LoginPassword { .. } = management {
        if !args.login_password {
            if !super::has_capability(&proxy, vault_id, rosec_core::Capability::OfflineCache)
                .await?
            {
                bail!(
                    "If '{vault_id}' uses a master password, rerun with --login-password to enroll your Linux login password. Enrollment is unavailable for key-file-only databases."
                );
            }
            bail!(
                "Provider '{vault_id}' supports login-password enrollment. To let your Linux login password unlock it on this installation, rerun with --login-password."
            );
        }
        let entry_id =
            super::configure_login_password(proxy.connection(), vault_id, &label, "").await?;
        println!(
            "Enrolled Linux login password entry {entry_id} (label: {label}) for '{vault_id}' on this installation."
        );
        return Ok(());
    }

    if args.login_password {
        bail!(
            "Native vault '{vault_id}' uses password wrapping. Rerun without --login-password to add a vault password."
        );
    }

    let proxy = crate::verified_proxy(proxy.connection().clone()).await?;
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
