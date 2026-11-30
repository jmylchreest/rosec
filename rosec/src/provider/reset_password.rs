//! `rosec provider <id> password reset`
//!
//! Replace all unlock passwords on an already-unlocked local vault. The vault
//! contents remain unchanged; every previous unlock password stops working.

use anyhow::{Result, bail};

use crate::{conn, password_to_pipe_fd, prompt_field};

pub async fn run(vault_id: &str) -> Result<()> {
    let new_password = prompt_field("New vault password", "", "password").await?;
    if new_password.is_empty() {
        bail!("new password cannot be empty");
    }

    let confirmation = prompt_field("Confirm new vault password", "", "password").await?;
    if new_password.as_str() != confirmation.as_str() {
        bail!("passwords do not match");
    }

    let password_fd = password_to_pipe_fd(new_password.as_bytes())?;
    let conn = conn().await?;
    let proxy = zbus::Proxy::new(
        &conn,
        "org.freedesktop.secrets",
        "/org/rosec/Daemon",
        "org.rosec.Daemon",
    )
    .await?;

    let _: () = proxy
        .call("ResetProviderPassword", &(vault_id, password_fd))
        .await?;

    println!("All unlock passwords reset for vault '{vault_id}'.");
    Ok(())
}
