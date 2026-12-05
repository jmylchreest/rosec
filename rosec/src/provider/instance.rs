//! One dispatch path for both modern and deprecated instance commands.
use crate::cli::{
    PasswordOperation, ProviderAddPasswordArgs, ProviderAuthArgs, ProviderOperation,
    ProviderRemovePasswordArgs, ProviderRequest,
};
use anyhow::{Result, bail};
pub async fn run(request: ProviderRequest) -> Result<()> {
    let id = request.id;
    match request.operation {
        ProviderOperation::PurgeLegacyCache { yes } => {
            let path = rosec_wasm::cache::legacy_vault_path(&id)?;
            if !yes {
                bail!(
                    "Pass --yes to delete {}. All configurations using this ID share the legacy snapshot.",
                    path.display()
                );
            }
            if rosec_wasm::cache::delete_cache_file(&id)? {
                println!("Removed {}", path.display());
            } else {
                println!("No legacy snapshot at {}", path.display());
            }
            Ok(())
        }
        ProviderOperation::Unlock { force } => {
            super::auth::run(&ProviderAuthArgs { id, force }).await
        }
        ProviderOperation::Password { action } => match action {
            PasswordOperation::Add {
                label,
                login_password,
                fido2,
            } => {
                super::add_password::run(ProviderAddPasswordArgs {
                    id,
                    label,
                    login_password,
                    fido2,
                })
                .await
            }
            PasswordOperation::Remove { entry_id } => {
                super::remove_password::run(&ProviderRemovePasswordArgs { id, entry_id }).await
            }
            PasswordOperation::List => super::list_passwords::run(&id).await,
            PasswordOperation::Change => super::change_password::run(&id).await,
        },
        operation => {
            let conn = crate::conn().await?;
            let proxy = zbus::Proxy::new(
                &conn,
                "org.freedesktop.secrets",
                "/org/rosec/Daemon",
                "org.rosec.Daemon",
            )
            .await?;
            let entries = crate::provider_status_entries(&proxy).await?;
            let (entry, message, reason) = entries
                .into_iter()
                .find(|(entry, _, _)| entry.0 == id)
                .ok_or_else(|| anyhow::anyhow!("provider '{id}' is not active"))?;
            match operation {
                ProviderOperation::Status => {
                    let classes = crate::provider_classes(&proxy).await?;
                    crate::render_provider_table(
                        &[(entry, message, reason)],
                        &classes,
                        &[],
                        &|_| false,
                        "",
                    );
                    Ok(())
                }
                ProviderOperation::Sync => {
                    if !entry.8.iter().any(|c| c == "Sync") {
                        bail!(rosec_core::Capability::Sync.unsupported_message(&id));
                    }
                    let count: u32 = proxy.call("SyncProvider", &(id.as_str(),)).await?;
                    println!("Synced '{id}': {count} items");
                    Ok(())
                }
                _ => unreachable!(),
            }
        }
    }
}
