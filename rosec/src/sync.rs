//! `rosec sync` — manually trigger a sync on all syncable providers.

use anyhow::Result;

use crate::{ProviderEntry, conn};

pub async fn run() -> Result<()> {
    let conn = conn().await?;
    let proxy = zbus::Proxy::new(
        &conn,
        "org.freedesktop.secrets",
        "/org/rosec/Daemon",
        "org.rosec.Daemon",
    )
    .await?;

    let providers: Vec<ProviderEntry> = proxy.call("ProviderList", &()).await?;

    for (id, _name, _kind, _locked, _, _, _, _, capabilities) in &providers {
        if !capabilities.iter().any(|c| c == "Sync") {
            continue;
        }
        eprint!("Syncing '{id}'...");
        match proxy.call::<_, _, u32>("SyncProvider", &(id,)).await {
            Ok(count) => {
                println!(" {count} items");
            }
            Err(ref error) if crate::extract_locked_provider(error).is_some() => {
                // Daemon says this provider needs credentials first.
                let provider_id = crate::extract_locked_provider(error).unwrap();
                eprintln!(" locked");
                crate::provider::auth::authenticate(conn.clone(), &provider_id, false).await?;
                eprint!("Syncing '{id}' (retrying)...");
                match proxy.call::<_, _, u32>("SyncProvider", &(id,)).await {
                    Ok(count) => println!(" {count} items"),
                    Err(e) => eprintln!(" failed: {}", crate::cli_error(e.into())),
                }
            }
            Err(e) => eprintln!(" failed: {}", crate::cli_error(e.into())),
        }
    }

    Ok(())
}
