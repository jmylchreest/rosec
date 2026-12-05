//! `rosec provider list` — show all configured providers with lock state.

use anyhow::Result;

use crate::{conn, load_config, render_provider_table};

pub async fn run() -> Result<()> {
    let cfg = load_config()?;
    if cfg.provider.is_empty() {
        println!("No providers configured. Run `rosec provider add <kind>` to add one.");
        return Ok(());
    }

    // Collect disabled entries from config (they won't appear in D-Bus).
    let disabled: Vec<&rosec_core::config::ProviderEntry> =
        cfg.provider.iter().filter(|p| !p.enabled).collect();

    // Try D-Bus first for live state.
    if let Ok(conn) = conn().await
        && let Ok(proxy) = zbus::Proxy::new(
            &conn,
            "org.freedesktop.secrets",
            "/org/rosec/Daemon",
            "org.rosec.Daemon",
        )
        .await
        && let Ok(entries) = crate::provider_status_entries(&proxy).await
    {
        if entries.is_empty() && disabled.is_empty() {
            println!("No providers configured. Run `rosec provider add <kind>` to add one.");
            return Ok(());
        }

        let registry = rosec_wasm::discovery::scan_plugins(
            cfg.service.wasm_prefer,
            cfg.service.wasm_verify,
            &cfg.service.wasm_trusted_key,
        );
        let is_experimental_kind = |k: &str| -> bool {
            registry
                .get(k)
                .map(|p| p.manifest.experimental)
                .unwrap_or(false)
        };

        let classes = crate::provider_classes(&proxy).await?;
        let any_experimental =
            render_provider_table(&entries, &classes, &disabled, &is_experimental_kind, "");
        println!(
            "\nCAPS: S=Sync W=Write s=Ssh K=KeyWrapping P=PasswordChange C=Cache N=Notifications F=Fido2"
        );
        if any_experimental {
            println!("*: experimental provider — interfaces and behaviour may change");
        }
        return Ok(());
    }

    // Fallback: read config directly (daemon not running).
    crate::table::print(
        "",
        &["ID", "KIND", "STATE"],
        cfg.provider.iter().map(|entry| {
            let state = if entry.enabled {
                "(daemon not running)"
            } else {
                "disabled"
            };
            [entry.id.as_str(), entry.kind.as_str(), state]
        }),
    );
    Ok(())
}
