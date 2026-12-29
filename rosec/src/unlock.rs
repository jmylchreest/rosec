//! `rosec unlock` — unlock all syncable providers via TTY fd-passing, or via
//! the graphical prompt with `--gui`.

use anyhow::Result;

use crate::{ProviderEntry, conn, open_tty_owned_fd, provider_status_entries};

fn hardware_providers(providers: &[(ProviderEntry, String, String)]) -> impl Iterator<Item = &str> {
    providers
        .iter()
        .filter(|((_, _, kind, locked, _, _, _, _, caps), _, _)| {
            *locked
                && (kind == "local"
                    || (caps.iter().any(|c| c == "LoginPassword")
                        && caps.iter().any(|c| c == "OfflineCache")))
        })
        .map(|((id, ..), _, _)| id.as_str())
}

pub async fn run(
    gui: bool,
    local_only: bool,
    password_only: bool,
    prefer_fido: bool,
    device: Option<&std::path::Path>,
) -> Result<()> {
    let proxy = crate::verified_proxy(conn().await?).await?;
    let providers = provider_status_entries(&proxy).await?;
    let devices = if !password_only && hardware_providers(&providers).next().is_some() {
        crate::hardware::sweep_devices(device)?
    } else {
        Vec::new()
    };
    if providers.is_empty() {
        println!("No providers configured. Run `rosec provider add <kind>` to add one.");
        return Ok(());
    }

    let any_locked = providers
        .iter()
        .any(|((_, _, _, locked, ..), _, _)| *locked);
    if !any_locked {
        for ((id, ..), _, _) in &providers {
            println!("  {id}: already unlocked");
        }
        return Ok(());
    }

    let hardware_success = crate::hardware::unlock_available(
        &proxy,
        hardware_providers(&providers),
        gui,
        prefer_fido,
        &devices,
    )
    .await?;

    let results = password_unlock(&proxy, gui, local_only).await?;

    for (id, success, message) in &results {
        if *success || gui {
            println!("  {id}: {message}");
        }
    }
    if !hardware_success && !results.is_empty() && results.iter().all(|(_, success, _)| !success) {
        anyhow::bail!("No providers were unlocked");
    }
    Ok(())
}

async fn password_unlock(
    proxy: &zbus::Proxy<'_>,
    gui: bool,
    local_only: bool,
) -> Result<Vec<(String, bool, String)>> {
    // Both methods run the same walk inside rosecd and return the same tuples;
    // they differ only in where the daemon renders its prompts.
    let reply = if gui {
        let method = if local_only {
            "UnlockLocalWithPrompt"
        } else {
            "UnlockWithPrompt"
        };
        proxy.call(method, &()).await
    } else {
        // Pass the caller's TTY fd to the daemon via D-Bus fd-passing.
        // All credential prompting happens inside rosecd — credentials never
        // appear in any D-Bus message payload.
        let tty_fd = open_tty_owned_fd()?;
        eprintln!("Unlocking…");
        let method = if local_only {
            "UnlockLocalWithTty"
        } else {
            "UnlockWithTty"
        };
        proxy.call(method, &(tty_fd,)).await
    };
    reply.map_err(|error| {
        let unknown_method = match &error {
            zbus::Error::MethodError(name, ..) => {
                name.as_str() == "org.freedesktop.DBus.Error.UnknownMethod"
            }
            zbus::Error::FDO(inner) => matches!(inner.as_ref(), zbus::fdo::Error::UnknownMethod(_)),
            _ => false,
        };
        if local_only && unknown_method {
            anyhow::anyhow!(
                "Upgrade rosecd to use --local-only. The running daemon does not support it."
            )
        } else {
            error.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::private_bus::PrivateBus;
    use std::sync::Arc;

    #[test]
    fn live_login_slots_do_not_trigger_a_security_key_scan() {
        let provider = |kind: &str, caps: &[&str]| {
            let entry: super::ProviderEntry = (
                kind.into(),
                String::new(),
                kind.into(),
                true,
                false,
                false,
                0,
                0,
                caps.iter().map(|s| s.to_string()).collect(),
            );
            (entry, String::new(), String::new())
        };
        let entries = [
            provider("local", &[]),
            provider("keepassxc-file", &["LoginPassword"]),
            provider("bitwarden-pm", &["LoginPassword", "OfflineCache"]),
        ];
        assert_eq!(
            super::hardware_providers(&entries).collect::<Vec<_>>(),
            ["local", "bitwarden-pm"]
        );
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_only_never_falls_back_to_an_older_daemons_unlock_method() {
        struct Legacy(Arc<std::sync::atomic::AtomicBool>);
        #[zbus::interface(name = "org.rosec.Daemon")]
        impl Legacy {
            fn unlock_with_prompt(&self) -> Vec<(String, bool, String)> {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                Vec::new()
            }
        }
        let bus = PrivateBus::new();
        let online = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let _server = zbus::connection::Builder::address(bus.address.as_str())
            .name("org.freedesktop.secrets")
            .serve_at("/org/rosec/Daemon", Legacy(Arc::clone(&online)))
            .build()
            .await
            .unwrap();
        let conn = zbus::connection::Builder::address(bus.address.as_str())
            .build()
            .await
            .unwrap();
        let proxy = zbus::Proxy::new(
            &conn,
            "org.freedesktop.secrets",
            "/org/rosec/Daemon",
            "org.rosec.Daemon",
        )
        .await
        .unwrap();
        let error = super::password_unlock(&proxy, true, true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Upgrade rosecd"));
        assert!(!online.load(std::sync::atomic::Ordering::SeqCst));
    }
}
