//! `rosec unlock` — unlock all syncable providers via TTY fd-passing, or via
//! the graphical prompt with `--gui`.

use anyhow::Result;

use crate::{ProviderEntry, conn, open_tty_owned_fd, provider_status_entries};

fn hardware_providers(providers: &[(ProviderEntry, String, String)]) -> impl Iterator<Item = &str> {
    providers
        .iter()
        .filter(|((_, _, kind, locked, _, _, _, _, caps), _, _)| {
            *locked && (kind == "local" || caps.iter().any(|c| c == "LoginPassword"))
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
    let conn = conn().await?;

    let mut proxy = if prefer_fido {
        crate::hardware::verified_proxy(conn.clone()).await?
    } else {
        zbus::Proxy::new(
            &conn,
            "org.freedesktop.secrets",
            "/org/rosec/Daemon",
            "org.rosec.Daemon",
        )
        .await?
    };
    let mut providers = provider_status_entries(&proxy).await?;
    let devices = if !password_only && hardware_providers(&providers).next().is_some() {
        crate::hardware::sweep_devices(device)?
    } else {
        Vec::new()
    };
    if !devices.is_empty() && !prefer_fido {
        // Automatic discovery has found a key. Bind the hardware ceremony and
        // any subsequent password prompt to the same verified connection.
        proxy = crate::hardware::verified_proxy(conn).await?;
        providers = provider_status_entries(&proxy).await?;
    }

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

    type ResultEntry = (String, bool, String); // (provider_id, success, message)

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
    let results: Vec<ResultEntry> = reply.map_err(|error| {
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
    })?;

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
