//! `rosec provider auth <id>` — interactively authenticate a provider.
//!
//! Opens `/dev/tty` and passes the fd to `rosecd` via D-Bus fd-passing.
//! All credential prompting happens inside the daemon — credentials never
//! appear in any D-Bus message payload.

use anyhow::Result;

use crate::cli::ProviderAuthArgs;
use crate::{conn, open_tty_owned_fd};

pub async fn run(args: &ProviderAuthArgs) -> Result<()> {
    let provider_id = args.id.as_str();
    let force = args.force;

    authenticate(conn().await?, provider_id, force).await?;

    if force {
        println!("Provider '{provider_id}' re-registered.");
    } else {
        println!("Provider '{provider_id}' authenticated.");
    }
    Ok(())
}

pub(crate) async fn authenticate(
    connection: zbus::Connection,
    provider_id: &str,
    force: bool,
) -> Result<()> {
    let proxy = crate::verified_proxy(connection).await?;
    let tty_fd = open_tty_owned_fd()?;
    let _: () = proxy
        .call("AuthProviderWithTty", &(provider_id, tty_fd, force))
        .await?;

    Ok(())
}
