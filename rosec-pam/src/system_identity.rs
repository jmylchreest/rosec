use anyhow::Result;
use std::time::Duration;

pub const NAME: &str = "org.rosec.PamIdentity1";
pub const PATH: &str = "/org/rosec/PamIdentity1";
// The helper's session environment must never select the system verifier.
pub const SYSTEM_BUS: &str = "unix:path=/run/dbus/system_bus_socket";

pub async fn identify(process: zbus::OwnedFd) -> Result<(u64, u64)> {
    let connection = zbus::connection::Builder::address(SYSTEM_BUS)
        .method_timeout(Duration::from_secs(2))
        .build()
        .await?;
    let bus = zbus::fdo::DBusProxy::new(&connection).await?;
    let name = zbus::names::WellKnownName::try_from(NAME)?;
    // Authenticate the unique owner before the call. It can exit as soon as
    // its reply is dispatched.
    for _ in 0..8 {
        bus.start_service_by_name(name.clone(), 0).await?;
        let result = async {
            let owner = bus.get_name_owner(name.clone().into()).await?;
            let uid = bus.get_connection_unix_user(owner.clone().into()).await?;
            if uid != 0 {
                return Err(zbus::fdo::Error::AccessDenied(
                    "PAM verifier must be owned by root".into(),
                ));
            }
            let verifier = zbus::Proxy::new(&connection, owner.clone(), PATH, NAME).await?;
            let result = verifier
                .call("Identify", &(&process,))
                .await
                .map_err(zbus::fdo::Error::from);
            // The bus can deny a send after the pinned connection loses the
            // well-known name that grants it access under the bus policy.
            if matches!(result, Err(zbus::fdo::Error::AccessDenied(_)))
                && bus.get_name_owner(name.clone().into()).await.as_ref().ok() != Some(&owner)
            {
                return Err(zbus::fdo::Error::NameHasNoOwner(
                    "PAM verifier exited".into(),
                ));
            }
            result
        }
        .await;
        match result {
            Err(
                zbus::fdo::Error::NameHasNoOwner(_)
                | zbus::fdo::Error::ServiceUnknown(_)
                | zbus::fdo::Error::NoReply(_),
            ) => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            result => return Ok(result?),
        }
    }
    anyhow::bail!("PAM verifier disconnected before responding")
}
