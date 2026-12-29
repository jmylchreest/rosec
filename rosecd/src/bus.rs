//! Bus management for resilient D-Bus startup.
//!
//! When the session bus is unavailable (e.g. during initial login before the
//! graphical session starts), rosecd spawns an embedded [`busd`] broker on a
//! private Unix socket and connects to it.  A background watcher polls for
//! the session bus and migrates to it when it appears.
//!
//! All code in this module is gated behind `#[cfg(feature = "private-socket")]`.

use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rosec_secret_service::server::migrate_objects;
use rosec_secret_service::state::ServiceState;
use tokio::sync::oneshot;
use zbus::Connection;
use zbus::fdo::RequestNameFlags;

/// How the daemon is connected to a D-Bus bus.
pub enum BusMode {
    Session,
    /// Running an embedded private bus broker.
    Private {
        /// Path to the private socket.
        socket_path: PathBuf,
        /// Dropping the sender stops the broker on daemon shutdown.
        _broker: oneshot::Sender<()>,
    },
}

/// Parsed CLI flags for bus behaviour.
pub struct BusConfig {
    /// Explicit socket path (`--socket`).  Implies no migration.
    pub socket_path: Option<PathBuf>,
    /// Disable migration even if started on private bus (`--no-migrate`).
    pub no_migrate: bool,
    /// Poll interval for session bus detection (`--migrate-interval`).
    pub migrate_interval: Duration,
}

impl Default for BusConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            no_migrate: false,
            migrate_interval: Duration::from_secs(1),
        }
    }
}

/// Attempt to establish a D-Bus connection according to the bus configuration.
///
/// Returns the connection and the bus mode.  When `config.socket_path` is set,
/// always starts a private bus.  Otherwise, tries the session bus first and
/// falls back to a private bus if unavailable.
pub async fn establish_connection(config: &BusConfig) -> Result<(Connection, BusMode)> {
    // Explicit --socket: always use private bus.
    if let Some(ref path) = config.socket_path {
        let (conn, broker) = spawn_private_bus(path, false).await?;
        return Ok((
            conn,
            BusMode::Private {
                socket_path: path.clone(),
                _broker: broker,
            },
        ));
    }

    // Try session bus first.
    match Connection::session().await {
        Ok(conn) => {
            tracing::info!("connected to session bus");
            Ok((conn, BusMode::Session))
        }
        Err(session_err) => {
            tracing::info!("session bus unavailable ({session_err}), starting private bus");
            let path = default_private_socket_path()?;
            let (conn, broker) = spawn_private_bus(&path, true).await?;
            Ok((
                conn,
                BusMode::Private {
                    socket_path: path,
                    _broker: broker,
                },
            ))
        }
    }
}

/// Only the default runtime directory belongs to Rosec. An explicit socket
/// can share a directory with other files, so leave its permissions intact.
fn prepare_socket_parent(socket_path: &Path, managed: bool) -> Result<()> {
    let parent = socket_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .with_context(|| format!("create dir {}", parent.display()))?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    if !managed {
        let meta = parent.metadata()?;
        anyhow::ensure!(
            meta.uid() == uid && meta.mode() & 0o022 == 0,
            "use a socket directory you own that other users cannot write to: {}",
            parent.display()
        );
        return Ok(());
    }

    // Bind the permission change to the directory we actually checked.
    let dir = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .with_context(|| format!("open socket directory {}", parent.display()))?;
    anyhow::ensure!(
        dir.metadata()?.uid() == uid,
        "socket directory {} must belong to the current user",
        parent.display()
    );
    dir.set_permissions(std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("set permissions on {}", parent.display()))
}

/// Spawn an embedded `busd` broker on `socket_path` and return a client
/// connection to it.
///
/// Hold umask 0o077 across the bind so only the owner can access the
/// socket from the moment it is created. Scope is deliberately tight:
/// umask is process-global on Linux (not thread-local), so any other
/// tokio task creating files while we hold this picks up the restrictive
/// mode. Don't widen the bracket without auditing concurrent fs work.
async fn spawn_private_bus(
    socket_path: &Path,
    managed_parent: bool,
) -> Result<(Connection, oneshot::Sender<()>)> {
    prepare_socket_parent(socket_path, managed_parent)?;
    // SAFETY: umask(2) takes no pointers and has no preconditions; the
    // hazard is the process-global state noted above, not memory safety.
    let old_umask = unsafe { libc::umask(0o077) };
    let setup_result = spawn_private_bus_inner(socket_path).await;
    // Restore even on error — a stuck 0o077 would silently affect every
    // later fs creation in the daemon (logs, state files, etc.).
    unsafe { libc::umask(old_umask) };
    let result = setup_result?;
    // A default ACL on an existing directory can override the umask.
    anyhow::ensure!(
        socket_path.symlink_metadata()?.mode() & 0o077 == 0,
        "private socket {} is accessible to other users",
        socket_path.display()
    );
    Ok(result)
}

async fn spawn_private_bus_inner(socket_path: &Path) -> Result<(Connection, oneshot::Sender<()>)> {
    // busd probes existing sockets on Linux and replaces only stale ones.
    // Unlinking here would also destroy ordinary files or a running broker.
    let bind_address = busd::bus::address_of(socket_path);

    // busd 0.9 keeps the broker and its sockets on one LocalRuntime thread.
    // Signal readiness only after binding, and stop if startup is cancelled.
    let (ready, bound) = oneshot::channel();
    let (broker, stop) = oneshot::channel();
    std::thread::Builder::new()
        .name("rosec-busd".into())
        .spawn(move || {
            let runtime = match zruntime::LocalRuntime::new() {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready.send(Err(anyhow::Error::from(error)));
                    return;
                }
            };
            runtime.block_on(async {
                let mut bus = match busd::bus::Bus::for_address(Some(&bind_address)).await {
                    Ok(bus) => bus,
                    Err(error) => {
                        let _ = ready.send(Err(error));
                        return;
                    }
                };
                if ready.send(Ok(bus.address().clone())).is_ok() {
                    tokio::select! {
                        _ = stop => {},
                        result = bus.run() => if let Err(error) = result {
                            tracing::error!("private bus broker exited: {error}");
                        },
                    }
                }
                // Stopping the listener leaves established client tasks alive.
                // Disconnect them before the thread stops driving their I/O.
                #[cfg(target_os = "linux")]
                {
                    let routing = bus.peers().routing();
                    for name in routing.peer_names() {
                        if let Ok(peer) = routing.peer(name.as_str()) {
                            peer.client().connection().close();
                        }
                    }
                }
                let peers = bus.peers().downgrade();
                drop(bus);
                let drain = async {
                    while peers.upgrade().is_some() {
                        runtime.sleep(Duration::from_millis(10)).await;
                    }
                };
                if runtime
                    .timeout(Duration::from_secs(1), drain)
                    .await
                    .is_err()
                {
                    tracing::warn!("private bus clients did not finish shutdown");
                }
            });
        })
        .context("start private bus thread")?;
    let address = bound
        .await
        .context("private bus thread exited during startup")?
        .with_context(|| format!("create busd at {}", socket_path.display()))?;

    let conn = zbus::connection::Builder::address(address)
        .build()
        .await
        .with_context(|| format!("connect to private bus at {}", socket_path.display()))?;

    tracing::info!(socket = %socket_path.display(), "private bus broker started");

    Ok((conn, broker))
}

/// Default private socket path: `$XDG_RUNTIME_DIR/rosec/bus`.
fn default_private_socket_path() -> Result<PathBuf> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            anyhow::anyhow!("XDG_RUNTIME_DIR not set — cannot create private bus socket")
        })?;
    Ok(runtime_dir.join("rosec").join("bus"))
}

/// Background task that polls for the session bus and migrates when it appears.
///
/// When `Connection::session()` succeeds and `org.freedesktop.secrets` can be
/// claimed, re-registers all D-Bus objects on the session bus, swaps the
/// connection in `ServiceState`, and rebuilds the item cache.
///
/// Exits when:
/// - Migration succeeds
/// - Another provider already owns the name (no point retrying)
/// - The task is cancelled
pub async fn session_bus_watcher(state: Arc<ServiceState>, interval: Duration) {
    loop {
        tokio::time::sleep(interval).await;

        // Try to connect to the session bus.
        let session_conn = match Connection::session().await {
            Ok(c) => c,
            Err(_) => continue,
        };

        // Try to claim the well-known name.
        match session_conn
            .request_name_with_flags("org.freedesktop.secrets", RequestNameFlags::DO_NOT_QUEUE)
            .await
        {
            Ok(_) => {
                // Also claim the portal bus name on the session bus.
                if let Err(e) = session_conn
                    .request_name_with_flags(
                        "org.freedesktop.impl.portal.desktop.rosec",
                        RequestNameFlags::DO_NOT_QUEUE,
                    )
                    .await
                {
                    tracing::warn!("could not claim portal bus name on session bus: {e}");
                }

                // Name claimed — proceed with migration.
                match migrate_to_session_bus(&state, &session_conn).await {
                    Ok(()) => {
                        tracing::info!("migrated to session bus");
                        return;
                    }
                    Err(e) => {
                        tracing::warn!("migration to session bus failed: {e}");
                        // Release names since migration failed.
                        let _ = session_conn.release_name("org.freedesktop.secrets").await;
                        let _ = session_conn
                            .release_name("org.freedesktop.impl.portal.desktop.rosec")
                            .await;
                        // Retry on next tick — might be transient.
                        continue;
                    }
                }
            }
            Err(e) => {
                let owner_info = bus_name_owner_info(&session_conn).await;
                tracing::warn!(
                    "cannot claim org.freedesktop.secrets on session bus: {e}\n{owner_info}"
                );
                tracing::info!(
                    "staying on private bus — another Secret Service provider is active"
                );
                return;
            }
        }
    }
}

/// Perform the actual migration: re-register objects, swap connection, rebuild cache.
async fn migrate_to_session_bus(
    state: &Arc<ServiceState>,
    session_conn: &Connection,
) -> Result<()> {
    // Register top-level D-Bus objects on the session bus.
    migrate_objects(session_conn, state)
        .await
        .context("re-register top-level objects on session bus")?;

    // Clear registered items so refresh_cache re-registers them all on the
    // new connection's ObjectServer.
    state.clear_registered_items();

    // Rebuild the cache — this re-registers all dynamic SecretItem objects.
    if let Err(e) = state.refresh_cache().await {
        tracing::warn!("cache rebuild after migration failed: {e}");
        // Non-fatal — items will be registered on the next sync tick.
    }

    Ok(())
}

/// Query the session bus for who currently owns `org.freedesktop.secrets`.
async fn bus_name_owner_info(conn: &Connection) -> String {
    let proxy = match zbus::fdo::DBusProxy::new(conn).await {
        Ok(p) => p,
        Err(_) => return "  (could not query bus daemon)".to_string(),
    };

    let bus_name = match zbus::names::BusName::try_from("org.freedesktop.secrets") {
        Ok(n) => n,
        Err(_) => return "  (invalid bus name)".to_string(),
    };
    let unique_name = match proxy.get_name_owner(bus_name).await {
        Ok(n) => n.to_string(),
        Err(_) => return "  (no current owner)".to_string(),
    };

    let unique_bus_name = match zbus::names::BusName::try_from(unique_name.as_str()) {
        Ok(n) => n,
        Err(_) => return format!("  current owner: {unique_name}"),
    };
    let pid = match proxy.get_connection_unix_process_id(unique_bus_name).await {
        Ok(p) => p,
        Err(_) => return format!("  current owner: {unique_name} (PID unknown)"),
    };

    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    format!("  current owner: {comm} (PID {pid}, bus name {unique_name})")
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    #[tokio::test]
    async fn private_bus_preserves_files_and_active_listeners() {
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"keep").unwrap();
        assert!(spawn_private_bus_inner(&file).await.is_err());
        assert_eq!(std::fs::read(file).unwrap(), b"keep");

        let socket = dir.path().join("bus");
        let listener = UnixListener::bind(&socket).unwrap();
        let inode = socket.metadata().unwrap().ino();
        assert!(spawn_private_bus_inner(&socket).await.is_err());
        assert_eq!(socket.metadata().unwrap().ino(), inode);
        UnixStream::connect(&socket).unwrap();
        drop(listener);

        #[cfg(target_os = "linux")]
        {
            let (_service, _broker) = spawn_private_bus_inner(&socket).await.unwrap();
        }
    }

    #[test]
    fn private_bus_only_adjusts_the_default_directory() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("runtime/bus");
        let parent = socket.parent().unwrap();
        let mode = || parent.metadata().unwrap().mode() & 0o777;
        prepare_socket_parent(&socket, false).unwrap();
        assert_eq!(mode(), 0o700);
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750)).unwrap();
        prepare_socket_parent(&socket, false).unwrap();
        assert_eq!(mode(), 0o750);
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(prepare_socket_parent(&socket, false).is_err());
        assert_eq!(mode(), 0o770);
        prepare_socket_parent(&socket, true).unwrap();
        assert_eq!(mode(), 0o700);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(parent, &link).unwrap();
        prepare_socket_parent(&link.join("bus"), false).unwrap();
        assert!(prepare_socket_parent(&link.join("bus"), true).is_err());
    }

    #[tokio::test]
    async fn private_bus_binds_the_literal_socket_path() {
        use std::os::unix::fs::FileTypeExt as _;

        let directory = tempfile::tempdir().unwrap();
        for name in ["bus%20socket", "bus%"] {
            let socket = directory.path().join(name);
            let (_service, _broker) =
                tokio::time::timeout(Duration::from_secs(10), spawn_private_bus_inner(&socket))
                    .await
                    .expect("private bus startup timed out")
                    .unwrap();
            assert!(socket.symlink_metadata().unwrap().file_type().is_socket());
        }
    }

    struct WireProbe;

    #[zbus::interface(name = "org.rosec.WireProbe")]
    impl WireProbe {
        fn echo(
            &self,
            path: zbus::OwnedObjectPath,
            bytes: Vec<u8>,
        ) -> (zbus::OwnedObjectPath, Vec<u8>) {
            (path, bytes)
        }

        fn fail(&self) -> zbus::fdo::Result<()> {
            Err(zbus::fdo::Error::Failed("locked::example".into()))
        }

        #[zbus(property)]
        fn state(&self) -> &str {
            "ready"
        }
    }

    #[tokio::test]
    async fn zbus6_clients_exchange_wire_types_through_private_broker() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let directory = tempfile::tempdir().unwrap();
            let socket = directory.path().join("bus");
            let (service, broker) = spawn_private_bus_inner(&socket).await.unwrap();
            service.request_name("org.rosec.WireProbe").await.unwrap();
            service.object_server().at("/org/rosec/Probe", WireProbe).await.unwrap();
            let address = busd::bus::address_of(&socket);
            let client = zbus::connection::Builder::address(address.as_str())
                .build().await.unwrap();
            let proxy = zbus::Proxy::new(&client, "org.rosec.WireProbe", "/org/rosec/Probe",
                                        "org.rosec.WireProbe").await.unwrap();
            let path = zbus::OwnedObjectPath::try_from("/org/freedesktop/secrets/session/test").unwrap();
            let reply: (zbus::OwnedObjectPath, Vec<u8>) = proxy.call("Echo", &(&path, vec![1u8, 2, 3])).await.unwrap();
            assert_eq!(reply, (path, vec![1, 2, 3]));
            assert_eq!(proxy.get_property::<String>("State").await.unwrap(), "ready");
            let error = proxy.call::<_, _, ()>("Fail", &()).await.unwrap_err();
            assert!(matches!(error, zbus::Error::FDO(error)
                if matches!(*error, zbus::fdo::Error::Failed(ref text) if text == "locked::example")));
            #[cfg(not(target_os = "linux"))]
            {
                client.clone().close().await.unwrap();
                service.clone().close().await.unwrap();
            }
            drop(broker);
            client.closed().await;
            service.closed().await;
        }).await.expect("private bus roundtrip timed out");
    }
}
