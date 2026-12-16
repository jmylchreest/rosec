#[path = "../../tests/support/private_bus.rs"]
mod private_bus;

use std::time::Duration;

#[tokio::test]
async fn daemon_exits_cleanly_when_session_bus_disappears() {
    check_exit(false).await;
}

#[cfg(feature = "private-socket")]
#[tokio::test]
async fn daemon_follows_session_bus_after_migration() {
    check_exit(true).await;
}

async fn check_exit(start_private: bool) {
    let dir = tempfile::tempdir().unwrap();
    let bus = (!start_private).then(private_bus::PrivateBus::new);
    let address = bus.as_ref().map_or_else(
        || format!("unix:path={}", dir.path().join("session").display()),
        |bus| bus.address.clone(),
    );
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        "[service]\nssh_fuse = false\ntotp_fuse = false\nfido2 = false\n",
    )
    .unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rosecd"));
    if start_private {
        command.args(["--migrate-interval", "0.1"]);
    }
    let mut daemon = command
        .env_clear()
        .env("HOME", dir.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/dev/null")
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("DBUS_SESSION_BUS_ADDRESS", &address)
        .arg("--config")
        .arg(config)
        .kill_on_drop(true)
        .spawn()
        .unwrap();

    let bus = match bus {
        Some(bus) => bus,
        None => {
            tokio::time::timeout(Duration::from_secs(10), async {
                while !dir.path().join("rosec/bus").exists() {
                    assert!(daemon.try_wait().unwrap().is_none());
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("private broker never started");
            private_bus::PrivateBus::with_args(&[&format!("--address={address}")])
        }
    };
    let conn = zbus::connection::Builder::address(bus.address.as_str())
        .build()
        .await
        .unwrap();
    let proxy = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while !proxy
            .name_has_owner("org.freedesktop.secrets".try_into().unwrap())
            .await
            .unwrap()
        {
            assert!(daemon.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Migration claims the name before registering objects. Wait for a
        // working service, and never trigger activation while waiting for it.
        let service = zbus::Proxy::new(
            &conn,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.freedesktop.Secret.Service",
        )
        .await
        .unwrap();
        while service
            .get_property::<Vec<zbus::OwnedObjectPath>>("Collections")
            .await
            .is_err()
        {
            assert!(daemon.try_wait().unwrap().is_none());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("daemon never served the session bus");

    drop(bus);
    let status = tokio::time::timeout(Duration::from_secs(5), daemon.wait())
        .await
        .expect("daemon survived bus loss")
        .unwrap();
    assert!(status.success(), "{status}");
}
