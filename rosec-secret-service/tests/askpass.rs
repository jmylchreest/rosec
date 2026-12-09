//! Characterize the existing SSH_ASKPASS contract independently of GUI/TTY routing.
use rosec_core::router::{Router, RouterConfig};
use rosec_secret_service::{server::register_objects, session::SessionManager};
use std::{os::unix::fs::PermissionsExt, sync::Arc};

#[tokio::test]
async fn askpass_gets_label_and_returns_one_password_line() {
    if std::env::var_os("ROSEC_ASKPASS_TEST").is_none() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("askpass");
        std::fs::write(&script,"#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = 'Fixture label' ] || exit 1\nprintf 'fixture-password\\n'\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let status = std::process::Command::new("dbus-run-session")
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .env("SSH_ASKPASS", script)
            .env("ROSEC_ASKPASS_TEST", "1")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let conn = zbus::Connection::session().await.unwrap();
    let router = Arc::new(Router::new(RouterConfig {
        dedup_strategy: rosec_core::DedupStrategy::Priority,
        dedup_time_fallback: rosec_core::DedupTimeFallback::None,
    }));
    let state = register_objects(&conn, vec![], router, Arc::new(SessionManager::new()))
        .await
        .unwrap();
    tokio::task::spawn_blocking(move || {
        let path = state.allocate_prompt("fixture");
        let result = state
            .spawn_prompt(&path, "fixture", "Fixture label", None)
            .unwrap();
        assert_eq!(result.as_str(), "fixture-password");
        assert!(
            state
                .spawn_prompt(&path, "fixture", "Cancel", None)
                .is_err()
        );
    })
    .await
    .unwrap();
}
