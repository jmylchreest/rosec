//! Exercise late display imports on an isolated bus without a controlling tty.
use rosec_secret_service::prompt_env::resolve_prompt_target;
use std::sync::{Arc, RwLock};

struct Manager(Arc<RwLock<Vec<String>>>);

#[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
impl Manager {
    #[zbus(property)]
    fn environment(&self) -> Vec<String> {
        self.0.read().unwrap().clone()
    }
}

#[tokio::test]
async fn discover_display_after_login() {
    if std::env::var_os("ROSEC_TARGET_TEST_CHILD").is_none() {
        let status = std::process::Command::new("setsid")
            .args(["--wait", "dbus-run-session", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "discover_display_after_login"])
            .env("ROSEC_TARGET_TEST_CHILD", "1")
            .env("ROSEC_DISABLE_LANDLOCK", "1")
            .env("DISPLAY", "")
            .env_remove("WAYLAND_DISPLAY")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let values = Arc::new(RwLock::new(vec!["DISPLAY=".into()]));
    let _server = zbus::connection::Builder::session()
        .name("org.freedesktop.systemd1")
        .serve_at("/org/freedesktop/systemd1", Manager(Arc::clone(&values)))
        .build()
        .await
        .unwrap();
    let client = zbus::Connection::session().await.unwrap();
    assert!(resolve_prompt_target(Some(&client)).await.is_none());
    *values.write().unwrap() = vec![
        "WAYLAND_DISPLAY=wayland-test".into(),
        "ROSEC_TEST_MANAGER_SECRET=unused".into(),
    ];
    let target = resolve_prompt_target(Some(&client)).await.unwrap();
    for builtin in [true, false] {
        let output = target
            .command("/usr/bin/env", builtin, &Default::default())
            .unwrap()
            .output()
            .unwrap();
        assert!(output.status.success());
        let env = String::from_utf8(output.stdout).unwrap();
        assert!(env.lines().any(|s| s == "WAYLAND_DISPLAY=wayland-test"));
        assert!(!env.contains("ROSEC_TEST_MANAGER_SECRET"));
        assert_eq!(env.contains("ROSEC_TARGET_TEST_CHILD="), !builtin);
        assert_eq!(env.contains("ROSEC_DISABLE_LANDLOCK="), !builtin);
    }
}
