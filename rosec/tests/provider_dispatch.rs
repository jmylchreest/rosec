//! Uses a private bus; no desktop service, real provider, or credentials are used.
#[path = "../../tests/support/private_bus.rs"]
mod private_bus;
use private_bus::PrivateBus;
use std::sync::{Arc, Mutex};
type ProviderEntry = (
    String,
    String,
    String,
    bool,
    bool,
    bool,
    u64,
    u64,
    Vec<String>,
);
struct Items;
#[zbus::interface(name = "org.rosec.Items")]
impl Items {
    fn get_capabilities(&self, id: &str) -> Vec<String> {
        match id {
            "personal" => vec!["Sync".into(), "KeyWrapping".into()],
            "work" => vec!["LoginPassword".into(), "OfflineCache".into()],
            "live" => vec!["LoginPassword".into()],
            "mutable" => vec!["PasswordChange".into()],
            "readonly" | "key-only" => vec![],
            "logins" | "" => vec!["Write".into()],
            _ => panic!("unexpected provider {id}"),
        }
    }
    fn get_supported_item_types(&self, _id: &str) -> Vec<String> {
        vec!["login".into()]
    }
}
struct Fixture {
    calls: Arc<Mutex<Vec<String>>>,
}
#[zbus::interface(name = "org.rosec.Daemon")]
impl Fixture {
    fn password_management(&self, id: &str) -> rosec_core::PasswordManagementStatus {
        let route = match id {
            "work" | "live" => "login-password",
            "key-only" => "remove-login-password",
            "personal" => "native",
            _ => "unsupported",
        };
        (route.into(), vec![("entry".into(), "laptop".into())], false)
    }
    fn hardware_entries_with_labels(&self, id: &str) -> Vec<(String, String, Vec<u8>, Vec<u8>)> {
        if id == "live" {
            return vec![];
        }
        assert_eq!(id, "work");
        vec![(
            "key-entry".into(),
            "Daily key\nstatus\u{1b}".into(),
            vec![1],
            vec![0; 32],
        )]
    }
    fn list_passwords(&self, id: &str) -> Vec<(String, String)> {
        self.calls.lock().unwrap().push(format!("passwords:{id}"));
        vec![("entry".into(), "laptop".into())]
    }
    fn provider_list(&self) -> Vec<ProviderEntry> {
        vec![
            (
                "personal".into(),
                "Personal".into(),
                "fixture".into(),
                false,
                false,
                false,
                0,
                0,
                vec!["Sync".into(), "KeyWrapping".into()],
            ),
            (
                "readonly".into(),
                "Readonly".into(),
                "fixture".into(),
                false,
                false,
                false,
                0,
                0,
                vec![],
            ),
        ]
    }
    fn sync_provider(&self, id: &str) -> u32 {
        self.calls.lock().unwrap().push(format!("sync:{id}"));
        7
    }
}
async fn run(bus: &PrivateBus, args: &[&str]) -> std::process::Output {
    let address = bus.address.clone();
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_rosec"))
            .args(args)
            .env("DBUS_SESSION_BUS_ADDRESS", address)
            .env_remove("ROSEC_SOCKET")
            // Keep CLI output assertions independent of the test runner's
            // backtrace settings.
            .env("RUST_BACKTRACE", "0")
            .env("RUST_LIB_BACKTRACE", "0")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn private_bus_uses_literal_rosec_socket() {
    check_private_socket("runtime%20dir", true).await;
}

#[tokio::test]
async fn private_bus_uses_literal_runtime_directory() {
    check_private_socket("runtime%", false).await;
}

async fn check_private_socket(name: &str, explicit: bool) {
    use zbus::address::transport::{Unix, UnixSocket};

    let dir = tempfile::tempdir().unwrap();
    let runtime = dir.path().join(name);
    let socket = runtime.join("rosec/bus");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let address = Unix::new(UnixSocket::File(socket.clone()));
    let bus = PrivateBus::with_args(&[&format!("--address={address}")]);
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at("/org/rosec/Daemon", DiagnosticFixture)
        .build()
        .await
        .unwrap();
    let mut cli = tokio::process::Command::new(env!("CARGO_BIN_EXE_rosec"));
    cli.env_clear()
        .env("HOME", dir.path())
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/dev/null")
        .args(["provider", "personal", "status"]);
    if explicit {
        cli.env("ROSEC_SOCKET", &socket);
    } else {
        cli.env("XDG_RUNTIME_DIR", &runtime);
    }
    let output = cli.output().await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains(SAVED_TOKEN_REJECTION));
    if !explicit {
        // An empty runtime directory must not select a socket under the current directory.
        let output = cli
            .current_dir(&runtime)
            .env("XDG_RUNTIME_DIR", "")
            .output()
            .await
            .unwrap();
        assert!(!output.status.success());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlock_rejects_unverified_owner_before_provider_discovery_or_prompt() {
    struct Unverified(Arc<Mutex<Vec<String>>>);
    #[zbus::interface(name = "org.rosec.Daemon")]
    impl Unverified {
        fn provider_list(&self) -> Vec<ProviderEntry> {
            self.0.lock().unwrap().push("list".into());
            vec![(
                "work".into(),
                "Work".into(),
                "fixture".into(),
                true,
                false,
                false,
                0,
                0,
                vec![],
            )]
        }
        fn unlock_with_prompt(&self) -> Vec<(String, bool, String)> {
            self.0.lock().unwrap().push("unlock".into());
            vec![("work".into(), true, "unlocked".into())]
        }
    }
    let bus = PrivateBus::new();
    let calls = Arc::new(Mutex::new(vec![]));
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at("/org/rosec/Daemon", Unverified(Arc::clone(&calls)))
        .build()
        .await
        .unwrap();
    for args in [
        vec!["provider", "work", "unlock"],
        vec!["provider", "auth", "work"],
        vec!["unlock"],
        vec!["unlock", "--gui"],
        vec!["unlock", "--gui", "--fido2"],
        vec!["unlock", "--gui", "--password-only"],
        vec!["unlock", "--gui", "--local-only"],
    ] {
        let output = run(&bus, &args).await;
        assert!(!output.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("verify rosecd"));
        assert!(calls.lock().unwrap().is_empty());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_spellings_dispatch_identically_and_scope_instance_operations() {
    let bus = PrivateBus::new();
    let calls = Arc::new(Mutex::new(vec![]));
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at(
            "/org/rosec/Daemon",
            Fixture {
                calls: Arc::clone(&calls),
            },
        )
        .serve_at("/org/rosec/Items", Items)
        .build()
        .await
        .unwrap();
    let old = run(&bus, &["provider", "list-passwords", "personal"]).await;
    let new = run(&bus, &["provider", "personal", "password", "list"]).await;
    assert!(old.status.success());
    assert_eq!(old.status.code(), new.status.code());
    assert_eq!(old.stdout, new.stdout);
    let listing = std::str::from_utf8(&new.stdout).unwrap();
    let lines: Vec<_> = listing.lines().collect();
    assert_eq!(lines.len(), 3, "{listing}");
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        ["ENTRY", "ID", "TYPE", "LABEL"]
    );
    assert!(!listing.contains('\x1b'));
    assert_eq!(old.stderr, new.stderr);
    let live = run(&bus, &["provider", "live", "password", "list"]).await;
    assert!(live.status.success());
    let listing = std::str::from_utf8(&live.stdout).unwrap();
    assert!(listing.contains("Linux login"));
    assert!(!listing.contains("offline snapshot"));
    let old_slot = run(&bus, &["provider", "key-only", "password", "list"]).await;
    assert!(old_slot.status.success());
    assert!(String::from_utf8_lossy(&old_slot.stdout).contains("laptop"));
    let add = run(&bus, &["provider", "key-only", "password", "add"]).await;
    assert!(!add.status.success());
    assert!(String::from_utf8_lossy(&add.stderr).contains("master password"));
    assert!(!String::from_utf8_lossy(&add.stderr).contains("--login-password"));
    let remove = run(
        &bus,
        &["provider", "key-only", "password", "remove", "entry"],
    )
    .await;
    assert!(!remove.status.success());
    assert!(String::from_utf8_lossy(&remove.stderr).contains("verify rosecd"));
    let cache = run(&bus, &["provider", "work", "password", "list"]).await;
    assert!(cache.status.success());
    let listing = std::str::from_utf8(&cache.stdout).unwrap();
    assert!(listing.contains("No offline snapshot is present."));
    assert!(
        listing
            .lines()
            .any(|line| line.contains("Linux login") && line.contains("laptop"))
    );
    assert!(
        listing
            .lines()
            .any(|line| line.contains("Security key") && line.contains(r"Daily key\nstatus\u{1b}"))
    );

    for (id, action) in [("personal", "add"), ("mutable", "change")] {
        let output = run(&bus, &["provider", id, "password", action]).await;
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("verify rosecd"));
    }

    let native_remove = run(
        &bus,
        &["provider", "personal", "password", "remove", "entry"],
    )
    .await;
    assert!(!native_remove.status.success());
    assert!(String::from_utf8_lossy(&native_remove.stderr).contains("verify rosecd"));
    assert!(!String::from_utf8_lossy(&native_remove.stderr).contains("Current vault password"));

    let remove = run(
        &bus,
        &["provider", "work", "password", "remove", "key-entry"],
    )
    .await;
    let notice = std::str::from_utf8(&remove.stdout).unwrap();
    assert_eq!(
        notice.trim_end(),
        r"Removing password entry: key-entry Daily key\nstatus\u{1b}"
    );

    for args in [
        &["provider", "work", "password", "add"][..],
        &["provider", "add-password", "work"][..],
    ] {
        let attempt = run(&bus, args).await;
        assert_eq!(attempt.status.code(), Some(1));
        assert!(attempt.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&attempt.stderr).trim_end(),
            "Error: Provider 'work' supports login-password enrollment. To let your Linux login password unlock it on this installation, rerun with --login-password."
        );
    }
    let live = run(&bus, &["provider", "live", "password", "add"]).await;
    assert_eq!(live.status.code(), Some(1));
    let message = String::from_utf8_lossy(&live.stderr);
    assert!(message.contains("--login-password"));
    assert!(message.contains("master password"));
    assert!(message.contains("key-file-only"));
    for args in [
        &["provider", "work", "password", "add", "--login-password"][..],
        &["provider", "work", "password", "remove", "entry"][..],
    ] {
        let attempt = run(&bus, args).await;
        assert!(!attempt.status.success());
        assert!(
            String::from_utf8_lossy(&attempt.stderr)
                .contains("verify rosecd before opening the enrollment terminal")
        );
    }
    let status = run(&bus, &["provider", "personal", "status"]).await;
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("personal"));
    assert!(!String::from_utf8_lossy(&status.stdout).contains("readonly"));
    assert!(
        run(&bus, &["provider", "personal", "sync"])
            .await
            .status
            .success()
    );
    assert!(
        !run(&bus, &["provider", "readonly", "sync"])
            .await
            .status
            .success()
    );
    for (id, action, feature) in [
        (
            "readonly",
            vec!["list"],
            "key wrapping (multiple unlock passwords)",
        ),
        (
            "readonly",
            vec!["add"],
            "key wrapping (multiple unlock passwords)",
        ),
        (
            "readonly",
            vec!["remove", "entry"],
            "key wrapping (multiple unlock passwords)",
        ),
        ("personal", vec!["change"], "changing the unlock password"),
    ] {
        let mut args = vec!["provider", id, "password"];
        args.extend(action);
        let output = run(&bus, &args).await;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).trim_end(),
            format!("Error: provider '{id}' does not support {feature}")
        );
    }
    let old_recovery = run(
        &bus,
        &[
            "provider",
            "restore-snapshot",
            "--path",
            "unused",
            "--snapshot",
            "unused-backup",
            "--yes",
        ],
    )
    .await;
    let new_recovery = run(
        &bus,
        &[
            "vault",
            "snapshot",
            "restore",
            "unused-backup",
            "--path",
            "unused",
            "--yes",
        ],
    )
    .await;
    assert!(!old_recovery.status.success());
    assert_eq!(old_recovery.status.code(), new_recovery.status.code());
    assert_eq!(old_recovery.stderr, new_recovery.stderr);
    assert!(String::from_utf8_lossy(&new_recovery.stderr).contains("stop rosecd"));
    assert_eq!(
        *calls.lock().unwrap(),
        vec!["passwords:personal", "passwords:personal", "sync:personal"]
    );
}

const SAVED_TOKEN_REJECTION: &str =
    "Proton rejected the saved personal access token. Register a replacement with --force.";

struct DiagnosticFixture;
#[zbus::interface(name = "org.rosec.Daemon")]
impl DiagnosticFixture {
    fn provider_classes(&self) -> std::collections::HashMap<String, Vec<String>> {
        std::collections::HashMap::from([(
            "personal".into(),
            vec!["enrolled".into(), "remote".into()],
        )])
    }
    fn status(&self) -> u32 {
        0
    }
    fn provider_list_with_diagnostics(&self) -> Vec<(ProviderEntry, String, String)> {
        vec![(
            (
                "personal".into(),
                "Personal".into(),
                "fixture".into(),
                false,
                true,
                true,
                0,
                0,
                vec!["Sync".into()],
            ),
            String::new(),
            SAVED_TOKEN_REJECTION.into(),
        )]
    }
    fn sync_provider(&self, _id: &str) -> zbus::fdo::Result<u32> {
        Err(zbus::fdo::Error::Failed(SAVED_TOKEN_REJECTION.into()))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_reason_is_visible_alongside_state_and_on_manual_failure() {
    let bus = PrivateBus::new();
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at("/org/rosec/Daemon", DiagnosticFixture)
        .build()
        .await
        .unwrap();
    for args in [&["status"][..], &["provider", "personal", "status"][..]] {
        let status = run(&bus, args).await;
        assert!(
            status.status.success(),
            "{}",
            String::from_utf8_lossy(&status.stderr)
        );
        let output = String::from_utf8_lossy(&status.stdout);
        assert!(
            output.contains("CLASSES") && output.contains("enrolled,remote"),
            "{output}"
        );
        assert!(output.contains("unlocked (cached)"), "{output}");
        assert!(
            output.contains(&format!("Last sync failed: {SAVED_TOKEN_REJECTION}")),
            "{output}"
        );
    }
    let sync = run(&bus, &["provider", "personal", "sync"]).await;
    assert!(!sync.status.success());
    assert!(String::from_utf8_lossy(&sync.stderr).contains(SAVED_TOKEN_REJECTION));
}

struct Secrets;
#[zbus::interface(name = "org.rosec.Secrets")]
impl Secrets {
    fn get_totp_code(&self, _path: zbus::ObjectPath<'_>) -> zbus::fdo::Result<(String, u32)> {
        Err(zbus::fdo::Error::NotSupported(
            "provider 'readonly' does not support TOTP code generation".into(),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn item_and_totp_errors_identify_the_provider_and_feature() {
    let bus = PrivateBus::new();
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at(
            "/org/rosec/Daemon",
            Fixture {
                calls: Default::default(),
            },
        )
        .serve_at("/org/rosec/Items", Items)
        .serve_at("/org/rosec/Secrets", Secrets)
        .build()
        .await
        .unwrap();

    for (args, message) in [
        (
            vec!["totp", "get", "--no-unlock", "--stdout", "/fixture/item"],
            "provider 'readonly' does not support TOTP code generation",
        ),
        (
            vec!["item", "add", "--provider", "logins", "--type", "note"],
            "provider 'logins' does not support item type 'note'. Supported types: login",
        ),
        (
            vec!["item", "add", "--type", "note"],
            "the default write provider does not support item type 'note'. Supported types: login",
        ),
    ] {
        let output = run(&bus, &args).await;
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).trim_end(),
            format!("Error: {message}")
        );
    }
}

struct OlderDaemon;

#[zbus::interface(name = "org.rosec.Daemon")]
impl OlderDaemon {
    fn list_passwords(&self, id: &str) -> Vec<(String, String)> {
        assert_eq!(id, "personal");
        vec![("entry".into(), "laptop".into())]
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_password_commands_work_with_a_daemon_without_login_password_slots() {
    let bus = PrivateBus::new();
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at("/org/rosec/Daemon", OlderDaemon)
        .serve_at("/org/rosec/Items", Items)
        .build()
        .await
        .unwrap();

    let native = run(&bus, &["provider", "personal", "password", "list"]).await;
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(String::from_utf8_lossy(&native.stdout).contains("laptop"));

    let unsupported = run(&bus, &["provider", "readonly", "password", "list"]).await;
    assert!(!unsupported.status.success());
    assert!(
        String::from_utf8_lossy(&unsupported.stderr).contains(
            "provider 'readonly' does not support key wrapping (multiple unlock passwords)"
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hardware_removal_preflight_is_independent_of_an_unreadable_login_password_slot() {
    struct Damaged;
    #[zbus::interface(name = "org.rosec.Daemon")]
    impl Damaged {
        fn password_management(
            &self,
            _id: &str,
        ) -> zbus::fdo::Result<rosec_core::PasswordManagementStatus> {
            Err(zbus::fdo::Error::Failed(
                "Malformed login-password wrapper".into(),
            ))
        }
        fn cache_hardware_enrollments(&self, _id: &str) -> Vec<(String, String, bool)> {
            vec![("key".into(), "Daily key".into(), true)]
        }
    }
    struct Caps;
    #[zbus::interface(name = "org.rosec.Items")]
    impl Caps {
        fn get_capabilities(&self, _id: &str) -> Vec<String> {
            vec!["LoginPassword".into()]
        }
    }
    let bus = PrivateBus::new();
    let _server = zbus::connection::Builder::address(bus.address.as_str())
        .name("org.freedesktop.secrets")
        .serve_at("/org/rosec/Daemon", Damaged)
        .serve_at("/org/rosec/Items", Caps)
        .build()
        .await
        .unwrap();
    let listing = run(&bus, &["provider", "work", "password", "list"]).await;
    assert!(
        !listing.status.success(),
        "partial listing must report the password error"
    );
    assert!(String::from_utf8_lossy(&listing.stderr).contains("Malformed login-password wrapper"));
    let stdout = String::from_utf8(listing.stdout).unwrap();
    let row = stdout
        .lines()
        .find(|line| line.contains("Daily key"))
        .expect("readable hardware entry");
    assert!(row.contains("Security key") && row.contains("[suspended]"));
    let id = row.split_whitespace().next().unwrap();
    let hardware = run(&bus, &["provider", "work", "password", "remove", id]).await;
    assert!(String::from_utf8_lossy(&hardware.stdout).contains("Daily key"));
    assert!(String::from_utf8_lossy(&hardware.stderr).contains("verify rosecd"));
    let unknown = run(&bus, &["provider", "work", "password", "remove", "other"]).await;
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("Malformed login-password wrapper"));
}

#[test]
fn purge_legacy_cache_only_removes_the_confirmed_unscoped_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("rosec");
    let legacy = base.join("cache/work.bin");
    let other = base.join("cache/other.bin");
    let scoped = base.join("scoped/cache/0123456789abcdef0123456789abcdef.bin");
    for path in [&legacy, &other, &scoped] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"snapshot").unwrap();
    }
    let run = |id: &str, flags: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_rosec"))
            .args(["provider", "--id", id, "purge-legacy-cache"])
            .args(flags)
            .env("XDG_DATA_HOME", dir.path())
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!run("work", &[]));
    assert!(!run("scoped:0123456789abcdef0123456789abcdef", &["--yes"]));
    assert!(!run("../work", &["--yes"]));
    assert!(legacy.exists());
    assert!(run("work", &["--yes"]));
    assert!(run("work", &["--yes"]));
    assert!(!legacy.exists());
    assert!(other.exists());
    assert!(scoped.exists());
}
