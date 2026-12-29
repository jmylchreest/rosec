//! Exercises the actual WASM guest, file host functions and shared TOTP engine.
//! Build the guest first, then run `cargo test -p rosec-wasm keepassxc_totp -- --ignored`.

use std::{
    collections::HashMap,
    fs::File,
    path::{Path, PathBuf},
    sync::Arc,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use extism::{Manifest, Plugin, Wasm};
use rosec_core::config::TlsMode;
use rosec_core::{Capability, LoginPasswordSlotAction, Provider, ProviderError, UnlockInput};
use serde_json::{Value, json};

fn call(plugin: &mut Plugin, name: &str, input: Value) -> Value {
    let output = plugin.call::<_, Vec<u8>>(name, input.to_string()).unwrap();
    serde_json::from_slice(&output).unwrap()
}

fn save(bytes: &[u8], path: &Path, timestamp: u64) {
    std::fs::write(path, bytes).unwrap();
    let file = File::options().write(true).open(path).unwrap();
    // Deterministic mtime changes without sleeping for the guest's seconds clock.
    file.set_modified(UNIX_EPOCH + Duration::from_secs(timestamp))
        .unwrap();
}

#[test]
#[ignore = "requires the compiled keepassxc-file WASM guest; run in the WASM CI job"]
fn keepassxc_totp_roundtrip() {
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rosec-keepassxc-file/target/wasm32-wasip1/release/rosec_keepassxc_file.wasm");
    assert!(wasm.exists(), "build the keepassxc-file WASM guest first");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("totp.kdbx");
    let uri = "otpauth://totp/Test:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30";
    save(include_bytes!("../tests/fixtures/totp.kdbx"), &path, 100);

    let allowed = [path.clone()];
    let (bindings, _watch_events) =
        crate::host_state::HostBindings::new(&rosec_core::config::TlsMode::Bundled, &allowed);
    let mut functions = crate::host_file::bind_file_host_functions(&bindings);
    functions.extend(crate::host_watch::bind_watch_host_functions(&bindings));
    let mut plugin = Plugin::new(Manifest::new([Wasm::file(wasm)]), functions, true).unwrap();
    let caps = call(&mut plugin, "capabilities", json!(null));
    assert!(
        caps["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "Totp")
    );
    assert_eq!(
        call(
            &mut plugin,
            "init",
            json!({
                "provider_id": "test-kdbx", "provider_name": "Test", "options": {"path": path}
            })
        )["ok"],
        true
    );
    assert_eq!(
        call(&mut plugin, "unlock", json!({"password": "test-password"}))["ok"],
        true
    );
    let found = call(
        &mut plugin,
        "search",
        json!({"attributes": {"rosec:totp": "true"}}),
    );
    assert_eq!(found["items"].as_array().unwrap().len(), 3);
    for item in found["items"].as_array().unwrap() {
        let id = item["id"].as_str().unwrap();
        let attrs = call(&mut plugin, "get_item_attributes", json!({"id": id}));
        assert_eq!(attrs["public"]["rosec:totp"], "true");
        assert!(!attrs["public"].to_string().contains("GEZDGNBV"));
        assert!(!attrs["public"].to_string().contains("63BEDWCQ"));
        assert!(attrs["public"].get("otp").is_none());
        assert!(
            attrs["secret_names"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n == "totp")
        );
        let secret = call(
            &mut plugin,
            "get_secret_attr",
            json!({"id": id, "attr": "totp"}),
        );
        let bytes = STANDARD
            .decode(secret["value_b64"].as_str().unwrap())
            .unwrap();
        // Same parser/generator used by GetTotpCode (CLI) and the TOTP FUSE tree.
        let params = rosec_core::totp::parse_totp_input(&bytes).unwrap();
        let (timestamp, expected) = if item["label"] == "Steam" {
            (1511200518, "FR8RV") // KeePassXC Steam Guard vector
        } else {
            assert_eq!(bytes, uri.as_bytes());
            (59, "94287082") // RFC 6238 SHA1 vector
        };
        let code =
            rosec_core::totp::generate_code(&params, UNIX_EPOCH + Duration::from_secs(timestamp))
                .unwrap();
        assert_eq!(code.as_str(), expected);
    }

    // Saving an edited seed must update the value served by the guest.
    let updated = "otpauth://totp/Test:alice?secret=JBSWY3DPEHPK3PXP&digits=6&period=60";
    save(
        include_bytes!("../tests/fixtures/totp-updated.kdbx"),
        &path,
        200,
    );
    plugin
        .call::<_, Vec<u8>>(
            "on_path_changed",
            json!({"path": path, "kind": "modify"}).to_string(),
        )
        .unwrap();
    let id = found["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["label"] == "TOTP true")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let secret = call(
        &mut plugin,
        "get_secret_attr",
        json!({"id": id, "attr": "totp"}),
    );
    assert_eq!(
        STANDARD
            .decode(secret["value_b64"].as_str().unwrap())
            .unwrap(),
        updated.as_bytes()
    );
    assert_eq!(call(&mut plugin, "lock", json!(null))["ok"], true);
    assert_eq!(
        call(
            &mut plugin,
            "get_secret_attr",
            json!({"id": id, "attr": "totp"})
        )["ok"],
        false
    );
    assert_eq!(
        call(&mut plugin, "unlock", json!({"password": "wrong-password"}))["ok"],
        false
    );
}

struct LoginFixture {
    wasm: PathBuf,
    wasm_bytes: Arc<Vec<u8>>,
    fixtures: PathBuf,
    db: PathBuf,
    key_path: PathBuf,
    config_path: PathBuf,
}

impl LoginFixture {
    fn build(&self, allowed_hosts: Vec<String>) -> crate::WasmProvider {
        let config = rosec_core::config_load::load(&self.config_path)
            .unwrap()
            .config;
        let entry = &config.provider[0];
        crate::WasmProvider::new_for_config(
            crate::WasmProviderConfig {
                id: "kdbx".into(),
                name: "KDBX fixture".into(),
                kind: "keepassxc-file".into(),
                wasm_path: self.wasm.display().to_string(),
                wasm_bytes: Arc::clone(&self.wasm_bytes),
                allowed_hosts,
                wasm_memory_limit_mib: Default::default(),
                allowed_paths: vec![],
                allowed_files: vec![self.db.clone(), self.key_path.clone()],
                options: HashMap::from([
                    ("path".into(), json!(self.db)),
                    ("key_file".into(), json!(self.key_path)),
                ]),
                offline_cache: false,
                cache: Default::default(),
                tls_mode: TlsMode::Bundled,
                tls_mode_probe: TlsMode::Bundled,
                unlock_timeout_secs: 30,
            },
            &self.config_path,
            entry,
        )
        .unwrap()
    }

    fn save(&self, name: &str, timestamp: u64) {
        save(
            &std::fs::read(self.fixtures.join(name)).unwrap(),
            &self.db,
            timestamp,
        );
    }
}

fn with_login_fixture(test: impl AsyncFnOnce(LoginFixture)) {
    let wasm = std::env::var_os("ROSEC_KEEPASSXC_WASM")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join(
                "../rosec-keepassxc-file/target/wasm32-wasip1/release/rosec_keepassxc_file.wasm",
            )
        });
    let wasm_bytes = Arc::new(std::fs::read(&wasm).expect("build the KeePassXC WASM guest"));
    // Warm the Wasmtime cache before starting the sandboxed worker.
    let (bindings, _) = crate::host_state::HostBindings::new(&TlsMode::Bundled, &[]);
    let mut functions = crate::host_file::bind_file_host_functions(&bindings);
    functions.extend(crate::host_watch::bind_watch_host_functions(&bindings));
    let mut probe = Plugin::new(wasm_bytes.as_slice(), functions, true).unwrap();
    assert_eq!(
        call(&mut probe, "plugin_manifest", json!(null))["kind"],
        "keepassxc-file"
    );
    drop(probe);

    crate::cache::tests::with_tmp_home(|| {
        let fixtures = std::env::var_os("ROSEC_KEEPASSXC_PAM_FIXTURE")
            .map(std::path::PathBuf::from)
            .expect("generate the key-file fixtures first");
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("database.key");
        std::fs::copy(fixtures.join("database.key"), &key_path).unwrap();
        let mount = dir.path().join("mount");
        std::fs::create_dir(&mount).unwrap();
        let db = mount.join("fixture.kdbx");
        save(
            &std::fs::read(fixtures.join("totp.kdbx")).unwrap(),
            &db,
            100,
        );
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, format!(
            "[[provider]]\nid='kdbx'\nkind='keepassxc-file'\noffline_cache=false\n[provider.options]\npath={}\nkey_file={}\n",
            json!(db), json!(key_path)
        )).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(test(LoginFixture {
                wasm,
                wasm_bytes,
                fixtures,
                db,
                key_path,
                config_path,
            }));
    });
}

fn password(value: &str) -> UnlockInput {
    UnlockInput::Password(value.to_owned().into())
}

async fn enroll(provider: &crate::WasmProvider, master: &str) -> String {
    let grant = provider
        .authenticate_login_password_slot(password(master), LoginPasswordSlotAction::Enroll)
        .await
        .unwrap();
    provider
        .enroll_login_password(grant, "login".to_owned().into(), "pam".into())
        .await
        .unwrap()
}

fn observe_lock(provider: &crate::WasmProvider) -> Arc<AtomicBool> {
    let locked = Arc::new(AtomicBool::new(false));
    let signal = Arc::clone(&locked);
    provider
        .set_event_callbacks(rosec_core::ProviderCallbacks {
            on_locked: Some(Arc::new(move || signal.store(true, Ordering::Relaxed))),
            ..Default::default()
        })
        .unwrap();
    locked
}

async fn assert_reload_locked(provider: &crate::WasmProvider, signal: &AtomicBool) {
    assert!(
        signal.load(Ordering::Relaxed),
        "daemon must drop cached keys"
    );
    let status = provider.status().await.unwrap();
    assert!(status.locked);
    assert!(!status.cached);
    assert!(provider.list_items().await.is_err());
}

#[test]
#[ignore = "requires the compiled keepassxc-file WASM guest; run in the WASM CI job"]
fn keepassxc_login_password_survives_restart_and_save() {
    with_login_fixture(async |fixture| {
        let networked = fixture.build(vec!["example.invalid".into()]);
        assert!(!networked.primary_unlock_is_local());
        assert!(
            !networked
                .capabilities()
                .contains(&Capability::LoginPassword)
        );
        assert_eq!(networked.login_password_slot().unwrap(), None);
        drop(networked);

        let provider = fixture.build(vec![]);
        assert!(provider.capabilities().contains(&Capability::LoginPassword));
        assert!(!provider.capabilities().contains(&Capability::OfflineCache));
        assert!(matches!(
            provider
                .unlock_with_login_password("login".to_owned().into())
                .await,
            Err(ProviderError::NotFound)
        ));
        let id = enroll(&provider, "test-password").await;
        assert!(!provider.has_login_password_snapshot());
        drop(provider);

        // Changing guest eligibility must not make an enrolled provider look
        // unenrolled to PAM or give a networked guest a credential.
        let networked = fixture.build(vec!["example.invalid".into()]);
        assert!(matches!(
            networked.login_password_recovery(),
            Err(ProviderError::Locked)
        ));
        assert!(matches!(
            networked
                .unlock_with_login_password("login".to_owned().into())
                .await,
            Err(ProviderError::NotSupported)
        ));
        assert!(matches!(
            networked
                .authenticate_login_password_slot(
                    password("test-password"),
                    LoginPasswordSlotAction::Enroll
                )
                .await,
            Err(ProviderError::NotSupported)
        ));
        drop(networked);

        let provider = fixture.build(vec![]);
        assert!(provider.login_password_slot_active().unwrap());
        assert!(provider.status().await.unwrap().locked);
        assert!(matches!(
            provider
                .unlock_with_login_password("wrong".to_owned().into())
                .await,
            Err(ProviderError::AuthFailed)
        ));
        std::fs::write(&fixture.key_path, [0xA5; 32]).unwrap();
        assert!(
            provider
                .unlock_with_login_password("login".to_owned().into())
                .await
                .is_err()
        );
        assert!(provider.status().await.unwrap().locked);
        std::fs::copy(fixture.fixtures.join("database.key"), &fixture.key_path).unwrap();
        provider
            .unlock_with_login_password("login".to_owned().into())
            .await
            .unwrap();
        let item = provider
            .list_items()
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.label == "TOTP true")
            .unwrap();
        let before = provider.get_secret_attr(&item.id, "totp").await.unwrap();
        fixture.save("totp-updated.kdbx", 200);
        provider.sync().await.unwrap();
        let after = provider.get_secret_attr(&item.id, "totp").await.unwrap();
        assert_ne!(before.as_slice(), after.as_slice());

        provider
            .change_login_password("login".to_owned().into(), "new-login".to_owned().into())
            .await
            .unwrap();
        provider.lock().await.unwrap();
        assert!(matches!(
            provider
                .unlock_with_login_password("login".to_owned().into())
                .await,
            Err(ProviderError::AuthFailed)
        ));
        provider
            .unlock_with_login_password("new-login".to_owned().into())
            .await
            .unwrap();
        let grant = provider
            .authenticate_login_password_slot(
                password("test-password"),
                LoginPasswordSlotAction::Remove,
            )
            .await
            .unwrap();
        provider.remove_login_password(grant, &id).await.unwrap();
        provider.lock().await.unwrap();
        assert!(matches!(
            provider
                .unlock_with_login_password("new-login".to_owned().into())
                .await,
            Err(ProviderError::NotFound)
        ));
        provider.unlock(password("test-password")).await.unwrap();
        provider.lock().await.unwrap();
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_key_file_only_hides_enrollment_until_password_authentication() {
    with_login_fixture(async |fixture| {
        fixture.save("keyfile-only.kdbx", 300);
        let provider = fixture.build(vec![]);
        provider.unlock(password("")).await.unwrap();
        assert!(!provider.capabilities().contains(&Capability::LoginPassword));
        assert!(provider.login_password_slot().unwrap().is_none());
        provider.lock().await.unwrap();
        assert!(!provider.capabilities().contains(&Capability::LoginPassword));

        fixture.save("totp.kdbx", 400);
        assert!(provider.unlock(password("wrong")).await.is_err());
        assert!(!provider.capabilities().contains(&Capability::LoginPassword));
        provider.unlock(password("test-password")).await.unwrap();
        assert!(provider.capabilities().contains(&Capability::LoginPassword));
        enroll(&provider, "test-password").await;
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_key_file_only_allows_unlock_and_removal_but_rejects_enrollment_grants() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        let id = enroll(&provider, "test-password").await;
        provider.lock().await.unwrap();
        fixture.save("keyfile-only.kdbx", 300);
        provider.unlock(password("")).await.unwrap();
        assert!(!provider.status().await.unwrap().locked);
        assert!(!provider.capabilities().contains(&Capability::LoginPassword));
        assert_eq!(provider.login_password_slot().unwrap().unwrap().0, id);
        let grant = provider
            .authenticate_login_password_slot(password(""), LoginPasswordSlotAction::Remove)
            .await
            .unwrap();
        provider.remove_login_password(grant, &id).await.unwrap();
        provider.lock().await.unwrap();

        let result = provider
            .authenticate_login_password_slot(password(""), LoginPasswordSlotAction::Enroll)
            .await;
        assert!(matches!(result, Err(ProviderError::InvalidInput(_))));
        assert!(!provider.capabilities().contains(&Capability::LoginPassword));
        assert!(provider.login_authorization.lock().unwrap().is_none());
        assert!(provider.login_password_slot().unwrap().is_none());
        assert!(provider.status().await.unwrap().locked);
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_missing_wrapper_can_be_retired_after_switching_to_key_file_only() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        enroll(&provider, "test-password").await;
        provider.lock().await.unwrap();
        let wrapper =
            crate::cache::store_file_path(provider.storage_id(), crate::cache::StoreKind::Vault)
                .unwrap()
                .with_extension("login-slots");
        std::fs::remove_file(wrapper).unwrap();
        fixture.save("keyfile-only.kdbx", 300);
        provider.unlock(password("")).await.unwrap();
        let (id, label) = provider.login_password_slot().unwrap().unwrap();
        assert!(label.contains("missing"));
        assert!(!provider.login_password_slot_active().unwrap());
        let grant = provider
            .authenticate_login_password_slot(password(""), LoginPasswordSlotAction::Remove)
            .await
            .unwrap();
        provider.remove_login_password(grant, &id).await.unwrap();
        assert!(provider.login_password_slot().unwrap().is_none());
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_missing_both_enrollment_records_is_not_an_unenrolled_provider() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        enroll(&provider, "test-password").await;
        drop(provider);
        let root = crate::cache::data_directory().unwrap();
        for name in ["enrollments", "logout"] {
            std::fs::rename(root.join(name), root.join(format!("saved-{name}"))).unwrap();
            std::fs::write(root.join(name), "unavailable").unwrap();
        }
        let degraded = fixture.build(vec![]);
        assert!(!degraded.capabilities().contains(&Capability::LoginPassword));
        assert!(matches!(
            degraded.login_password_slot(),
            Err(ProviderError::Locked)
        ));
        degraded.unlock(password("test-password")).await.unwrap();
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_login_survives_missing_database_directory() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        enroll(&provider, "test-password").await;
        let locked = observe_lock(&provider);
        let mount = fixture.db.parent().unwrap();
        let offline = mount.with_extension("offline");
        // Moving the parent avoids racing a watcher event for the database itself.
        std::fs::rename(mount, &offline).unwrap();
        let result = provider.sync().await;
        std::fs::rename(offline, mount).unwrap();
        assert!(result.is_err());
        assert_reload_locked(&provider, &locked).await;
        drop(provider);

        let provider = fixture.build(vec![]);
        assert!(provider.login_password_slot_active().unwrap());
        provider
            .unlock_with_login_password("login".to_owned().into())
            .await
            .unwrap();
        assert!(!provider.status().await.unwrap().locked);
    });
}

fn check_runtime_storage_loss(enrolled: bool) {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        if enrolled {
            enroll(&provider, "test-password").await;
            provider.lock().await.unwrap();
            provider
                .unlock_with_login_password("login".to_owned().into())
                .await
                .unwrap();
        } else {
            provider.unlock(password("test-password")).await.unwrap();
        }
        let locked = observe_lock(&provider);
        let enrollments = crate::cache::data_directory().unwrap().join("enrollments");
        let saved = enrollments.with_extension("offline");
        std::fs::rename(&enrollments, &saved).unwrap();
        // The general interactive unlock path must choose the primary factor.
        assert!(!provider.capabilities().contains(&Capability::LoginPassword));
        assert!(provider.login_password_recovery().is_err());
        let mount = fixture.db.parent().unwrap();
        let offline = mount.with_extension("offline");
        std::fs::rename(mount, &offline).unwrap();
        assert!(provider.sync().await.is_err());
        assert_reload_locked(&provider, &locked).await;

        std::fs::rename(offline, mount).unwrap();
        assert!(
            provider
                .unlock_with_login_password("login".to_owned().into())
                .await
                .is_err()
        );
        assert!(
            provider
                .authenticate_login_password_slot(
                    password("test-password"),
                    LoginPasswordSlotAction::Enroll,
                )
                .await
                .is_err()
        );
        assert!(provider.login_authorization.lock().unwrap().is_none());
        assert!(matches!(
            provider.unlock(password("wrong")).await.unwrap_err().kind(),
            ProviderError::AuthFailed
        ));
        provider.unlock(password("test-password")).await.unwrap();
        provider.sync().await.unwrap();
        assert!(!provider.list_items().await.unwrap().is_empty());

        std::fs::rename(saved, enrollments).unwrap();
        assert!(provider.capabilities().contains(&Capability::LoginPassword));
        assert_eq!(provider.login_password_slot_active().unwrap(), enrolled);
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_runtime_storage_loss_after_login_unlock() {
    check_runtime_storage_loss(true);
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_runtime_storage_loss_without_login_slot() {
    check_runtime_storage_loss(false);
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_runtime_storage_loss_respects_account_lock_and_retirement() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        let other_sync = provider.slot_owner().unwrap().sync_guard().unwrap();
        let enrollments = crate::cache::data_directory().unwrap().join("enrollments");
        let saved = enrollments.with_extension("offline");
        std::fs::rename(&enrollments, &saved).unwrap();
        assert!(matches!(
            provider.sync().await,
            Err(ProviderError::Unavailable(_))
        ));
        drop(other_sync);
        provider.unlock(password("test-password")).await.unwrap();

        std::fs::rename(&saved, &enrollments).unwrap();
        crate::enrollment::detach(&fixture.config_path, "kdbx").unwrap();
        std::fs::rename(enrollments, saved).unwrap();
        let locked = observe_lock(&provider);
        assert!(matches!(provider.sync().await, Err(ProviderError::Locked)));
        assert_reload_locked(&provider, &locked).await;
        assert!(matches!(
            provider.unlock(password("test-password")).await,
            Err(ProviderError::Locked)
        ));
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_reload_with_unavailable_enrollment_storage_preserves_login() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        enroll(&provider, "test-password").await;
        drop(provider);

        let root = crate::cache::data_directory().unwrap();
        let enrollments = root.join("enrollments");
        let saved = root.join("saved-enrollments");
        std::fs::rename(&enrollments, &saved).unwrap();
        std::fs::write(&enrollments, "unavailable").unwrap();
        let degraded = fixture.build(vec![]);
        assert!(degraded.degraded_enrollment.is_some());
        assert!(!degraded.capabilities().contains(&Capability::LoginPassword));
        degraded.unlock(password("test-password")).await.unwrap();
        degraded.sync().await.unwrap();
        drop(degraded);

        std::fs::remove_file(&enrollments).unwrap();
        // A writable but empty mount is still missing the original owner.
        let empty = fixture.build(vec![]);
        assert!(empty.degraded_enrollment.is_some());
        assert!(matches!(
            empty.login_password_recovery(),
            Err(ProviderError::Locked)
        ));
        drop(empty);
        std::fs::rename(&enrollments, root.join("empty-enrollments")).unwrap();
        std::fs::rename(saved, enrollments).unwrap();
        let provider = fixture.build(vec![]);
        assert!(provider.login_password_slot_active().unwrap());
        provider
            .unlock_with_login_password("login".to_owned().into())
            .await
            .unwrap();
    });
}

// Hold the worker so sync queues before any watcher callbacks from the change.
async fn with_busy_worker(provider: &crate::WasmProvider, change: impl Future<Output = ()>) {
    let (entered, entered_rx) = tokio::sync::oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    let busy = provider.worker.call(move |_| {
        entered.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        (Ok(()), super::CallOutcome::Clean)
    });
    let (result, ()) = tokio::join!(busy, async {
        entered_rx.await.unwrap();
        change.await;
        release.send(()).unwrap();
    });
    // Cancelling a queued sync invalidates the entire worker generation.
    assert!(matches!(result, Ok(()) | Err(ProviderError::Locked)));
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_busy_worker_does_not_lock_before_dispatch() {
    use std::task::Poll;
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        provider.unlock(password("test-password")).await.unwrap();
        let locked = observe_lock(&provider);
        let mut queued = Vec::new();
        with_busy_worker(&provider, async {
            loop {
                let mut status = provider.status();
                match futures_util::poll!(&mut status) {
                    Poll::Pending => queued.push(status),
                    Poll::Ready(Err(ProviderError::Unavailable(_))) => break,
                    Poll::Ready(_) => panic!("worker should be busy"),
                }
            }
            assert!(matches!(
                provider.sync().await,
                Err(ProviderError::Unavailable(_))
            ));
        })
        .await;
        for status in queued {
            assert!(!status.await.unwrap().locked);
        }
        assert!(!locked.load(Ordering::Relaxed));
        let status = provider.status().await.unwrap();
        assert!(!status.cached && !status.locked);
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_login_survives_cancelled_reload() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        enroll(&provider, "test-password").await;
        let locked = observe_lock(&provider);
        with_busy_worker(&provider, async {
            let mut sync = provider.sync();
            assert!(futures_util::poll!(&mut sync).is_pending());
            drop(sync);
        })
        .await;
        assert_reload_locked(&provider, &locked).await;
        assert!(provider.login_password_slot_active().unwrap());
        provider
            .unlock_with_login_password("login".to_owned().into())
            .await
            .unwrap();
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_rotated_master_password_requires_fresh_enrollment() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        let id = enroll(&provider, "test-password").await;
        let locked = observe_lock(&provider);
        let mut sync = provider.sync();
        with_busy_worker(&provider, async {
            assert!(futures_util::poll!(&mut sync).is_pending());
            fixture.save("rotated.kdbx", 100);
        })
        .await;
        assert!(matches!(
            sync.await.unwrap_err().kind(),
            ProviderError::AuthFailed
        ));
        assert_reload_locked(&provider, &locked).await;
        assert_eq!(provider.login_password_slot().unwrap().unwrap().0, id);
        assert!(
            provider
                .unlock_with_login_password("login".to_owned().into())
                .await
                .is_err()
        );
        assert!(provider.status().await.unwrap().locked);
        enroll(&provider, "rotated-password").await;
        provider.lock().await.unwrap();
        provider
            .unlock_with_login_password("login".to_owned().into())
            .await
            .unwrap();
        assert!(!provider.status().await.unwrap().locked);
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_watch_reloads_edits_and_publishes_rotation_without_sync() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        let id = enroll(&provider, "test-password").await;
        provider.lock().await.unwrap();
        provider
            .unlock_with_login_password("login".to_owned().into())
            .await
            .unwrap();
        let item = provider
            .list_items()
            .await
            .unwrap()
            .into_iter()
            .find(|item| item.label == "TOTP true")
            .unwrap();
        let before = provider.get_secret_attr(&item.id, "totp").await.unwrap();
        let first = Arc::new(AtomicBool::new(false));
        let locked = Arc::clone(&first);
        let changed = Arc::new(AtomicBool::new(false));
        let published = Arc::clone(&changed);
        provider
            .set_event_callbacks(rosec_core::ProviderCallbacks {
                on_locked: Some(Arc::new(move || locked.store(true, Ordering::Relaxed))),
                on_sync_succeeded: Some(Arc::new(move |value| {
                    published.store(value, Ordering::Relaxed)
                })),
                ..Default::default()
            })
            .unwrap();
        // KeePassXC saves by renaming a new file over the watched path.
        let replacement = fixture.db.with_extension("new");
        save(
            &std::fs::read(fixture.fixtures.join("totp-updated.kdbx")).unwrap(),
            &replacement,
            100,
        );
        std::fs::rename(replacement, &fixture.db).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                let current = provider.get_secret_attr(&item.id, "totp").await.unwrap();
                if current.as_slice() != before.as_slice() {
                    break;
                }
            }
        })
        .await
        .expect("the watcher must load a healthy edit");
        assert!(!first.load(Ordering::Relaxed));
        assert!(
            changed.load(Ordering::Relaxed),
            "refresh SSH keys after a healthy save"
        );

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        provider
            .set_event_callbacks(rosec_core::ProviderCallbacks {
                on_locked: Some(Arc::new(move || {
                    let _ = tx.send(());
                })),
                ..Default::default()
            })
            .unwrap();
        fixture.save("rotated.kdbx", 100);
        // No status poll or explicit sync may be needed to drop daemon keys.
        tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("the watcher must publish the lock")
            .unwrap();
        assert!(!first.load(Ordering::Relaxed));
        assert!(provider.status().await.unwrap().locked);
        assert!(provider.list_items().await.is_err());
        assert!(provider.login_password_slot_active().unwrap());
        assert_eq!(provider.login_password_slot().unwrap().unwrap().0, id);
        assert!(rx.is_empty());
    });
}

#[test]
#[ignore = "requires the compiled guest and generated KeePassXC PAM fixture"]
fn keepassxc_watch_locks_on_key_file_change_alone() {
    with_login_fixture(async |fixture| {
        let provider = fixture.build(vec![]);
        provider.unlock(password("test-password")).await.unwrap();
        let locked = observe_lock(&provider);
        let replacement = fixture.key_path.with_extension("new");
        std::fs::write(&replacement, [42u8; 32]).unwrap();
        std::fs::rename(replacement, &fixture.key_path).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !locked.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("a key file change must trigger a reload");
        assert_reload_locked(&provider, &locked).await;
    });
}
