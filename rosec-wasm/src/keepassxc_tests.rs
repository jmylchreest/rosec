//! Exercises the actual WASM guest, file host functions and shared TOTP engine.
//! Build the guest first, then run `cargo test -p rosec-wasm keepassxc_totp -- --ignored`.

use std::{
    collections::HashMap,
    fs::File,
    path::Path,
    sync::Arc,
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

#[test]
#[ignore = "requires the compiled keepassxc-file WASM guest; run in the WASM CI job"]
fn keepassxc_login_password_survives_restart_and_save() {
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
        let key_file = std::fs::read(fixtures.join("database.key")).unwrap();
        std::fs::write(&key_path, &key_file).unwrap();
        let db = dir.path().join("fixture.kdbx");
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
        let config = rosec_core::config_load::load(&config_path).unwrap().config;
        let entry = &config.provider[0];
        let build = |allowed_hosts| {
            crate::WasmProvider::new_for_config(
                crate::WasmProviderConfig {
                    id: "kdbx".into(),
                    name: "KDBX fixture".into(),
                    kind: "keepassxc-file".into(),
                    wasm_path: wasm.display().to_string(),
                    wasm_bytes: Arc::clone(&wasm_bytes),
                    allowed_hosts,
                    wasm_memory_limit_mib: Default::default(),
                    allowed_paths: vec![],
                    allowed_files: vec![db.clone(), key_path.clone()],
                    options: HashMap::from([
                        ("path".into(), json!(db)),
                        ("key_file".into(), json!(key_path)),
                    ]),
                    offline_cache: false,
                    cache: Default::default(),
                    tls_mode: TlsMode::Bundled,
                    tls_mode_probe: TlsMode::Bundled,
                    unlock_timeout_secs: 30,
                },
                &config_path,
                entry,
            )
            .unwrap()
        };

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let networked = build(vec!["example.invalid".into()]);
                assert!(!networked.primary_unlock_is_local());
                assert!(
                    !networked
                        .capabilities()
                        .contains(&Capability::LoginPassword)
                );
                drop(networked);

                let provider = build(vec![]);
                let password = || UnlockInput::Password("test-password".to_owned().into());
                assert!(provider.capabilities().contains(&Capability::LoginPassword));
                assert!(!provider.capabilities().contains(&Capability::OfflineCache));
                assert!(matches!(
                    provider
                        .unlock_with_login_password("login".to_owned().into())
                        .await,
                    Err(ProviderError::NotFound)
                ));
                let grant = provider
                    .authenticate_login_password_slot(password(), LoginPasswordSlotAction::Enroll)
                    .await
                    .unwrap();
                let id = provider
                    .enroll_login_password(grant, "login".to_owned().into(), "pam".into())
                    .await
                    .unwrap();
                assert!(!provider.has_login_password_snapshot());
                drop(provider);

                let provider = build(vec![]);
                assert!(provider.login_password_slot_active().unwrap());
                assert!(provider.status().await.unwrap().locked);
                assert!(matches!(
                    provider
                        .unlock_with_login_password("wrong".to_owned().into())
                        .await,
                    Err(ProviderError::AuthFailed)
                ));
                std::fs::write(&key_path, [0xA5; 32]).unwrap();
                assert!(
                    provider
                        .unlock_with_login_password("login".to_owned().into())
                        .await
                        .is_err()
                );
                assert!(provider.status().await.unwrap().locked);
                std::fs::write(&key_path, &key_file).unwrap();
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
                save(
                    &std::fs::read(fixtures.join("totp-updated.kdbx")).unwrap(),
                    &db,
                    200,
                );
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
                    .authenticate_login_password_slot(password(), LoginPasswordSlotAction::Remove)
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
                provider.unlock(password()).await.unwrap();
                provider.lock().await.unwrap();
                save(
                    &std::fs::read(fixtures.join("keyfile-only.kdbx")).unwrap(),
                    &db,
                    300,
                );
                let grant = provider
                    .authenticate_login_password_slot(
                        UnlockInput::Password(String::new().into()),
                        LoginPasswordSlotAction::Enroll,
                    )
                    .await
                    .unwrap();
                assert!(matches!(
                    provider
                        .enroll_login_password(grant, "login".to_owned().into(), "pam".into())
                        .await,
                    Err(ProviderError::InvalidInput(_)),
                ));
                assert!(provider.login_password_slot().unwrap().is_none());
            });
    });
}
