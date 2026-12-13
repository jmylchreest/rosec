//! Exercises the actual WASM guest, file host functions and shared TOTP engine.
//! Build the guest first, then run `cargo test -p rosec-wasm keepassxc_totp -- --ignored`.

use std::{
    fs::File,
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use extism::{Manifest, Plugin, Wasm};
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

/// A login-password slot unwraps the 32-byte KDBX password component; the
/// guest must open the live database with it (and any key file separately)
/// and keep re-decrypting on external saves with the cached component.
#[test]
#[ignore = "requires the compiled keepassxc-file WASM guest; run in the WASM CI job"]
fn keepassxc_component_unlock_roundtrip() {
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rosec-keepassxc-file/target/wasm32-wasip1/release/rosec_keepassxc_file.wasm");
    assert!(wasm.exists(), "build the keepassxc-file WASM guest first");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("totp.kdbx");
    save(include_bytes!("../tests/fixtures/totp.kdbx"), &path, 100);

    let allowed = [path.clone()];
    let (bindings, _watch_events) =
        crate::host_state::HostBindings::new(&rosec_core::config::TlsMode::Bundled, &allowed);
    let mut functions = crate::host_file::bind_file_host_functions(&bindings);
    functions.extend(crate::host_watch::bind_watch_host_functions(&bindings));
    let mut plugin = Plugin::new(Manifest::new([Wasm::file(wasm)]), functions, true).unwrap();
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

    // SHA-256(UTF-8("test-password")) as a base64 component, as the host sends
    // after unwrapping a login-password slot.
    let component = {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(b"test-password");
        STANDARD.encode(digest)
    };

    // A wrong component must fail as an auth error, not unlock.
    let wrong = STANDARD.encode([0u8; 32]);
    let resp = call(
        &mut plugin,
        "unlock",
        json!({"password": "", "password_component_b64": wrong}),
    );
    assert_eq!(resp["ok"], false);
    assert_eq!(resp["error_kind"], "auth_failed");

    // The correct component opens the live database without the password text.
    assert_eq!(
        call(
            &mut plugin,
            "unlock",
            json!({"password": "", "password_component_b64": component})
        )["ok"],
        true
    );
    let found = call(
        &mut plugin,
        "search",
        json!({"attributes": {"rosec:totp": "true"}}),
    );
    assert_eq!(found["items"].as_array().unwrap().len(), 3);

    // A KeePassXC save (mtime change) must re-decrypt with the cached
    // component, not require the plaintext password again.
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
    let secret = call(&mut plugin, "get_secret_attr", json!({"id": id, "attr": "totp"}));
    assert_eq!(
        STANDARD
            .decode(secret["value_b64"].as_str().unwrap())
            .unwrap(),
        updated.as_bytes()
    );

    // After lock, the component path still works on the next unlock (restart).
    assert_eq!(call(&mut plugin, "lock", json!(null))["ok"], true);
    assert_eq!(
        call(
            &mut plugin,
            "unlock",
            json!({"password": "", "password_component_b64": component})
        )["ok"],
        true
    );
}
