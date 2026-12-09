#[cfg(feature = "signing")]
#[test]
fn signing_key_password_on_controlling_terminal() {
    let status = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tests/support/cli_hidden_input.py"
        ))
        .args(["keygen", env!("CARGO_BIN_EXE_rosec-package-wasm")])
        .status()
        .unwrap();
    assert!(status.success());
}
