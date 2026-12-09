//! The test driver owns the PTY master while the real helper runs detached.
#[test]
fn interactive_terminal_protocol() {
    let status = std::process::Command::new("python3")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/tty_driver.py"))
        .arg(env!("CARGO_BIN_EXE_rosec-prompt"))
        .status()
        .unwrap();
    assert!(status.success());
}
