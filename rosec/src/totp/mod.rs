//! `rosec totp` subcommand group.
//!
//! Each subcommand has its own module — the dispatcher matches on
//! [`TotpCommand`] and delegates.

use std::collections::HashMap;

use anyhow::{Result, bail};

use crate::cli::{TotpCommand, TotpGetArgs, TotpSubcommands};

pub mod add;
pub mod get;

pub async fn dispatch(cmd: TotpCommand) -> Result<()> {
    match cmd.action {
        Some(TotpSubcommands::Get(args)) => get::run(args).await,
        Some(TotpSubcommands::Add(args)) => add::run(args).await,
        None => {
            // Default: treat trailing args as `totp get <item>`
            let mut sync = false;
            let mut no_unlock = false;
            let mut stdout = false;
            let mut item = None;
            for arg in &cmd.default_args {
                match arg.as_str() {
                    "-s" | "--sync" => sync = true,
                    "--no-unlock" => no_unlock = true,
                    "--stdout" => stdout = true,
                    other => {
                        if item.is_none() {
                            item = Some(other.to_string());
                        }
                    }
                }
            }
            let item = item.ok_or_else(|| anyhow::anyhow!("missing item identifier"))?;
            get::run(TotpGetArgs {
                sync,
                no_unlock,
                stdout,
                item,
            })
            .await
        }
    }
}
// Shared helpers (display detection, prompter binary resolution, seed input)
pub(super) fn has_display() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some()
}

/// Resolve the `rosec-prompt` binary: sibling of this executable, or PATH.
pub(super) fn resolve_prompt_binary_cli() -> String {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join("rosec-prompt");
        if candidate.exists() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    "rosec-prompt".to_string()
}

/// Collect a TOTP seed via the prompter (hidden input).
pub(super) fn collect_totp_seed_prompt() -> Result<zeroize::Zeroizing<String>> {
    use std::os::fd::AsRawFd as _;

    let prompt_bin = resolve_prompt_binary_cli();
    let display = has_display();

    let json = serde_json::json!({
        "title": "Add TOTP",
        "message": "Enter the TOTP seed or otpauth:// URI",
        "fields": [{
            "id": "seed",
            "label": "TOTP seed",
            "kind": "secret",
            "placeholder": "otpauth://totp/... or base32 secret"
        }],
        "confirm_label": "Add",
    });

    if display {
        let (response_reader, child_response) = rosec_core::prompt::response_socket_pair()?;
        let mut cmd = std::process::Command::new(&prompt_bin);
        rosec_core::prompt::attach_response_fd(&mut cmd, child_response.as_raw_fd());
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit());

        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow::anyhow!("failed to launch rosec-prompt: {e}"))?;
        drop(child_response);
        let readers = rosec_core::prompt::start_response_readers(&mut child, response_reader)?;

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(json.to_string().as_bytes());
        }

        if !child.wait()?.success() {
            bail!("cancelled");
        }
        let response_bytes = readers.read(rosec_core::prompt::PROMPT_RESPONSE_TIMEOUT)?;
        let mut result: HashMap<String, zeroize::Zeroizing<String>> =
            serde_json::from_slice(&response_bytes)?;
        let seed = result
            .remove("seed")
            .ok_or_else(|| anyhow::anyhow!("no seed in response"))?;
        Ok(seed)
    } else {
        let tty = rosec_core::tty::open_controlling_terminal()?;
        Ok(rosec_core::tty::read_hidden_interactive(
            &tty,
            "TOTP seed or otpauth:// URI: ",
        )?)
    }
}

/// Collect a TOTP seed via QR scanner overlay.
pub(super) fn collect_totp_seed_qr() -> Result<zeroize::Zeroizing<String>> {
    use std::os::fd::AsRawFd as _;

    let prompt_bin = resolve_prompt_binary_cli();

    if !has_display() {
        bail!("--qr requires a display server (WAYLAND_DISPLAY or DISPLAY)");
    }

    let json = serde_json::json!({
        "title": "Scan TOTP QR Code",
        "qr_scan": true,
    });

    let (response_reader, child_response) = rosec_core::prompt::response_socket_pair()?;
    let mut cmd = std::process::Command::new(&prompt_bin);
    rosec_core::prompt::attach_response_fd(&mut cmd, child_response.as_raw_fd());
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());

    let mut child = cmd
        .spawn()
        .map_err(|e| anyhow::anyhow!("failed to launch rosec-prompt: {e}"))?;
    drop(child_response);
    let readers = rosec_core::prompt::start_response_readers(&mut child, response_reader)?;

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(json.to_string().as_bytes());
    }

    if !child.wait()?.success() {
        bail!("QR scan cancelled");
    }
    let response_bytes = readers.read(rosec_core::prompt::PROMPT_RESPONSE_TIMEOUT)?;
    let mut result: HashMap<String, zeroize::Zeroizing<String>> =
        serde_json::from_slice(&response_bytes)?;
    let uri = result
        .remove("otpauth_uri")
        .ok_or_else(|| anyhow::anyhow!("no otpauth URI from QR scanner"))?;
    Ok(uri)
}

#[cfg(test)]
mod tests {
    #[test]
    fn collect_hidden_seed() {
        if std::env::var_os("ROSEC_TEST_TOTP_INPUT").is_some() {
            let seed = super::collect_totp_seed_prompt().unwrap();
            assert_eq!(seed.as_str(), "fixture");
            return;
        }
        let status = std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../tests/support/cli_hidden_input.py"
            ))
            .arg("totp")
            .arg(std::env::current_exe().unwrap())
            .status()
            .unwrap();
        assert!(status.success());
    }
}
