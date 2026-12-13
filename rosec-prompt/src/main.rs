//! rosec-prompt — credential prompt subprocess.
//!
//! # Protocol
//!
//! **stdin**: a single JSON object:
//! ```json
//! {
//!   "t": "Unlock provider",
//!   "m": "Enter credentials",
//!   "h": "Backend: my-vault",
//!   "backend": "my-vault",
//!   "fields": [
//!     {"id": "password", "label": "Master Password", "kind": "password", "placeholder": "…"},
//!     {"id": "email",    "label": "Email",           "kind": "text",     "placeholder": "…"}
//!   ],
//!   "info": "Requested by **firefox** (PID 1234)",
//!   "theme": { … }
//! }
//! ```
//! `fields` is optional — if absent a single hidden `password` field is implied.
//!
//! ## Rich text
//!
//! The `info`, `message`, and `hint` fields support inline markup:
//! `**bold**` and `_italic_` (word-boundary delimited).
//!
//! ## Confirmation mode
//!
//! Set `"confirm_mode": true` for a zero-field confirmation dialog. The
//! private response socket receives `{}` on confirmation.
//!
//! **Response transport**: current callers pass a private Unix socket on fd 3
//! and capture stdout as a compatibility fallback for older prompt binaries.
//! When no private transport is requested, stdout is used only if it is piped;
//! direct terminal output is rejected before credentials are collected.
//! ```json
//! {"password": "hunter2"}
//! ```
//!
//! **Exit codes**: 0 = confirmed, 1 = cancelled, 2 = bad input.
//!
//! # Display mode
//!
//! If `WAYLAND_DISPLAY` or `DISPLAY` is set, the iced Wayland GUI is used.
//! Otherwise credentials are collected with echo suppression (hidden) or plain
//! readline (visible text). A private response socket is mandatory in both
//! modes, so direct invocation fails closed before accepting credentials.

mod gui;
mod helpers;
mod i18n;
mod output;
mod request;
mod sandbox;
mod tty;

use std::io::{self, IsTerminal as _, Read};

use anyhow::Result;
use zeroize::Zeroizing;

use crate::request::PromptRequest;

fn main() {
    if let Err(error) = run() {
        // Exit 1 is the prompt protocol's explicit user dismissal.
        eprintln!("rosec-prompt: {error:#}");
        std::process::exit(2);
    }
}

fn run() -> Result<()> {
    // Detect the screenshot-helper subprocess BEFORE harden(): xdg-desktop-portal
    // needs to read /proc/<our-pid>/root for sandbox identification, and
    // PR_SET_DUMPABLE=0 re-owns that to root. The helper applies its own staged
    // hardening around the portal call.
    {
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 2 && args[1] == "--screenshot-helper" {
            gui::run_screenshot_helper();
        }
    }

    rosec_core::sandbox::harden();

    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!(
            "rosec-prompt {} ({})",
            env!("ROSEC_VERSION"),
            env!("ROSEC_GIT_SHA")
        );
        return Ok(());
    }

    output::set_stdout_cloexec()?;
    init_tracing();

    if output::private_transport_requested() {
        if !output::response_channel_available() {
            eprintln!("private prompt response channel requested but unavailable");
            std::process::exit(2);
        }
        output::set_response_fd_cloexec()?;
    } else if std::io::stdout().is_terminal() {
        eprintln!("rosec-prompt requires a RoSec caller or a stdout pipe");
        std::process::exit(2);
    }

    use rosec_core::limits::MAX_PROMPT_REQUEST_BYTES;
    let mut raw = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .take(MAX_PROMPT_REQUEST_BYTES + 1)
        .read_to_string(&mut raw)?;
    if raw.len() as u64 > MAX_PROMPT_REQUEST_BYTES {
        eprintln!("prompt request exceeds {MAX_PROMPT_REQUEST_BYTES} bytes");
        std::process::exit(2);
    }

    let request: PromptRequest = if raw.trim().is_empty() {
        PromptRequest {
            title: "Unlock provider".to_string(),
            message: "Enter your credentials".to_string(),
            ..Default::default()
        }
    } else {
        match serde_json::from_str(&raw) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("invalid prompt request: {e}");
                std::process::exit(2);
            }
        }
    };

    let has_display =
        std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();

    // Apply Landlock with the mode-specific ruleset BEFORE running the
    // selected mode. GUI mode unlocks more paths (compositor, GPU, fonts)
    // than TTY. The screenshot-helper short-circuit above applies its own
    // ruleset inside gui::run_screenshot_helper().
    if has_display && !std::env::args().any(|arg| arg == "--tty") {
        sandbox::restrict(sandbox::Mode::Gui);
        gui::run(request)
    } else {
        sandbox::restrict(sandbox::Mode::Tty);
        tty::run(request)
    }
}

// Diagnostics stay on stderr; prompt responses use the inherited private socket.
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter("warn")
        .with_writer(io::stderr)
        .init();
}

#[cfg(test)]
mod logging_tests {
    #[test]
    fn warnings_do_not_enter_stdout() {
        const MARKER: &str = "rosec-fixture-display-warning";
        const CHILD: &str = "ROSEC_PROMPT_LOGGING_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            super::init_tracing();
            tracing::warn!("{MARKER}");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "logging_tests::warnings_do_not_enter_stdout",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stdout.contains(MARKER), "diagnostic entered stdout");
        assert!(stderr.contains(MARKER), "diagnostic was lost");
    }
}
