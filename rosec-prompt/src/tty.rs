//! TTY mode — used when no Wayland/X compositor is reachable.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::fd::AsFd;

use anyhow::Result;
use zeroize::Zeroizing;

use crate::output::{emit_empty_and_exit, emit_secret_json};
use crate::request::{FieldKind, PromptRequest, SelectRequest};

/// Numbered-menu fallback for selection prompts when no display server is
/// reachable. Prints the options, reads a 1-based index, and returns the
/// selected opaque handle over the private response socket. Empty input or
/// `q` cancels (exit 1).
fn run_select(request: &PromptRequest, select: &SelectRequest, mut tty: &File) -> Result<()> {
    if select.options.is_empty() {
        return Err(anyhow::anyhow!("select request has no options"));
    }

    if !request.title.is_empty() {
        writeln!(tty, "{}", request.title)?;
    }
    if !request.message.is_empty() {
        writeln!(tty, "{}", request.message)?;
    }
    writeln!(tty)?;
    for (i, opt) in select.options.iter().enumerate() {
        if opt.secondary.is_empty() {
            writeln!(tty, "  {}) {}", i + 1, opt.primary)?;
        } else {
            writeln!(tty, "  {}) {}  ({})", i + 1, opt.primary, opt.secondary)?;
        }
    }
    writeln!(tty)?;

    loop {
        {
            use std::io::Write as _;
            write!(tty, "Select [1-{}, q to cancel]: ", select.options.len())?;
            tty.flush()?;
        }
        let mut buf = String::new();
        {
            use std::io::{BufRead as _, BufReader};
            BufReader::new(tty)
                .read_line(&mut buf)
                .map_err(|e| anyhow::anyhow!("failed to read selection: {e}"))?;
        }
        let trimmed = buf.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("q") {
            std::process::exit(1);
        }
        match trimmed.parse::<usize>() {
            Ok(n) if n >= 1 && n <= select.options.len() => {
                let id = select.options[n - 1].id.as_str();
                let out: HashMap<&str, &str> = HashMap::from([("selected", id)]);
                emit_secret_json(&out)?;
                return Ok(());
            }
            _ => writeln!(tty, "Invalid selection.")?,
        }
    }
}

/// Collect credentials from a TTY on the selected terminal.
///
/// In confirm mode (zero fields), prints the title/message and asks for y/N
/// confirmation. Exit 0 = confirmed, exit 1 = cancelled.
///
/// TOTP display mode is graphical-only; codes are never printed to a terminal.
pub(crate) fn run(request: PromptRequest) -> Result<()> {
    if request.qr_scan {
        eprintln!("QR scanning requires a display server");
        std::process::exit(1);
    }

    if request.totp_display.is_some() {
        eprintln!("TOTP codes are not displayed in a terminal");
        std::process::exit(2);
    }

    let mut tty = if std::env::args().any(|a| a == "--tty-on-stderr") {
        let file = File::from(io::stderr().as_fd().try_clone_to_owned()?);
        anyhow::ensure!(file.is_terminal(), "prompt requires a terminal");
        file
    } else {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")?
    };
    if let Some(select) = &request.select {
        return run_select(&request, select, &tty);
    }

    let fields = request.effective_fields();

    if !request.title.is_empty() {
        writeln!(tty, "{}", request.title)?;
    }
    if !request.message.is_empty() {
        writeln!(tty, "{}", request.message)?;
    }
    if !request.hint.is_empty() {
        writeln!(tty, "({})", request.hint)?;
    }
    writeln!(tty)?;

    if request.notice_mode {
        emit_empty_and_exit();
    }
    if fields.is_empty() {
        let confirm_label = if request.confirm_label.is_empty() {
            "OK"
        } else {
            &request.confirm_label
        };
        let cancel_label = if request.cancel_label.is_empty() {
            "Cancel"
        } else {
            &request.cancel_label
        };
        write!(tty, "{confirm_label} / {cancel_label} [y/N]: ")?;
        let mut buf = String::new();
        io::BufReader::new(&tty)
            .read_line(&mut buf)
            .map_err(|e| anyhow::anyhow!("failed to read confirmation: {e}"))?;
        let answer = buf.trim().to_lowercase();
        if answer == "y" || answer == "yes" {
            emit_empty_and_exit();
        }
        std::process::exit(1);
    }

    let mut values: HashMap<String, Zeroizing<String>> = HashMap::new();

    if request.allow_skip {
        writeln!(
            tty,
            "Leave the first field empty to choose “{}”.",
            request.cancel_label
        )?;
    }
    for (index, field) in fields.iter().enumerate() {
        let label = if field.label.is_empty() {
            field.id.as_str()
        } else {
            field.label.as_str()
        };
        let value: Zeroizing<String> = match field.kind {
            FieldKind::Password | FieldKind::Secret | FieldKind::Totp => {
                rosec_core::tty::read_hidden(&tty, None, &format!("{label}: "))?
            }
            FieldKind::Text => {
                write!(tty, "{label}: ")?;
                let mut buf = String::new();
                let count = io::BufReader::new(&tty)
                    .read_line(&mut buf)
                    .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", field.id))?;
                anyhow::ensure!(count > 0, "terminal closed");
                Zeroizing::new(buf.trim_end_matches(['\n', '\r']).to_string())
            }
        };
        if request.allow_skip && index == 0 && value.is_empty() {
            std::process::exit(1);
        }
        values.insert(field.id.clone(), value);
    }

    // Borrow as &str so the JSON shares the Zeroizing buffers — no plaintext copy.
    let out: HashMap<&str, &str> = values
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    emit_secret_json(&out)?;
    Ok(())
}
