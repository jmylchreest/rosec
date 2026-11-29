use std::collections::HashMap;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::fd::RawFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Dedicated inherited file descriptor carrying a prompt's private response.
/// It is a per-child socket capability, never the process's stdout stream.
#[cfg(unix)]
pub const PROMPT_RESPONSE_FD: RawFd = 3;
#[cfg(unix)]
pub const PROMPT_RESPONSE_ENV: &str = "ROSEC_PROMPT_RESPONSE_FD";

/// Create the private per-invocation response capability for a built-in
/// prompt process. Keep the child endpoint alive until after `spawn` returns,
/// then drop it in the parent and read the response from the parent endpoint.
#[cfg(unix)]
pub fn response_socket_pair() -> std::io::Result<(UnixStream, UnixStream)> {
    UnixStream::pair()
}

/// Attach a socketpair endpoint to the prompt's private response descriptor.
/// The caller owns and must keep `source_fd` open until the child is spawned.
#[cfg(unix)]
pub fn attach_response_fd(command: &mut std::process::Command, source_fd: RawFd) {
    use std::os::unix::process::CommandExt as _;

    command.env(PROMPT_RESPONSE_ENV, PROMPT_RESPONSE_FD.to_string());
    // SAFETY: dup2 and fcntl are async-signal-safe; source_fd remains open
    // until Command::spawn has completed, as required by the caller contract.
    unsafe {
        command.pre_exec(move || {
            if libc::dup2(source_fd, PROMPT_RESPONSE_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(PROMPT_RESPONSE_FD, libc::F_GETFD);
            if flags < 0
                || libc::fcntl(PROMPT_RESPONSE_FD, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Read a built-in prompt's private response and its legacy stdout fallback.
/// New prompt helpers write to the private socket; older helpers ignore the
/// descriptor and continue to write to stdout. The caller must pipe stdout.
#[cfg(unix)]
pub struct PromptResponseReaders {
    private_reader: std::thread::JoinHandle<std::io::Result<zeroize::Zeroizing<Vec<u8>>>>,
    stdout_reader: std::thread::JoinHandle<std::io::Result<zeroize::Zeroizing<Vec<u8>>>>,
}

#[cfg(unix)]
pub fn read_response_channels(
    private_reader: UnixStream,
    stdout: impl std::io::Read + Send + 'static,
) -> PromptResponseReaders {
    PromptResponseReaders {
        private_reader: std::thread::spawn(move || read_zeroizing(private_reader)),
        stdout_reader: std::thread::spawn(move || read_zeroizing(stdout)),
    }
}

#[cfg(unix)]
impl PromptResponseReaders {
    pub fn read(self) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut private = self
            .private_reader
            .join()
            .map_err(|_| std::io::Error::other("prompt response reader panicked"))??;
        let stdout = self
            .stdout_reader
            .join()
            .map_err(|_| std::io::Error::other("prompt stdout reader panicked"))??;
        if private.is_empty() {
            private = stdout;
        }
        Ok(private)
    }
}

#[cfg(unix)]
fn read_zeroizing(mut reader: impl std::io::Read) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    reader.read_to_end(&mut bytes)?;
    Ok(bytes)
}

use serde::Serialize;

/// Resolve a sibling binary to the current executable.
///
/// Used by long-lived processes (e.g. `rosecd`, `rosec-secret-service`)
/// that must not fall back to a `$PATH` lookup. A daemon's `$PATH` may have
/// been set by an attacker prior to spawn, so accepting whatever
/// `rosec-prompt` happens to be earliest on `$PATH` would constitute a
/// silent code-execution vector. Returns `None` if the sibling is missing
/// — callers are expected to log loudly and fail closed rather than
/// substitute an unsafe default.
///
/// This is intentionally distinct from CLI-side resolution: a CLI tool
/// runs in the user's interactive shell where `$PATH` is the user's own
/// responsibility, and a `$PATH` fallback is a reasonable convenience.
pub fn resolve_sibling_binary(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PromptContext {
    pub title: String,
    pub message: String,
    pub hint: String,
    pub backend: String,
}

pub fn render_template(template: &str, context: &PromptContext) -> String {
    let mut values = HashMap::new();
    values.insert("title", context.title.as_str());
    values.insert("message", context.message.as_str());
    values.insert("hint", context.hint.as_str());
    values.insert("backend", context.backend.as_str());

    let mut output = String::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '{' && chars.peek() == Some(&'{') {
            chars.next();
            let mut key = String::new();
            while let Some(next) = chars.next() {
                if next == '}' && chars.peek() == Some(&'}') {
                    chars.next();
                    break;
                }
                key.push(next);
            }
            let key = key.trim();
            if let Some(value) = values.get(key) {
                output.push_str(value);
            } else {
                output.push_str("{{");
                output.push_str(key);
                output.push_str("}}");
            }
        } else {
            output.push(ch);
        }
    }
    output
}

pub fn render_args(args: &[String], context: &PromptContext) -> Vec<String> {
    args.iter()
        .map(|arg| render_template(arg, context))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_template_fields() {
        let ctx = PromptContext {
            title: "Unlock".to_string(),
            message: "Enter password".to_string(),
            hint: "Hint".to_string(),
            backend: "bitwarden-pm".to_string(),
        };
        let out = render_template("{{title}} {{backend}}", &ctx);
        assert_eq!(out, "Unlock bitwarden-pm");
    }

    #[test]
    fn leaves_unknown_placeholders() {
        let ctx = PromptContext::default();
        let out = render_template("{{unknown}}", &ctx);
        assert_eq!(out, "{{unknown}}");
    }

    #[test]
    fn renders_args() {
        let ctx = PromptContext {
            title: "Unlock".to_string(),
            message: "Enter".to_string(),
            hint: "Hint".to_string(),
            backend: "bitwarden-pm".to_string(),
        };
        let args = vec!["--hint={{backend}}".to_string()];
        let out = render_args(&args, &ctx);
        assert_eq!(out, vec!["--hint=bitwarden-pm".to_string()]);
    }

    #[test]
    fn resolve_sibling_binary_returns_none_when_absent() {
        // The current test runner is not next to a `rosec-prompt` binary,
        // so the resolver must return None — proving it does not silently
        // fall back to a $PATH lookup.
        assert!(resolve_sibling_binary("rosec-prompt-definitely-does-not-exist").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn response_is_routed_to_the_private_descriptor() {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        use std::process::{Command, Stdio};

        let (mut reader, child_socket) = response_socket_pair().unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("printf fixture >&3")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        attach_response_fd(&mut command, child_socket.as_raw_fd());
        let output = command.spawn().unwrap().wait_with_output().unwrap();
        drop(child_socket);

        let mut response = String::new();
        reader.read_to_string(&mut response).unwrap();
        assert!(output.stdout.is_empty());
        assert_eq!(response, "fixture");
    }

    #[cfg(unix)]
    #[test]
    fn response_reader_supports_both_prompt_transport_versions() {
        use std::os::fd::AsRawFd as _;
        use std::process::{Command, Stdio};

        // New caller + new helper: prefer the response descriptor.
        let (reader, child_socket) = response_socket_pair().unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("printf private >&3")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        attach_response_fd(&mut command, child_socket.as_raw_fd());
        let mut child = command.spawn().unwrap();
        drop(child_socket);
        let stdout = child.stdout.take().unwrap();
        let readers = read_response_channels(reader, stdout);
        let status = child.wait().unwrap();
        let response = readers.read().unwrap();
        assert!(status.success());
        assert_eq!(&*response, b"private");

        // New caller + old helper: a helper that ignores the descriptor still
        // returns its response through the captured stdout fallback.
        let (reader, child_socket) = response_socket_pair().unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("printf legacy")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        attach_response_fd(&mut command, child_socket.as_raw_fd());
        let mut child = command.spawn().unwrap();
        drop(child_socket);
        let stdout = child.stdout.take().unwrap();
        let readers = read_response_channels(reader, stdout);
        let status = child.wait().unwrap();
        let response = readers.read().unwrap();
        assert!(status.success());
        assert_eq!(&*response, b"legacy");
    }
}
