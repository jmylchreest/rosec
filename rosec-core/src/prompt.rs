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

/// Select the configured helper. Built-in resolution is restricted to a sibling binary.
pub fn resolve_program(config: &crate::config::PromptConfig) -> Option<(String, bool)> {
    match config.backend.as_str() {
        "" | "builtin" => resolve_sibling_binary("rosec-prompt")
            .map(|path| (path.to_string_lossy().into_owned(), true)),
        custom => Some((custom.to_owned(), false)),
    }
}

/// Keep both endpoints alive until spawn, then drop the child's endpoint in the parent.
pub fn prepare_response_channel(
    command: &mut std::process::Command,
    builtin: bool,
) -> std::io::Result<Option<(UnixStream, UnixStream)>> {
    use std::os::fd::AsRawFd;
    if !builtin {
        return Ok(None);
    }
    let channel = response_socket_pair()?;
    attach_response_fd(command, channel.1.as_raw_fd());
    Ok(Some(channel))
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
/// Upper bound for a single prompt reply. Replies are small JSON documents, so
/// this stops a compromised or buggy helper from streaming without end.
pub const MAX_PROMPT_RESPONSE_BYTES: usize = 64 * 1024;

/// Default budget for reading a reply, matching the wait callers apply to the
/// prompt subprocess.
pub const PROMPT_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// After the stdout fallback produces a reply, wait at most this long for the
/// preferred private channel before settling for stdout.
const PRIVATE_CHANNEL_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseChannel {
    Private,
    Stdout,
}

/// Read a built-in prompt's private response and its legacy stdout fallback.
/// New prompt helpers write to the private socket; older helpers ignore the
/// descriptor and continue to write to stdout. The caller must pipe stdout.
///
/// Each reader stops at the first newline-terminated reply (bounded by
/// [`MAX_PROMPT_RESPONSE_BYTES`]), so a descendant that keeps a write descriptor
/// open cannot make the caller wait once the helper has replied. The private
/// channel is preferred; the stdout fallback is used only when the private
/// channel closes without a reply or its grace period expires.
#[cfg(unix)]
pub struct PromptResponseReaders {
    responses: std::sync::mpsc::Receiver<(
        ResponseChannel,
        std::io::Result<zeroize::Zeroizing<Vec<u8>>>,
    )>,
    cancel: Option<UnixStream>,
    workers: Vec<std::thread::JoinHandle<()>>,
}

/// Start the response readers for a spawned helper. If setup fails, stop and
/// reap the helper before returning the setup error.
#[cfg(unix)]
pub fn start_response_readers(
    child: &mut std::process::Child,
    private_reader: UnixStream,
) -> std::io::Result<PromptResponseReaders> {
    let result = child
        .stdout
        .take()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "prompt stdout pipe is required for transport compatibility",
            )
        })
        .and_then(|stdout| read_response_channels(private_reader, stdout));
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(unix)]
pub fn read_response_channels(
    private_reader: UnixStream,
    stdout: impl std::io::Read + std::os::fd::AsFd + Send + 'static,
) -> std::io::Result<PromptResponseReaders> {
    let (sender, responses) = std::sync::mpsc::channel();
    let (cancel, watch) = UnixStream::pair()?;
    let mut readers = PromptResponseReaders {
        responses,
        cancel: Some(cancel),
        workers: Vec::with_capacity(2),
    };
    let private_sender = sender.clone();
    let private_watch = watch.try_clone()?;
    readers
        .workers
        .push(std::thread::Builder::new().spawn(move || {
            let reply = read_reply(CancellableReader(private_reader, private_watch));
            let _ = private_sender.send((ResponseChannel::Private, reply));
        })?);
    readers
        .workers
        .push(std::thread::Builder::new().spawn(move || {
            let reply = read_reply(CancellableReader(stdout, watch));
            let _ = sender.send((ResponseChannel::Stdout, reply));
        })?);
    Ok(readers)
}

#[cfg(unix)]
struct CancellableReader<R>(R, UnixStream);

#[cfg(unix)]
impl<R: std::io::Read + std::os::fd::AsFd> std::io::Read for CancellableReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        let mut descriptors = [
            libc::pollfd {
                fd: self.0.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.1.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // SAFETY: both descriptors stay open and poll has a valid two-entry buffer.
            if unsafe { libc::poll(descriptors.as_mut_ptr(), 2, -1) } >= 0 {
                if descriptors[1].revents != 0 {
                    return Err(std::io::Error::other("prompt response reader stopped"));
                }
                return self.0.read(buf);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

#[cfg(unix)]
impl Drop for PromptResponseReaders {
    fn drop(&mut self) {
        // Close the cancellation socket to wake both workers even if a helper
        // descendant still holds a writer to either response channel.
        drop(self.cancel.take());
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

#[cfg(unix)]
impl PromptResponseReaders {
    pub fn read(
        self,
        timeout: std::time::Duration,
    ) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let mut stdout_reply = None;
        let mut private_closed = false;
        let mut deadline = std::time::Instant::now() + timeout;
        loop {
            match self
                .responses
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            {
                Ok((ResponseChannel::Private, result)) => match result {
                    Ok(reply) if !reply.is_empty() => return Ok(reply),
                    _ => {
                        private_closed = true;
                        if let Some(reply) = stdout_reply.take() {
                            return reply;
                        }
                    }
                },
                Ok((ResponseChannel::Stdout, result)) => {
                    if private_closed {
                        return result;
                    }
                    stdout_reply = Some(result);
                    let grace = std::time::Instant::now() + PRIVATE_CHANNEL_GRACE;
                    if grace < deadline {
                        deadline = grace;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return stdout_reply.take().unwrap_or_else(|| Err(no_reply()));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return stdout_reply.take().unwrap_or_else(|| {
                        Err(std::io::Error::other("prompt response readers stopped"))
                    });
                }
            }
        }
    }
}

#[cfg(unix)]
fn no_reply() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "no prompt reply arrived before the response deadline",
    )
}

/// Read exactly one newline-terminated reply, bounded by
/// [`MAX_PROMPT_RESPONSE_BYTES`]. EOF before a newline returns what was read.
pub fn read_reply(mut reader: impl std::io::Read) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut reply = zeroize::Zeroizing::new(Vec::new());
    let mut chunk = zeroize::Zeroizing::new([0u8; 4096]);
    loop {
        let read = reader.read(&mut chunk[..])?;
        if read == 0 {
            return Ok(reply);
        }
        let newline = chunk[..read].iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(read, |position| position + 1);
        if reply.len() + take > MAX_PROMPT_RESPONSE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "prompt reply exceeded the maximum size",
            ));
        }
        reply.extend_from_slice(&chunk[..take]);
        if newline.is_some() {
            return Ok(reply);
        }
    }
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
        let readers = read_response_channels(reader, stdout).unwrap();
        let status = child.wait().unwrap();
        let response = readers.read(PROMPT_RESPONSE_TIMEOUT).unwrap();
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
        let readers = read_response_channels(reader, stdout).unwrap();
        let status = child.wait().unwrap();
        let response = readers.read(PROMPT_RESPONSE_TIMEOUT).unwrap();
        assert!(status.success());
        assert_eq!(&*response, b"legacy");
    }

    #[cfg(unix)]
    #[test]
    fn response_reader_stops_at_one_reply_when_a_descendant_holds_a_descriptor() {
        use std::os::fd::AsRawFd as _;
        use std::process::{Command, Stdio};

        // The helper replies on the private channel and leaves a background
        // descendant holding both the stdout and private write descriptors.
        let (reader, child_socket) = response_socket_pair().unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("( sleep 5 ) & printf '{\"private\":\"reply\"}\\n' >&3")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        attach_response_fd(&mut command, child_socket.as_raw_fd());
        let mut child = command.spawn().unwrap();
        drop(child_socket);
        let stdout = child.stdout.take().unwrap();
        let readers = read_response_channels(reader, stdout).unwrap();
        let status = child.wait().unwrap();

        let started = std::time::Instant::now();
        let response = readers.read(PROMPT_RESPONSE_TIMEOUT).unwrap();
        assert!(status.success());
        assert_eq!(&*response, b"{\"private\":\"reply\"}\n");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the reader waited for a channel the helper had already answered"
        );
    }

    #[cfg(unix)]
    #[test]
    fn response_reader_setup_failure_stops_the_helper() {
        let (reader, _writer) = UnixStream::pair().unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let error = start_response_readers(&mut child, reader).err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert!(child.try_wait().unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn response_budget_starts_when_waiting_for_the_reply() {
        use std::io::Write as _;
        use std::time::Duration;

        let (private, mut helper) = UnixStream::pair().unwrap();
        let (stdout, _held_open) = UnixStream::pair().unwrap();
        let timeout = Duration::from_millis(50);
        let readers = read_response_channels(private, stdout).unwrap();
        std::thread::sleep(timeout * 2);
        helper.write_all(b"reply\n").unwrap();
        assert_eq!(&*readers.read(timeout).unwrap(), b"reply\n");
    }

    #[cfg(unix)]
    #[test]
    fn response_timeout_closes_both_readers() {
        use std::io::Read as _;
        use std::time::Duration;

        let (private, mut helper) = UnixStream::pair().unwrap();
        let (stdout, mut legacy_helper) = UnixStream::pair().unwrap();
        let readers = read_response_channels(private, stdout).unwrap();
        let error = readers.read(Duration::from_millis(10)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        for writer in [&mut helper, &mut legacy_helper] {
            writer
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            assert_eq!(writer.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn reply_reader_rejects_messages_over_the_size_bound() {
        let oversized = vec![b'a'; MAX_PROMPT_RESPONSE_BYTES + 1];
        let error = read_reply(std::io::Cursor::new(oversized)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn reply_reader_stops_at_the_first_newline() {
        let reply = read_reply(std::io::Cursor::new(b"first\nsecond\n")).unwrap();
        assert_eq!(&*reply, b"first\n");
    }
}
