//! Private response helpers for the prompt subprocess.
//!
//! Credential responses and captured QR images use the dedicated inherited
//! Unix socket when the caller requests it. The stdout fallback preserves
//! compatibility with older callers, but is allowed only when stdout is a
//! pipe and is never written to a terminal.

use anyhow::{Result, bail};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::fd::RawFd;

pub(crate) fn response_channel_available() -> bool {
    #[cfg(unix)]
    {
        is_connected_unix_stream(rosec_core::prompt::PROMPT_RESPONSE_FD)
    }
    #[cfg(not(unix))]
    {
        false
    }
}

pub(crate) fn private_transport_requested() -> bool {
    std::env::var_os(rosec_core::prompt::PROMPT_RESPONSE_ENV).is_some()
}

pub(crate) fn set_response_fd_cloexec() -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::RawFd;
        let fd: RawFd = rosec_core::prompt::PROMPT_RESPONSE_FD;
        if !is_connected_unix_stream(fd) {
            bail!("private prompt response channel is unavailable")
        }
        // SAFETY: fcntl operates on the validated inherited descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        bail!("private prompt response channel is unavailable")
    }
}

pub(crate) fn set_stdout_cloexec() -> Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: stdout is a valid inherited descriptor in the prompt child.
        let flags = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFD, flags | libc::FD_CLOEXEC) }
                < 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Serialize into a zeroizing buffer and use the selected response transport.
/// New callers select the private socket; older callers continue to receive
/// responses from the stdout pipe.
pub(crate) fn emit_secret_json<T: serde::Serialize>(value: &T) -> Result<()> {
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(256));
    serde_json::to_writer(&mut *buf, value)?;
    buf.push(b'\n');
    write_response_bytes(&buf)
}

pub(crate) fn write_response_bytes(bytes: &[u8]) -> Result<()> {
    if private_transport_requested() {
        #[cfg(unix)]
        {
            return write_response_bytes_to(rosec_core::prompt::PROMPT_RESPONSE_FD, bytes);
        }
        #[cfg(not(unix))]
        bail!("private prompt response channel is unavailable")
    }

    if !stdout_is_pipe() {
        bail!("prompt response requires a RoSec caller or a stdout pipe")
    }
    write_legacy_response_to(std::io::stdout().lock(), bytes)
}

/// Legacy callers read one reply from the prompt's stdout pipe. Require a FIFO
/// so a redirected regular file can never capture prompt responses.
#[cfg(unix)]
fn stdout_is_pipe() -> bool {
    // SAFETY: fstat writes into initialized local storage for the inherited
    // stdout descriptor, which the prompt process owns.
    unsafe {
        let mut stat: libc::stat = std::mem::zeroed();
        if libc::fstat(libc::STDOUT_FILENO, &mut stat) != 0 {
            return false;
        }
        stat.st_mode & libc::S_IFMT == libc::S_IFIFO
    }
}

#[cfg(not(unix))]
fn stdout_is_pipe() -> bool {
    false
}

fn write_legacy_response_to(mut writer: impl std::io::Write, bytes: &[u8]) -> Result<()> {
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}

#[cfg(unix)]
fn write_response_bytes_to(fd: RawFd, bytes: &[u8]) -> Result<()> {
    if !is_connected_unix_stream(fd) {
        bail!("private prompt response channel is unavailable")
    }

    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: the socket was validated above and the pointer/length refer
        // to the live input slice. MSG_NOSIGNAL prevents an absent reader from
        // turning a failed write into a process-wide SIGPIPE.
        let n = unsafe {
            libc::send(
                fd,
                bytes.as_ptr().add(written) as *const _,
                bytes.len() - written,
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if n == 0 {
            bail!("private prompt response channel closed")
        }
        written += n as usize;
    }
    Ok(())
}

#[cfg(unix)]
fn is_connected_unix_stream(fd: RawFd) -> bool {
    // SAFETY: getsockopt/getpeername write into initialized local storage.
    unsafe {
        let mut socket_type: libc::c_int = 0;
        let mut type_len = std::mem::size_of_val(&socket_type) as libc::socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            &mut socket_type as *mut _ as *mut _,
            &mut type_len,
        ) != 0
            || socket_type != libc::SOCK_STREAM
        {
            return false;
        }

        let mut peer: libc::sockaddr_storage = std::mem::zeroed();
        let mut peer_len = std::mem::size_of_val(&peer) as libc::socklen_t;
        libc::getpeername(fd, &mut peer as *mut _ as *mut _, &mut peer_len) == 0
            && peer.ss_family as libc::c_int == libc::AF_UNIX
    }
}

/// Emit the acknowledgement used by confirmation-only prompts, then exit.
pub(crate) fn emit_empty_and_exit() -> ! {
    match write_response_bytes(b"{}\n") {
        Ok(()) => std::process::exit(0),
        Err(_) => {
            eprintln!("private prompt response channel is unavailable");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixStream;

    #[test]
    fn private_json_response_uses_only_the_socket_channel() {
        let (mut reader, writer) = UnixStream::pair().unwrap();
        write_response_bytes_to(writer.as_raw_fd(), b"{\"field\":\"fixture\"}\n").unwrap();
        drop(writer);
        let mut response = String::new();
        reader.read_to_string(&mut response).unwrap();
        assert_eq!(response, "{\"field\":\"fixture\"}\n");
    }

    #[test]
    fn response_writer_rejects_non_socket_descriptors() {
        let file = std::fs::File::open("/dev/null").unwrap();
        assert!(!is_connected_unix_stream(file.as_raw_fd()));
    }

    #[test]
    fn legacy_callers_receive_responses_from_the_stdout_pipe() {
        let mut stdout = Vec::new();
        write_legacy_response_to(&mut stdout, b"{\"field\":\"fixture\"}\n").unwrap();
        assert_eq!(stdout, b"{\"field\":\"fixture\"}\n");
    }

    #[test]
    fn legacy_transport_rejects_a_regular_file_stdout() {
        const CHILD: &str = "ROSEC_PROMPT_LEGACY_FILE_TEST_CHILD";
        const MARKER: &str = "rosec-legacy-file-response";
        if std::env::var_os(CHILD).is_some() {
            write_response_bytes(MARKER.as_bytes()).unwrap();
            return;
        }

        let path = std::env::temp_dir().join(format!(
            "rosec-prompt-legacy-stdout-{}.log",
            std::process::id()
        ));
        let file = std::fs::File::create(&path).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "output::tests::legacy_transport_rejects_a_regular_file_stdout",
                "--nocapture",
            ])
            .env_remove(rosec_core::prompt::PROMPT_RESPONSE_ENV)
            .env(CHILD, "1")
            .stdout(std::process::Stdio::from(file))
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap();
        let written = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&written).contains(MARKER));
    }

    #[test]
    fn new_helper_supports_an_old_caller_stdout_pipe() {
        const CHILD: &str = "ROSEC_PROMPT_LEGACY_TRANSPORT_TEST_CHILD";
        const MARKER: &str = "rosec-legacy-response-fixture";
        if std::env::var_os(CHILD).is_some() {
            write_response_bytes(MARKER.as_bytes()).unwrap();
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "output::tests::new_helper_supports_an_old_caller_stdout_pipe",
                "--nocapture",
            ])
            .env_remove(rosec_core::prompt::PROMPT_RESPONSE_ENV)
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains(MARKER));
    }
}
