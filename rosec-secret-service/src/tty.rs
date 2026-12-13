/// TTY-based credential collection utilities used by the daemon.
///
/// These functions run inside `rosecd` and operate on a file descriptor
/// received from the caller via D-Bus fd-passing (SCM_RIGHTS).  Because the
/// caller passes the TTY fd — not a password string — `dbus-monitor` sees only
/// `unixfd:N`, never any credential.
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use std::os::unix::io::RawFd;

use anyhow::{Result, anyhow};
use zeroize::Zeroizing;

/// Descriptor for a single prompt field, mirroring the wire format returned by
/// `GetAuthFields` / `GetRegistrationInfo`.
#[derive(Debug, Clone)]
pub struct TtyField {
    pub id: String,
    pub label: String,
    /// One of `"text"`, `"password"`, `"secret"`, or `"totp"`.
    pub kind: String,
    pub placeholder: String,
}

pub fn read_hidden(fd: RawFd, cancel_fd: Option<RawFd>) -> io::Result<Zeroizing<String>> {
    use std::os::fd::BorrowedFd;
    // SAFETY: the caller retains the terminal for the duration of the read.
    let file = std::fs::File::from(unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?);
    rosec_core::tty::read_hidden(&file, cancel_fd, "")
}

/// Collect a single field value from the terminal using the given `fd`.
///
/// For hidden fields (`password`/`secret`) echo is suppressed via
/// [`read_hidden`].  For visible fields (`text`) a simple line read is
/// performed.  All blocking I/O runs on a `spawn_blocking` thread so the
/// tokio executor is not stalled.
///
/// If `cancel_fd` is `Some`, it is passed to `read_hidden` so that closing
/// the write end of the associated pipe aborts the blocking read cleanly.
///
/// Returns `Zeroizing<String>` so the value is scrubbed on drop.
pub async fn prompt_field_on_fd(
    fd: RawFd,
    label: &str,
    placeholder: &str,
    kind: &str,
    cancel_fd: Option<RawFd>,
) -> Result<Zeroizing<String>> {
    let prompt_str = if placeholder.is_empty() {
        format!("{label}: ")
    } else {
        format!("{label} [{placeholder}]: ")
    };

    let kind = kind.to_string();
    let value = tokio::task::spawn_blocking(move || -> Result<Zeroizing<String>> {
        use std::os::unix::io::FromRawFd as _;

        // Borrow the fd as a File for writing the prompt; ManuallyDrop so we
        // don't close it (the caller still owns it).
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let file = std::mem::ManuallyDrop::new(file);
        let mut writer = &*file;

        match kind.as_str() {
            "password" | "secret" | "totp" => {
                // Display the prompt after disabling echo and flushing stale input.
                Ok(rosec_core::tty::read_hidden(&file, cancel_fd, &prompt_str)?)
            }
            _ => {
                writer.write_all(prompt_str.as_bytes())?;
                writer.flush()?;
                let mut line = String::new();
                io::BufReader::new(&*file).read_line(&mut line)?;
                Ok(Zeroizing::new(
                    line.trim_end_matches('\n')
                        .trim_end_matches('\r')
                        .to_string(),
                ))
            }
        }
    })
    .await
    .map_err(|e| anyhow!("prompt task panicked: {e}"))??;

    Ok(value)
}

/// Collect all `fields` from the terminal using `fd`, printing a blank line
/// before the first prompt.
///
/// If `cancel_fd` is `Some`, it is threaded into each `prompt_field_on_fd`
/// call so that cancellation can interrupt any blocking read in the sequence.
///
/// Returns a map of `field.id → Zeroizing<String>`.
pub async fn collect_tty_on_fd(
    fd: RawFd,
    fields: &[TtyField],
    cancel_fd: Option<RawFd>,
) -> Result<HashMap<String, Zeroizing<String>>> {
    // Print a blank line before the first prompt for visual spacing.
    let _ = tokio::task::spawn_blocking(move || {
        use std::os::unix::io::FromRawFd as _;
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let file = std::mem::ManuallyDrop::new(file);
        let mut w = &*file;
        let _ = w.write_all(b"\n");
        let _ = w.flush();
    })
    .await;

    let mut map = HashMap::new();
    for field in fields {
        let v = prompt_field_on_fd(fd, &field.label, &field.placeholder, &field.kind, cancel_fd)
            .await?;
        map.insert(field.id.clone(), v);
    }
    Ok(map)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Allocate a pty pair.  `read_hidden` drives `tcgetattr`/`tcsetattr` on the
    /// fd, which fail with ENOTTY on a pipe — only a real terminal will do.
    pub(crate) fn openpty_pair() -> (RawFd, RawFd) {
        let mut master: RawFd = -1;
        let mut slave: RawFd = -1;
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty failed: {}", io::Error::last_os_error());
        (master, slave)
    }

    #[test]
    fn read_hidden_reads_a_line_from_a_pty() {
        use std::io::Write as _;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (master, slave) = openpty_pair();

        // `read_hidden` installs its termios with TCSAFLUSH, which discards
        // anything already queued.  A single write racing that setup is silently
        // dropped and the read blocks forever, so keep offering the line until
        // one lands after the flush.
        let done = Arc::new(AtomicBool::new(false));
        let reader = {
            let done = Arc::clone(&done);
            std::thread::spawn(move || {
                let r = read_hidden(slave, None);
                done.store(true, Ordering::SeqCst);
                r
            })
        };

        let mut w = unsafe { <std::fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(master) };
        while !done.load(Ordering::SeqCst) {
            let _ = writeln!(w, "hunter2");
            let _ = w.flush();
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let got = reader.join().expect("reader thread").expect("read_hidden");
        assert_eq!(&*got, "hunter2");
    }

    /// Closing the cancel pipe's write end must unblock the read rather than
    /// leaving the thread parked on the tty forever.
    #[test]
    fn read_hidden_is_cancellable() {
        let (_master, slave) = openpty_pair();

        let mut fds = [0 as RawFd; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe failed");
        let (cancel_r, cancel_w) = (fds[0], fds[1]);

        let reader = std::thread::spawn(move || read_hidden(slave, Some(cancel_r)));

        // Hang up the cancel pipe — poll() sees POLLHUP and bails out.
        unsafe { libc::close(cancel_w) };

        let err = reader
            .join()
            .expect("reader thread")
            .expect_err("should be cancelled, not read");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    }
}
