//! Read hidden fields and restore the terminal after a prompt.
use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use zeroize::Zeroizing;
/// Keep a descriptor and saved terminal settings in the supervising process.
/// A helper killed while reading a password cannot run its own destructor.
pub struct PromptTerminal {
    file: File,
    original: libc::termios,
    restore_input_mode: bool,
}

impl PromptTerminal {
    pub fn new(file: File) -> io::Result<Self> {
        let mut original = std::mem::MaybeUninit::uninit();
        // SAFETY: tcgetattr initializes the output when successful.
        if unsafe { libc::tcgetattr(file.as_raw_fd(), original.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            file,
            restore_input_mode: false,
            original: unsafe { original.assume_init() },
        })
    }

    pub fn file(&self) -> &File {
        &self.file
    }
}

impl Drop for PromptTerminal {
    fn drop(&mut self) {
        // Restore only the two flags hidden input changes. Flush pending input
        // when interrupted so a partial password cannot reach the next reader.
        let mut current = std::mem::MaybeUninit::uninit();
        let fd = self.file.as_raw_fd();
        // SAFETY: self owns fd, and tcgetattr initializes current on success.
        unsafe {
            if self.restore_input_mode {
                libc::tcsetattr(fd, libc::TCSAFLUSH, &self.original);
                return;
            }
            if libc::tcgetattr(fd, current.as_mut_ptr()) != 0 {
                return;
            }
            let mut current = current.assume_init();
            let echo = libc::ECHO | libc::ECHONL;
            if (current.c_lflag ^ self.original.c_lflag) & echo != 0 {
                current.c_lflag = (current.c_lflag & !echo) | (self.original.c_lflag & echo);
                libc::tcsetattr(fd, libc::TCSAFLUSH, &current);
            }
        }
    }
}

/// Open the caller's controlling terminal independently of stdin and stdout.
pub fn open_controlling_terminal() -> io::Result<File> {
    File::options().read(true).write(true).open("/dev/tty")
}

/// Collect a secret in a foreground CLI. Deliver keyboard SIGINT after echo
/// has been restored, even when the process uses the default signal action.
pub fn read_hidden_interactive(file: &File, prompt: &str) -> io::Result<Zeroizing<String>> {
    let result = read_hidden_with(file, None, prompt, true);
    if result
        .as_ref()
        .is_err_and(|e| e.kind() == io::ErrorKind::Interrupted)
    {
        // SAFETY: raise delivers SIGINT using the caller's existing disposition.
        unsafe {
            libc::raise(libc::SIGINT);
        }
    }
    result
}

/// Read one line from `fd` with terminal echo disabled.
///
/// Flushes any stale input (via `TCSAFLUSH`), saves and restores `termios` via
/// `PromptTerminal` (so the terminal is left clean even on panic / early `?`).
/// The returned string has the trailing newline stripped. The buffer is
/// `Zeroizing<Vec<u8>>` so the raw bytes are scrubbed on drop.
///
/// If `cancel_fd` is `Some(cfd)`, a `poll()` call races `fd` against `cfd`
/// before the blocking `read`.  If `cfd` becomes readable (or gets a hangup /
/// error) first the function returns `Err(ErrorKind::Interrupted)` so the
/// caller can clean up without blocking.  Closing the write end of a pipe
/// passed as `cancel_fd` is the intended cancellation mechanism.
pub fn read_hidden(
    file: &File,
    cancel_fd: Option<RawFd>,
    prompt: &str,
) -> io::Result<Zeroizing<String>> {
    read_hidden_with(file, cancel_fd, prompt, false)
}

fn read_hidden_with(
    mut file: &File,
    cancel_fd: Option<RawFd>,
    prompt: &str,
    foreground: bool,
) -> io::Result<Zeroizing<String>> {
    let mut guard = PromptTerminal::new(file.try_clone()?)?;
    let fd = file.as_raw_fd();
    let mut noecho = guard.original;
    // Disable echo and the newline-echo-when-echo-off flag.
    noecho.c_lflag &= !(libc::ECHO as libc::tcflag_t);
    noecho.c_lflag &= !(libc::ECHONL as libc::tcflag_t);

    if foreground {
        // Read terminal editing keys ourselves so Ctrl-C cannot terminate a
        // standalone CLI until the terminal has been restored.
        noecho.c_lflag &= !(libc::ICANON | libc::ISIG);
        noecho.c_cc[libc::VMIN] = 1;
        noecho.c_cc[libc::VTIME] = 0;
    }
    // TCSAFLUSH: apply new settings AND discard any unread input in the
    // kernel tty buffer (e.g. stale keypresses from between prompts).
    unsafe {
        if libc::tcsetattr(fd, libc::TCSAFLUSH, &noecho) != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    guard.restore_input_mode = foreground;

    // Display the prompt only after input is hidden.
    file.write_all(prompt.as_bytes())?;
    // If a cancel fd was provided, poll both fds before committing to a
    // blocking read.  If the cancel pipe becomes readable (or hangs up) first
    // we return Interrupted so the thread exits without reading from the tty.
    if let Some(cfd) = cancel_fd {
        let mut fds: [libc::pollfd; 2] = [
            libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: cfd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // -1 timeout = block until at least one fd is ready.
            let ret = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if ret < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue; // EINTR — retry
                }
                return Err(e);
            }
            // Cancel pipe ready → interrupted.
            if fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "tty read cancelled",
                ));
            }
            if fds[0].revents & libc::POLLIN != 0 {
                break; // tty is ready — fall through to blocking read
            }
        }
    }

    // Read one line into a Zeroizing buffer so the raw bytes are scrubbed on
    // drop regardless of what happens next.
    let mut buf = Zeroizing::new(Vec::<u8>::new());
    let result = if foreground {
        read_keyboard(file, &mut buf)
    } else {
        io::BufReader::new(file).read_until(b'\n', &mut buf)
    };

    // The guard restores termios on drop (runs when this function returns),
    // but we also restore explicitly here so the newline write below sees
    // the original settings.
    if result.is_ok() {
        // A completed read must preserve queued input for the next field.
        // SAFETY: guard holds the saved settings for this open terminal.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &guard.original) } != 0 {
            return Err(io::Error::last_os_error());
        }
        guard.restore_input_mode = false;
    }
    drop(guard);

    // Print a newline since ECHO is off (the user's Enter was not echoed).
    let _ = unsafe { libc::write(fd, b"\n".as_ptr().cast(), 1) };

    if result? == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }

    // Strip trailing CR/LF and convert to a Zeroizing<String>.  The Vec is
    // zeroized on drop; the String is wrapped in Zeroizing immediately.
    while buf.last() == Some(&b'\n') || buf.last() == Some(&b'\r') {
        buf.pop();
    }
    let s = std::str::from_utf8(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        .to_string();
    Ok(Zeroizing::new(s))
}

/// Read editing keys without echo. Keep the bytes in the caller's zeroizing
/// buffer and erase complete UTF-8 characters on Backspace.
fn read_keyboard(mut file: &File, buf: &mut Vec<u8>) -> io::Result<usize> {
    let mut byte = Zeroizing::new([0u8; 1]);
    enum Escape {
        None,
        Prefix,
        Sequence,
    }
    let mut escape = Escape::None;
    loop {
        match file.read(&mut byte[..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            other => {
                other?;
            }
        }
        // Arrow and function keys emit a CSI or SS3 sequence.
        match escape {
            Escape::Prefix => {
                escape = if matches!(byte[0], b'[' | b'O') {
                    Escape::Sequence
                } else {
                    Escape::None
                };
                continue;
            }
            Escape::Sequence => {
                if (0x40..=0x7e).contains(&byte[0]) {
                    escape = Escape::None;
                }
                continue;
            }
            Escape::None => {}
        }
        match byte[0] {
            b'\n' | b'\r' => {
                buf.push(b'\n');
                return Ok(buf.len());
            }
            3 => return Err(io::Error::from(io::ErrorKind::Interrupted)),
            4 if buf.is_empty() => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
            4 => continue,
            8 | 127 => while buf.pop().is_some_and(|b| b & 0xc0 == 0x80) {},
            21 => buf.clear(),
            23 => {
                while buf.last() == Some(&b' ') {
                    buf.pop();
                }
                while buf.last().is_some_and(|b| *b != b' ') {
                    buf.pop();
                }
            }
            27 => escape = Escape::Prefix,
            b if !b.is_ascii_control() => buf.push(b),
            _ => {}
        }
    }
}
