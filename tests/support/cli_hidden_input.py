"""Drive a foreground CLI on a real controlling terminal with stdin disconnected."""
import fcntl
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time


def exchange(argv, steps, expected):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    env = dict(os.environ, ROSEC_TEST_TOTP_INPUT="1")
    for key in ("DISPLAY", "WAYLAND_DISPLAY"):
        env.pop(key, None)

    def acquire_terminal():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    try:
        with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env, preexec_fn=acquire_terminal,
                              pass_fds=(slave,)) as child:
            try:
                for label, answer in steps:
                    seen = b""
                    deadline = time.monotonic() + 10
                    while label not in seen:
                        ready, _, _ = select.select([master], [], [], max(0, deadline-time.monotonic()))
                        assert ready, (label, seen)
                        seen += os.read(master, 4096)
                    assert not termios.tcgetattr(slave)[3] & termios.ECHO
                    os.write(master, answer)
                stdout, stderr = child.communicate(timeout=60)
                assert child.returncode == expected, (child.returncode, stdout, stderr)
                assert termios.tcgetattr(slave) == original
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)


mode, binary = sys.argv[1:]
if mode == "totp":
    exchange([binary, "--exact", "totp::tests::collect_hidden_seed"],
             [(b"otpauth:// URI:", b"discard\x15fixturX\x7f\x1b[De\n")], 0)
else:
    with tempfile.TemporaryDirectory() as temp:
        def keygen(name, first, confirm, expected):
            directory = Path(temp) / name
            steps = [(b"empty for none):", first)]
            if confirm is not None:
                steps.append((b"Confirm password:", confirm))
            exchange([binary, "keygen", "--output-dir", str(directory)], steps, expected)
            assert bool(list(directory.glob("*.key"))) == (expected == 0)

        keygen("empty", b"\n", None, 0)
        keygen("match", b"fixture\n", b"fixture\n", 0)
        keygen("mismatch", b"fixture\n", b"different\n", 1)
        keygen("cancel", b"partial\x03", None, -signal.SIGINT)
        keygen("eof", b"\x04", None, 1)
