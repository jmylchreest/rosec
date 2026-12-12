"""Exercise the real helper through separate request, response, and terminal channels."""
import json
import os
import pty
import select
import subprocess
import sys
import termios
import time


def exchange(request, steps, expected):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    try:
        with subprocess.Popen(
            [sys.argv[1], "--tty", "--tty-on-stderr"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=slave,
            start_new_session=True, env={"DISPLAY": ":unused"},
        ) as child:
            try:
                child.stdin.write(json.dumps(request).encode())
                child.stdin.close()
                for marker, answer, hidden in steps:
                    seen = b""
                    deadline = time.monotonic() + 5
                    while marker not in seen:
                        ready, _, _ = select.select([master], [], [], max(0, deadline-time.monotonic()))
                        assert ready, (marker, seen)
                        seen += os.read(master, 4096)
                    if hidden:
                        while termios.tcgetattr(slave)[3] & termios.ECHO:
                            assert time.monotonic() < deadline, "echo still enabled"
                            time.sleep(0.005)
                    os.write(master, answer + b"\n")
                status = child.wait(timeout=5)
                reply = child.stdout.read()
                if expected is None:
                    assert status == 1 and not reply
                else:
                    assert status == 0 and json.loads(reply) == expected, (status, reply)
                assert termios.tcgetattr(slave) == original
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)


exchange({"confirm_mode": True}, [(b"[y/N]", b"yes", False)], {})
exchange({"confirm_mode": True}, [(b"[y/N]", b"n", False)], None)
exchange({"select": {"options": [{"id": "one", "primary": "Alice"}]}},
         [(b"Select [", b"1", False)], {"selected": "one"})
exchange({"fields": [{"id": "name", "kind": "text"}, {"id": "key", "kind": "password"}]},
         [(b"name:", b"Alice", False), (b"key:", b"fixture", True)],
         {"name": "Alice", "key": "fixture"})

exchange({"notice_mode": True, "title": "Vault unlocked"}, [], {})
exchange({"allow_skip": True, "cancel_label": "Skip Bitwarden",
          "fields": [{"id": "key", "kind": "password"}]},
         [(b"key:", b"", True)], None)
