"""Drive the installed enrollment CLI against the disposable Bitwarden endpoint."""
import base64
import errno
import hashlib
import json
import os
import pty
import sys
import termios
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs


fixture = json.loads(Path(__file__).with_name("bitwarden-enrollment.json").read_text())


email = b"sync@example.invalid"
master_password = b"fixture-password"
master_key = hashlib.pbkdf2_hmac("sha256", master_password, email, 1)
password_hash = base64.b64encode(hashlib.pbkdf2_hmac("sha256", master_key, master_password, 1))


class Bitwarden(BaseHTTPRequestHandler):
    def reply(self, data):
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/alive":
            self.reply("alive")
        elif self.path == "/api/sync":
            self.reply(fixture["sync"])
        else:
            self.send_error(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/identity/accounts/prelogin":
            self.reply({"kdf": 0, "kdfIterations": 1})
        elif self.path == "/identity/connect/token":
            fields = parse_qs(body)
            if (fields.get(b"grant_type") == [b"password"]
                    and fields.get(b"username") == [email]
                    and fields.get(b"password") == [password_hash]):
                self.server.password_grants += 1
                self.reply(fixture["login"])
            else:
                if fields.get(b"grant_type") == [b"password"]:
                    self.server.rejected_password_grants += 1
                self.send_error(401)
        else:
            self.send_error(404)


def answer(terminal, prompt, password):
    output = b""
    while prompt not in output:
        try:
            output += os.read(terminal, 4096)
            if prompt == b"Master Password" and b"Linux login password:" in output:
                raise RuntimeError("Unexpected Linux password prompt before provider sign-in")
        except OSError as error:
            if error.errno != errno.EIO:
                raise
            raise RuntimeError(f"CLI exited waiting for {prompt!r}: {output!r}") from error
    # read_hidden flushes queued input when it disables echo.
    while termios.tcgetattr(terminal)[3] & termios.ECHO:
        time.sleep(0.01)
    os.write(terminal, password + b"\n")


def run_interactive(args, prompts):
    pid, terminal = pty.fork()
    if pid == 0:
        os.execv("/opt/rosec/bin/rosec", ["rosec", *args])
    try:
        for prompt, password in prompts:
            answer(terminal, prompt, password)
        _, status = os.waitpid(pid, 0)
        if os.waitstatus_to_exitcode(status) != 0:
            raise RuntimeError(f"CLI failed with status {status}: {args!r}")
    finally:
        os.close(terminal)


guided = sys.argv[1:] in (["guided-skip"], ["guided-restore"])
if sys.argv[1:] == ["native-unlock"]:
    run_interactive(["unlock"], [(b"Local vault password", b"rotated-password")])
elif sys.argv[1:] and not guided:
    # The fake upstream is offline and the enrolled password differs from the
    # Bitwarden master password. Only a local key can unlock this fixture.
    run_interactive(sys.argv[1:], [(b"Linux login password", b"fixture-login")])
else:
    with HTTPServer(("127.0.0.1", 18743), Bitwarden) as server:
        server.password_grants = 0
        server.rejected_password_grants = 0
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            if guided:
                run_interactive(
                    ["unlock"],
                    # The only provider is suspended, so sign in before offering repair.
                    [(b"Master Password", master_password),
                     (b"Linux login password", b"" if sys.argv[1] == "guided-skip" else b"fixture-login")],
                )
                if (server.password_grants, server.rejected_password_grants) != (1, 0):
                    raise RuntimeError("Expected one provider sign-in using the scoped credential")
            else:
                run_interactive(
                    ["provider", "cached", "password", "add", "--login-password"],
                    [(b"Master Password", master_password), (b"Linux login password", b"fixture-login")],
                )
        finally:
            server.shutdown()
