# Adapted from nixpkgs' nixos/tests/rosec.nix. Keep normal login startup
# enabled and restrict the password helper to initial vault creation.
import re
import shlex


def as_alice(command):
    return "su - alice -c " + shlex.quote(command)


def tty_login():
    machine.wait_until_tty_matches("1", "login: ")
    machine.send_chars("alice\n")
    machine.wait_until_tty_matches("1", "Password: ")
    machine.send_chars(login_password + "\n")
    machine.wait_until_succeeds("pgrep -u alice bash")
    machine.wait_until_succeeds(as_alice("systemctl --user is-active rosecd"), timeout=90)


with subtest("D-Bus activation starts rosecd and registers portal"):
    tty_login()
    machine.succeed(as_alice("mkdir -p ~/.config/rosec ~/.local/share/rosec/providers"))
    machine.succeed(as_alice("install -m600 /etc/rosec/local.toml ~/.config/rosec/config.toml"))
    machine.succeed(as_alice("systemctl --user stop rosecd"))
    machine.succeed(as_alice("systemctl --user import-environment SSH_ASKPASS SSH_ASKPASS_REQUIRE"))
    machine.succeed(as_alice("printf pam-secret | secret-tool store --label=PamTest application rosec-pam-test"))
    machine.succeed(as_alice("busctl --user --acquired list | grep -F org.freedesktop.impl.portal.desktop.rosec"))


with subtest("PAM auto-unlocks a locked vault on a fresh login without askpass"):
    read_secret = as_alice("rosec get --no-unlock name=PamTest")
    assert machine.succeed(read_secret).strip() == "pam-secret"
    machine.succeed(as_alice("rosec lock"))
    machine.fail(read_secret)
    machine.succeed("unlink /etc/rosec/test-askpass")
    machine.send_chars("exit\n")
    machine.wait_until_succeeds(f"test ! -d /run/user/{login_uid}", timeout=60)
    machine.wait_until_fails("pgrep -u alice -x rosecd", timeout=60)
    tty_login()
    machine.wait_until_succeeds(read_secret + " | grep -Fx pam-secret", timeout=60)
