# Keep this first assertion independent of Secret Service activation and PAM.
import shlex


def alice(command):
    # su does not inherit the logged-in user's runtime directory.
    return "su - alice -c " + shlex.quote("export XDG_RUNTIME_DIR=/run/user/1000; " + command)


with subtest("Default login starts the agent without PAM or UHID"):
    desktop.wait_for_unit("multi-user.target")
    desktop.wait_until_succeeds("test -S /run/user/1000/rosec/agent.sock", timeout=90)
    desktop.succeed(alice("systemctl --user is-active rosecd.service"))
    desktop.fail("grep -F pam_rosec.so /etc/pam.d/login")
    desktop.fail("test -S /run/rosec/uhid.sock")
    agent = 'SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rosec/agent.sock" ssh-add -L'
    desktop.wait_until_succeeds(alice(
        'cd "$XDG_RUNTIME_DIR/rosec" && mountpoint -q ssh && mountpoint -q totp && test -d totp/by-name'
    ), timeout=30)


with subtest("Open a vault written by the nixpkgs release after switching to the flake"):
    # Use a transient service to keep the older package off the new system PATH.
    desktop.succeed(alice("systemctl --user stop rosecd.service"))
    desktop.succeed(alice("mkdir -p ~/.config/rosec ~/.local/share/rosec/providers"))
    desktop.succeed(alice("install -m600 /etc/rosec/local.toml ~/.config/rosec/config.toml"))
    desktop.succeed(alice(
        "systemd-run --user --unit=previous-rosecd --service-type=exec "
        "--setenv=SSH_ASKPASS=/etc/rosec/test-askpass /etc/rosec/previous-rosecd"
    ))
    desktop.wait_until_succeeds(alice(
        "test \"$(busctl --user --acquired list | awk '/^org.freedesktop.secrets / {print $2}')\" = "
        "\"$(systemctl --user show -p MainPID --value previous-rosecd.service)\""
    ), timeout=30)
    desktop.succeed(alice("printf upgrade-value | secret-tool store --label=Upgrade application upgrade"))
    desktop.succeed(alice("systemctl --user stop previous-rosecd.service"))
    desktop.succeed(alice("systemctl --user start rosecd.service"))
    desktop.succeed(alice("secret-tool lookup application upgrade | grep -Fx upgrade-value"))


with subtest("SSH agent and FUSE exports agree on the generated public key"):
    desktop.succeed(alice(
        "EDITOR=/etc/rosec/label-key VISUAL=/etc/rosec/label-key "
        "rosec item add --provider local --type=ssh-key --generate-ssh-key"
    ))
    desktop.wait_until_succeeds(alice(
        'cd "$XDG_RUNTIME_DIR/rosec" && mountpoint -q ssh && mountpoint -q totp && '
        'test -d totp/by-name && ' + agent + " | cut -d' ' -f2 | grep -Fxf - <(cut -d' ' -f2 ssh/keys/by-name/SmokeKey.pub)"
    ), timeout=60)


with subtest("Enroll a cached provider and reopen it offline using the login password"):
    desktop.succeed(alice("install -m600 /etc/rosec/cached.toml ~/.config/rosec/config.toml"))
    desktop.succeed(alice("systemctl --user restart rosecd"))
    drive = "timeout 120 python3 /etc/rosec/enrollment/cli_enrollment.py"
    desktop.succeed(alice(drive))
    # The fixture server has exited. Restart to discard the in-memory session.
    desktop.succeed(alice("systemctl --user restart rosecd"))
    desktop.fail(alice("rosec get --no-unlock 'name=Fixture login'"))
    desktop.succeed(alice(drive + " unlock"))
    desktop.succeed(alice("rosec get --no-unlock 'name=Fixture login' | grep -Fx fixture-secret"))
