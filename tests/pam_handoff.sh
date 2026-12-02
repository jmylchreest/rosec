#!/usr/bin/env bash
# Run as root (or namespace root with a second mapped UID). Arguments are
# a directory containing the built Rust binaries and the repository root.
set -euo pipefail
if [[ ${1:-} != --inside ]]; then
    binaries=$(realpath "${1:?directory containing rosecd, rosec and rosec-pam-unlock}")
    repo=$(realpath "${2:-.}")
    # Expose read-only system tools and test inputs. The fixture gets its own
    # root, passwd database, /run, PAM configuration, buses and process tree.
    exec bwrap --die-with-parent --unshare-pid --unshare-net --unshare-ipc \
        --cap-add ALL --ro-bind /usr /usr --symlink usr/lib /lib \
        --symlink usr/lib64 /lib64 --symlink usr/bin /bin --symlink usr/sbin /sbin \
        --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --dir /etc --dir /opt \
        --ro-bind-try /etc/alternatives /etc/alternatives \
        --ro-bind "$repo/contrib/pam" /src/pam \
        --ro-bind "$repo/tests/pam_handoff.sh" /src/test.sh \
        --ro-bind "$binaries/rosecd" /build/rosecd --ro-bind "$binaries/rosec" /build/rosec \
        --ro-bind "$binaries/rosec-pam-unlock" /build/rosec-pam-unlock \
        --chdir /tmp bash /src/test.sh --inside
fi

# The --inside phase may only write to the disposable root above.
[[ $EUID == 0 && -f /src/test.sh && -f /build/rosecd && ! -e /etc/passwd ]]
printf 'root:x:0:0::/root:/bin/sh\npamtest:x:1000:1000::/home/pamtest:/bin/sh\n' > /etc/passwd
printf 'root:x:0:\npamtest:x:1000:\n' > /etc/group
printf 'passwd: files\ngroup: files\n' > /etc/nsswitch.conf
dbus-uuidgen --ensure=/etc/machine-id
install -d /etc/pam.d /run/dbus /opt/rosec/{bin,lib/rosec}
install -d -m700 -o1000 -g1000 /run/user/1000 /home/pamtest
install -m755 /build/rosecd /build/rosec /opt/rosec/bin/
helper=/opt/rosec/lib/rosec/rosec-pam-unlock
install -m755 /build/rosec-pam-unlock "$helper"
cp -r /src/pam /tmp/pam
make -B -C /tmp/pam ROSEC_PAM_UNLOCK_PATH="$helper" pam_rosec.so pam_mock_auth.so rosec-verify-login
cat > /etc/pam.d/rosec-test <<'PAM'
auth required /tmp/pam/pam_mock_auth.so
auth required /tmp/pam/pam_rosec.so
session required /tmp/pam/pam_rosec.so
password required /tmp/pam/pam_mock_auth.so
password required /tmp/pam/pam_rosec.so
PAM

# The private root bus activates the packaged D-Bus service and applies its
# real policy. The only other allowed calls go to the bus itself.
cat > /tmp/system.conf <<'DBUS'
<busconfig>
  <type>session</type>
  <listen>unix:path=/run/dbus/system_bus_socket</listen>
  <auth>EXTERNAL</auth>
  <servicedir>/opt/rosec/share/dbus-1/system-services</servicedir>
  <policy context="default">
    <allow user="*"/>
    <allow send_destination="org.freedesktop.DBus"/>
    <allow send_requested_reply="true"/>
    <allow receive_sender="*"/>
  </policy>
  <include>/opt/rosec/share/dbus-1/system.d/org.rosec.PamIdentity1.conf</include>
</busconfig>
DBUS
export XDG_RUNTIME_DIR=/run/user/1000
export XDG_CONFIG_HOME=/home/pamtest/config XDG_DATA_HOME=/home/pamtest/data
export XDG_STATE_HOME=/home/pamtest/state XDG_CACHE_HOME=/home/pamtest/cache
export DBUS_SESSION_BUS_ADDRESS=unix:path=$XDG_RUNTIME_DIR/bus
as_user() { setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
# Exercise the enrollment verifier against this namespace's password database.
install -m644 /src/pam/rosec-enroll /etc/pam.d/rosec-enroll
hash=$(printf '%s' fixture-login | openssl passwd -6 -stdin)
printf 'pamtest:%s:19000:0:99999:7:::\n' "$hash" > /etc/shadow
# Bubblewrap disables set-ID on /usr. Give only these verifier calls the
# group access that unix_chkpwd normally gains when it starts.
chgrp 1001 /etc/shadow
chmod 640 /etc/shadow
verify_login() { setpriv --reuid=1000 --regid=1000 --groups=1001 /tmp/pam/rosec-verify-login; }
printf '%s' fixture-login | verify_login
if printf '%s' wrong-password | verify_login; then
    echo 'Enrollment verifier accepted an incorrect password' >&2
    exit 1
fi
cat > /tmp/rosec.toml <<'TOML'
[[provider]]
id = "pam-test"
kind = "local"
path = "/home/pamtest/test.vault"
TOML
setpriv --reuid=1000 --regid=1000 --clear-groups /opt/rosec/bin/rosecd --config /tmp/rosec.toml --socket "$XDG_RUNTIME_DIR/bus" > /tmp/rosecd.log 2>&1 &
daemon=$!
trap 'if (( $? )); then cat /tmp/rosecd.log >&2; fi' EXIT
locked() {
    as_user busctl --auto-start=no --address="$DBUS_SESSION_BUS_ADDRESS" --json=short call \
        org.freedesktop.secrets /org/rosec/Daemon org.rosec.Daemon ProviderList |
        jq -er '.data[0][] | select(.[0] == "pam-test") | .[3] | tostring'
}
wait_locked() {
    for ((i=0; i<150; i++)); do
        if [[ $(locked 2>/dev/null) == "$1" ]]; then return 0; fi
        sleep 0.1
    done
    echo "Timed out waiting for provider locked=$1" >&2
    return 1
}
wait_locked true
[[ $(stat -c %u "/proc/$daemon") == 1000 ]]
if as_user stat -L "/proc/$daemon/exe" >/dev/null 2>&1; then
    echo 'The fixture requires a non-dumpable daemon' >&2
    exit 1
fi

# Join the detached helper as a Linux child subreaper. PAM intentionally
# returns success even on a verifier failure, so assert helper exit codes
# as well as the vault state. The private worker exits on channel close.
pam_transaction() {
    timeout 45 python3 - "$@" <<'PYTHON'
import ctypes
import os
import subprocess
import sys

expected, operation, *tokens = sys.argv[1:]
if ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
    raise OSError(ctypes.get_errno(), "set child subreaper")
steps = ["authenticate", "open_session"] if operation == "login" else ["chauthtok"]
subprocess.run(["pamtester", "rosec-test", "pamtest", *steps], input="\n".join(tokens) + "\n", text=True, check=True)
codes = []
while True:
    try:
        _, status = os.wait()
    except ChildProcessError:
        break
    codes.append(os.waitstatus_to_exitcode(status))
assert sorted(codes) == sorted([0, int(expected)] * len(steps)), (operation, codes, expected)
PYTHON
}

# The PAM module must work before the system bus or verifier is installed.
[[ ! -S /run/dbus/system_bus_socket ]]
pam_transaction 0 login fixture-password
wait_locked false
as_user /opt/rosec/bin/rosec lock
wait_locked true
pam_transaction 25 login different-password
wait_locked true
pam_transaction 0 login fixture-password
wait_locked false
pam_transaction 0 rotate fixture-password rotated-password
echo 'PASS: PAM session and password change as the vault owner without a system bus'

# Standalone user helpers have no privileged PAM parent. Install and
# activate the optional service and verify the password changed by PAM.
as_user /opt/rosec/bin/rosec lock
wait_locked true
make -C /tmp/pam PREFIX=/opt/rosec ROSEC_PAM_UNLOCK_PATH="$helper" install-identity
dbus-daemon --config-file=/tmp/system.conf --fork
if printf 'fixture-password\n' | as_user "$helper"; then
    echo 'Unexpected unlock with the old password' >&2
    exit 1
fi
wait_locked true
printf 'rotated-password\n' | as_user "$helper"
wait_locked false
echo 'PASS: standalone user helper unlocked via the system verifier'

# Eight overlapping standalone invocations exercise activation and retries.
as_user /opt/rosec/bin/rosec lock
wait_locked true
jobs=()
for i in {1..8}; do
    (printf 'rotated-password\n' | as_user "$helper") &
    jobs+=("$!")
done
for child in "${jobs[@]}"; do wait "$child"; done
wait_locked false
for i in {1..20}; do
    owner=$(busctl --address=unix:path=/run/dbus/system_bus_socket call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s org.rosec.PamIdentity1)
    [[ "$owner" == 'b true' ]] || break
    sleep .05
done
[[ "$owner" == 'b false' ]]
echo 'PASS: eight overlapping helper requests completed and the verifier shut down promptly'

# Model a daemon still running an old inode after a package upgrade.
# Keeping the correct password here makes accidental acceptance observable.
as_user /opt/rosec/bin/rosec lock
wait_locked true
mv /opt/rosec/bin/rosecd /opt/rosec/bin/rosecd.old
install -m755 /build/rosecd /opt/rosec/bin/rosecd
pam_transaction 25 login rotated-password
wait_locked true
result=0
printf 'rotated-password\n' | as_user "$helper" || result=$?
[[ $result == 25 ]]
wait_locked true
echo 'PASS: changed installed executable leaves the vault locked'
