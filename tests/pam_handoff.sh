#!/usr/bin/env bash
# Run as root (or namespace root with a second mapped UID). Arguments are
# the host binary directory, repository root, verifier prefix, staged provider
# directory, and the install directory recorded in the host’s provider manifest.
set -euo pipefail
if [[ ${1:-} != --inside ]]; then
    binaries=$(realpath "${1:?directory containing rosecd, rosec and rosec-pam-unlock}")
    repo=$(realpath "${2:-.}")
    # Supply our verifier at its installed path without writing into the host /usr.
    libdir=$(mktemp -d)
    trap 'rm -rf -- "$libdir"' EXIT
    mkdir "$libdir/.system" "$libdir/rosec"
    chmod 755 "$libdir"
    libraries=()
    for path in /usr/lib/*; do
        [[ ${path##*/} == rosec ]] || libraries+=(".system/${path##*/}")
    done
    ln -st "$libdir" -- "${libraries[@]}"
    bundles=$(realpath "${4:?staged providers used to build the host}")
    provider_dir=${5:?provider install directory recorded in the host manifest}
    # Expose read-only system tools and test inputs. The fixture gets its own
    # root, passwd database, /run, PAM configuration, buses and process tree.
    bwrap --die-with-parent --unshare-pid --unshare-net --unshare-ipc \
        --cap-add ALL --ro-bind /usr /usr --symlink usr/lib /lib \
        --symlink usr/lib64 /lib64 --symlink usr/bin /bin --symlink usr/sbin /sbin \
        --ro-bind "$libdir" /usr/lib --ro-bind /usr/lib /usr/lib/.system --tmpfs /usr/lib/rosec \
        --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --dir /etc --dir /opt \
        --ro-bind-try /etc/alternatives /etc/alternatives \
        --ro-bind "$repo/contrib/pam" /src/pam \
        --ro-bind "$repo/tests/support" /src/support \
        --ro-bind "$bundles" /src/providers \
        --ro-bind "$repo/tests/pam_handoff.sh" /src/test.sh \
        --ro-bind "$binaries/rosecd" /build/rosecd --ro-bind "$binaries/rosec" /build/rosec \
        --ro-bind "$binaries/rosec-prompt" /build/rosec-prompt \
        --ro-bind "$binaries/rosec-pam-unlock" /build/rosec-pam-unlock \
        --chdir /tmp bash /src/test.sh --inside "${3:-/usr}" "$provider_dir"
    exit
fi

# The --inside phase may only write to the disposable root above.
[[ $EUID == 0 && -f /src/test.sh && -f /build/rosecd && ! -e /etc/passwd ]]
printf 'root:x:0:0::/root:/bin/sh\npamtest:x:1000:1000::/home/pamtest:/bin/sh\n' > /etc/passwd
printf 'root:x:0:\npamtest:x:1000:\n' > /etc/group
printf 'passwd: files\ngroup: files\n' > /etc/nsswitch.conf
dbus-uuidgen --ensure=/etc/machine-id
install -d /etc/pam.d /run/dbus /opt/rosec/{bin,lib/rosec}
install -d -m700 -o1000 -g1000 /run/user/1000 /home/pamtest
cp -r /src/pam /tmp/pam
make -C /tmp/pam PREFIX=/opt/rosec CLI_BINDIR=/opt/rosec/bin CLI_BUILD_DIR=/build \
    CLI_BUNDLE_DIR=/src/providers CLI_PROVIDER_DIR="$3" \
    CLI_STATE_DIR=/opt/rosec/var/lib/source-install install-cli
helper=/opt/rosec/bin/rosec-pam-unlock
make -B -C /tmp/pam ROSEC_PAM_UNLOCK_PATH="$helper" pam_rosec.so pam_mock_auth.so rosec-verify-login
make -C /tmp/pam PREFIX="$2" install-enrollment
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
[service]
pam_allowed_providers = ["native-vault", "local", "enrolled"]
[[provider]]
id = "pam-test"
kind = "local"
path = "/home/pamtest/test.vault"
TOML
setpriv --reuid=1000 --regid=1000 --clear-groups /opt/rosec/bin/rosecd --config /tmp/rosec.toml --socket "$XDG_RUNTIME_DIR/bus" > /tmp/rosecd.log 2>&1 &
daemon=$!
trap 'if (( $? )); then cat /tmp/rosecd.log >&2; fi' EXIT
provider_status() {
    as_user busctl --auto-start=no --address="$DBUS_SESSION_BUS_ADDRESS" --json=short call \
        org.freedesktop.secrets /org/rosec/Daemon org.rosec.Daemon ProviderList |
        jq -er --arg id "${1:-pam-test}" '.data[0][] | select(.[0] == $id) | {locked: .[3], cached: .[4]}'
}
wait_locked() {
    local deadline=$((SECONDS + ${3:-20}))
    while (( SECONDS < deadline )); do
        if ! kill -0 "$daemon" 2>/dev/null; then
            echo "Daemon exited while waiting for provider ${2:-pam-test}" >&2
            return 1
        fi
        if [[ $(provider_status "${2:-pam-test}" 2>/dev/null | jq -r .locked) == "$1" ]]; then return 0; fi
        sleep 0.1
    done
    echo "Timed out waiting for provider locked=$1" >&2
    return 1
}
# Startup discovers the installed WASM even for a local-only configuration.
wait_locked true pam-test 120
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

# The PAM module must work before the system bus is running.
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

# Standalone user helpers have no privileged PAM parent. Activate
# the installed service and verify the password changed by PAM.
as_user /opt/rosec/bin/rosec lock
wait_locked true
dbus-daemon --config-file=/tmp/system.conf --fork
if printf 'fixture-password\n' | as_user "$helper"; then
    echo 'Unexpected unlock with the old password' >&2
    exit 1
fi
wait_locked true
printf 'rotated-password\n' | as_user "$helper"
wait_locked false
echo 'PASS: standalone user helper unlocked via the system verifier'

# Verify plain CLI unlock of a native vault as the ordinary user.
as_user /opt/rosec/bin/rosec lock
wait_locked true
install -m644 /src/support/{cli_enrollment.py,bitwarden-enrollment.json} /tmp/
as_user timeout 45 python3 /tmp/cli_enrollment.py native-unlock
wait_locked false
echo 'PASS: ordinary user unlocked a native vault through the source-installed CLI'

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

# Use a fresh daemon with only the cached provider.
kill "$daemon"
wait "$daemon" || true
ip link set lo up
cat > /tmp/cached.toml <<'TOML'
[service]
ssh_fuse = false
totp_fuse = false
fido2 = false

[[provider]]
id = "cached"
kind = "bitwarden-pm"
offline_cache = true
allowed_hosts = ["127.0.0.1", "http://127.0.0.1:18743"]
[provider.options]
email = "sync@example.invalid"
base_url = "http://127.0.0.1:18743"
device_id = "00000000-0000-0000-0000-000000000001"
TOML
start_cached() {
    # Exercise discovery and offline unlock with less address space than Wasmtime's default reservation.
    prlimit --as=4294967296:4294967296 -- setpriv --reuid=1000 --regid=1000 --groups=1001 /opt/rosec/bin/rosecd \
        --config /tmp/cached.toml --socket "$XDG_RUNTIME_DIR/bus" >> /tmp/rosecd.log 2>&1 &
    daemon=$!
    # A cold WASM compile on a hosted runner can outlast ordinary state transitions.
    wait_locked true cached 120
}
start_cached
as_user timeout 90 python3 /tmp/cli_enrollment.py

# The upstream fixture has exited. Discard the online session and unlock from disk.
kill "$daemon"
wait "$daemon" || true
start_cached
pam_transaction 25 login wrong-password
wait_locked true cached
read_cached_secret() { as_user /opt/rosec/bin/rosec get --no-unlock 'name=Fixture login'; }
if read_cached_secret >/dev/null 2>&1; then
    echo 'Fixture secret was readable while the provider was locked' >&2
    exit 1
fi
pam_transaction 0 login fixture-login
wait_locked false cached
provider_status cached | jq -e '.cached' >/dev/null
[[ $(read_cached_secret) == fixture-secret ]]
echo 'PASS: CLI-enrolled Linux password unlocked the persisted cache and recovered the fixture secret offline'

# The same enrolled Linux password works from a terminal while upstream is down.
for mode in default local-only; do
    as_user /opt/rosec/bin/rosec lock
    wait_locked true cached
    args=(unlock)
    if [[ $mode == local-only ]]; then args+=(--local-only); fi
    as_user timeout 45 python3 /tmp/cli_enrollment.py "${args[@]}"
    wait_locked false cached
    provider_status cached | jq -e '.cached' >/dev/null
    [[ $(read_cached_secret) == fixture-secret ]]
done
echo 'PASS: interactive and local-only unlock reopened the enrolled cache offline'

# Recreate the marker left by an interrupted legacy session check in this
# disposable installation. A scoped online sign-in must allow either choice.
mapfile -t slots < <(find /home/pamtest -type f -name '*.login-slots')
[[ ${#slots[@]} == 1 ]]
as_user touch "${slots[0]}.pending"
for choice in guided-skip guided-restore; do
    as_user /opt/rosec/bin/rosec lock
    wait_locked true cached
    pam_transaction 25 login fixture-login
    wait_locked true cached
    as_user timeout 90 python3 /tmp/cli_enrollment.py "$choice"
    wait_locked false cached
    [[ $(read_cached_secret) == fixture-secret ]]
done
as_user /opt/rosec/bin/rosec lock
wait_locked true cached
pam_transaction 0 login fixture-login
wait_locked false cached
echo 'PASS: suspended login recovered through one scoped online sign-in, explicit consent and PAM'
