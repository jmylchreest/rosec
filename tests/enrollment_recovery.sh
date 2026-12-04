#!/usr/bin/env bash
# Run from the repository root after building rosecd and the Bitwarden PM WASM guest.
set -euo pipefail
umask 077

if [[ ${1:-} != --private-session ]]; then
    exec dbus-run-session -- bash "$0" --private-session
fi

test_dir=$(mktemp -d)
export HOME="$test_dir" XDG_CONFIG_HOME="$test_dir/config" XDG_DATA_HOME="$test_dir/data"
export XDG_RUNTIME_DIR="$test_dir/run" XDG_STATE_HOME="$test_dir/state" XDG_CACHE_HOME="$test_dir/cache"
config="$XDG_CONFIG_HOME/rosec/config.toml"
data="$XDG_DATA_HOME/rosec"
daemon_pid=
cleanup() {
    if [[ -n $daemon_pid ]]; then
        kill "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
    rm -rf -- "$test_dir"
}
trap cleanup EXIT
mkdir -p -m 700 "$XDG_RUNTIME_DIR" "$data/providers" "$(dirname "$config")"
guest=rosec_bitwarden_pm.wasm
cp "rosec-bitwarden-pm/target/wasm32-wasip1/release/$guest" "$data/providers/"
cp "rosec-bitwarden-pm/$guest.policy.toml" "$data/providers/"

cat > "$config" <<'TOML'
[service]
wasm_verify = "disabled"
ssh_fuse = false
totp_fuse = false
fido2 = false

[[collection]]
id = "mixed"
providers = ["native", "work", "replace"]
write_provider = "native"

[[provider]]
id = "native"
kind = "local"
path = "native.vault"

[[provider]]
id = "work"
kind = "bitwarden-pm"
[provider.options]
email = "work@example.invalid"

# Its cache defaults to disabled even when the optional plugin is absent.
[[provider]]
id = "team"
kind = "bitwarden-sm"
enabled = false
[provider.options]
organization_id = "fixture-team"

[[provider]]
id = "replace"
kind = "bitwarden-pm"
[provider.options]
email = "replace@example.invalid"
TOML

# ENOTDIR is deterministic even when CI runs as root.
touch "$data/enrollments"
"${ROSECD:-target/debug/rosecd}" --config "$config" > "$test_dir/daemon.log" 2>&1 &
daemon_pid=$!

wait_provider() {
    local id=$1 kind=$2 capability=$3
    for (( i=0; i<480; i++ )); do
        if ! kill -0 "$daemon_pid" 2>/dev/null; then break; fi
        if busctl --auto-start=no --address="$DBUS_SESSION_BUS_ADDRESS" --json=short call org.freedesktop.secrets \
            /org/rosec/Daemon org.rosec.Daemon ProviderList 2>/dev/null | \
            python3 -c '
import json, sys
providers = json.load(sys.stdin)["data"][0]
key, kind, cap = sys.argv[1:]
sys.exit(not any(p[0] == key and p[2] == kind and
                 (cap in p[-1] if cap else not p[-1]) for p in providers))
' "$id" "$kind" "$capability" 2>/dev/null; then return; fi
        sleep 0.25
    done
    cat "$test_dir/daemon.log" >&2
    return 1
}

check_cli_state() {
    local listing
    listing=$("${ROSEC:-target/debug/rosec}" --config "$config" provider list)
    awk -v provider="$1" -v state="$2" '$1 == provider && $0 ~ ("  " state "[[:space:]]*$") { found=1 } END { exit !found }' <<< "$listing"
}

wait_provider native local Write
wait_provider work bitwarden-pm ""
wait_provider replace bitwarden-pm ""
check_cli_state work "waiting for enrollment storage"
check_cli_state native locked
python3 - "$config" <<'PY'
from pathlib import Path
import sys
path = Path(sys.argv[1])
text = path.read_text().split('id = "replace"', 1)[0]
temp = path.with_suffix(".tmp")
temp.write_text(text + 'id = "replace"\nkind = "local"\npath = "replacement.vault"\n')
temp.replace(path)
PY
wait_provider replace local Write
rm -- "$data/enrollments"
wait_provider work bitwarden-pm LoginPassword
check_cli_state work locked
wait_provider replace local Write
[[ $(grep -c 'hot-reload: added vault' "$test_dir/daemon.log") -eq 1 ]]
echo "Mixed-provider startup, replacement and recovery passed."
