#!/usr/bin/env bash
# cargo-audit accepts advisory IDs without a package version. Check its live
# findings before applying the temporary Dalek exemption documented in PR #177.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
case "$1" in
  workspace) cd "$root" ;;
  keepassxc) cd "$root/rosec-keepassxc-file" ;;
  *) echo "Expected workspace or keepassxc" >&2; exit 2 ;;
esac
shift

id=RUSTSEC-2026-0620
status=0
report=$(cargo audit "$@" --json) || status=$?
if (( status > 1 )); then
  exit "$status"
fi

# The stable daemon and WASM guest cannot select the affected nightly x86-64
# AVX-512 backend in 4.1.3. Remove this exception when ssh-key moves off it.
# https://github.com/dalek-cryptography/curve25519-dalek/issues/934
packages=$(jq -ce --arg id "$id" '
  [.vulnerabilities.list[] | select(.advisory.id == $id) | (.package | {name, version})]
' <<<"$report")
if [[ "$packages" == '[]' ]]; then
  echo "STALE: remove the $id exception for $PWD/Cargo.lock" >&2
  cargo audit --no-fetch "$@"
  exit 1
fi
if jq -e 'all(.[]; .name == "curve25519-dalek" and .version == "4.1.3")' <<<"$packages" >/dev/null; then
  exec cargo audit --no-fetch "$@" --ignore "$id"
fi

# Print the ordinary audit findings when the exemption does not apply.
exec cargo audit --no-fetch "$@"
