#!/usr/bin/env bash
# Both native packages use these same GNU archives.
set -euo pipefail
template=$1
version=$2
artifacts=$3
native_sha256() (
    cd "$artifacts" || return 1
    local archive="rosec-$version-$1-unknown-linux-gnu.tar.gz"
    local expected actual
    read -r expected _ < "$archive.sha256" || return 1
    actual=$(sha256sum -- "$archive") || return 1
    [[ "${actual%% *}" == "$expected" ]] || { echo "Checksum mismatch for $archive" >&2; return 1; }
    printf '%s' "$expected"
)
x86_64=$(native_sha256 x86_64)
aarch64=$(native_sha256 aarch64)
sed -e "s|@VERSION@|$version|g" -e "s|@X86_64_SHA256@|$x86_64|g" \
    -e "s|@AARCH64_SHA256@|$aarch64|g" "$template"
