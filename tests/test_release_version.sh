#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

# Exercise the version action pinned by the production workflow.
action=${VERSION_ACTION:-"$repo/.version-action"}
test -f "$action/version.sh" || { echo "Set VERSION_ACTION to the gha-extract-git-version checkout" >&2; exit 1; }
pin=$(sed -n 's|.*uses: jmylchreest/gha-extract-git-version@||p' "$repo/.github/workflows/release.yml")
test "$(git -C "$action" rev-parse HEAD)" = "$pin"

cd "$tmp"
git init -q -b main
commit() {
    git -c user.name=Fixture -c user.email=fixture@example.invalid -c commit.gpgsign=false \
        commit -q --allow-empty -m "$1"
}

version() {
    GITHUB_REF="$1" GITHUB_REF_NAME="${1##*/}" GITHUB_SHA="$(git rev-parse HEAD)" \
        GITHUB_EVENT_NAME=workflow_dispatch GITHUB_OUTPUT="$tmp/output" bash "$action/version.sh"
}

check() {
    : > "$tmp/output"
    version "$1"
    grep -Fx "version=$2" "$tmp/output"
    grep -Fx "version_tag=$3" "$tmp/output"
    grep -Fx "is_release=$4" "$tmp/output"
    grep -Fx "is_prerelease=$5" "$tmp/output"
    if [[ "$1" == refs/heads/* ]]; then
        grep -Fx 'matched_tag=false' "$tmp/output"
    else
        grep -Fx 'matched_tag=true' "$tmp/output"
    fi
}

commit initial
check refs/heads/main "0.0.1-dev.1+$(git rev-parse --short=7 HEAD)" v0.0.1-dev.1 false true
git -c tag.gpgSign=false tag v0.1.0
check refs/tags/v0.1.0 0.1.0 v0.1.0 true false
commit rolling
git -c tag.gpgSign=false tag snapshot
commit candidate
git -c tag.gpgSign=false tag v0.2.0-rc.1
check refs/tags/v0.2.0-rc.1 0.2.0-rc.1 v0.2.0-rc.1 false true
CARGO_PKG_VERSION=0.2.0-rc.1 rustc "$repo/build_info.rs" -o "$tmp/build-info"
"$tmp/build-info" | grep -Fx 'cargo:rustc-env=ROSEC_VERSION=0.2.0-rc.1'
commit development
expected="0.1.1-dev.3+$(git rev-parse --short HEAD)"
check refs/heads/main "$expected" v0.1.1-dev.3 false true
"$tmp/build-info" | grep -Fx "cargo:rustc-env=ROSEC_VERSION=$expected"

for recipe in PKGBUILD PKGBUILD-git PKGBUILD-uhid-git; do
    # shellcheck source=/dev/null
    source "$repo/contrib/aur/$recipe"
    mkdir -p "$tmp/packages"
    if [[ $recipe != PKGBUILD ]]; then
        helper="$tmp/packages/git-version-$_helper.sh"
        cp "$action/git-version.sh" "$helper"
        printf '%s  %s\n' "${sha256sums[1]}" "$helper" | sha256sum -c -
    fi
    ln -s "$tmp" "$tmp/packages/$pkgname"
    test "$(srcdir="$tmp/packages" pkgver)" = 0.1.1dev3
done
