#!/usr/bin/env bash
# Exercise the public recipes with tiny Cargo crates and a disposable install root.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cd "$fixture"
mkdir -p src/bin tools contrib target/release
mkdir -m700 runtime
export XDG_RUNTIME_DIR="$fixture/runtime"
export CARGO_TARGET_DIR="$fixture/custom target"
export DESTDIR="$fixture/installed"
cp "$repo/Justfile" .
cp -r "$repo/contrib/pam" contrib/
cp "$repo"/contrib/{stage-source-providers.sh,stage-source-binaries.py,cargo-target-dir.sh,packaged-providers.py} contrib/
printf '#!/bin/sh\nexec "$@"\n' > tools/sudo
chmod +x tools/sudo
export PATH="$fixture/tools:$PATH"

package() {
    printf '[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$1"
}
package rosecd > Cargo.toml
for name in rosecd rosec rosec-pam-unlock rosec-prompt; do
    echo 'fn main() { println!("{}", option_env!("ROSEC_PACKAGED_PROVIDERS").is_some()); }' > "src/bin/$name.rs"
    echo stale > "target/release/$name"
done
cargo generate-lockfile
crates=(rosec-bitwarden-pm rosec-bitwarden-sm rosec-gnome-keyring rosec-keepassxc-file rosec-protonpass)
for crate in "${crates[@]}"; do
    wasm="${crate//-/_}.wasm"
    mkdir -p "$crate/src" "$crate/target/wasm32-wasip1/release"
    package "$crate" > "$crate/Cargo.toml"
    printf '[lib]\ncrate-type = ["cdylib"]\n' >> "$crate/Cargo.toml"
    touch "$crate/src/lib.rs"
    cp "$repo/$crate/$wasm.policy.toml" "$crate/"
    echo stale > "$crate/target/wasm32-wasip1/release/$wasm"
    cargo generate-lockfile --manifest-path "$crate/Cargo.toml"
done

unset CARGO_BUILD_TARGET
just install
just build-release
[[ $("$CARGO_TARGET_DIR/release/rosecd") == false ]]
# Leave the unpaired executables in release/ and build fresh paired ones under the triple.
CARGO_BUILD_TARGET=$(rustc -vV | sed -n 's/^host: //p')
export CARGO_BUILD_TARGET
just install-bin
for name in rosec rosecd rosec-prompt rosec-pam-unlock; do
    cmp "$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/$name" "$DESTDIR/usr/local/bin/$name"
    [[ $("$DESTDIR/usr/local/bin/$name") == true ]]
done
for crate in "${crates[@]}"; do
    wasm="${crate//-/_}.wasm"
    cmp "$CARGO_TARGET_DIR/wasm32-wasip1/release/$wasm" "$DESTDIR/usr/local/lib/rosec/providers/"*/"$wasm"
done
