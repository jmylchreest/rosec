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
printf '#!/bin/sh\nexec "$@"\n' > tools/sudo
chmod +x tools/sudo
export ROSEC_TEST_REPO="$repo"
export ROSEC_TEST_REAL_CARGO=$(command -v cargo)
export ROSEC_TEST_SHARED_TARGET="$CARGO_TARGET_DIR"
export ROSEC_TEST_WASM_OUTPUT="$fixture/built-wasm"
mkdir -p "$ROSEC_TEST_WASM_OUTPUT" "$CARGO_TARGET_DIR/wasm32-wasip1/release"
export PATH="$fixture/tools:$PATH"

package() {
    printf '[workspace]\n[package]\nname = "%s"\nversion = "0.1.0"\nedition = "2021"\n' "$1"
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
    echo shared > "$CARGO_TARGET_DIR/wasm32-wasip1/release/$wasm"
    cargo generate-lockfile --manifest-path "$crate/Cargo.toml"
done
cp "$repo/rosec-bitwarden-sm/LICENSE-Bitwarden-SDK" rosec-bitwarden-sm/

# Rebuild the shared executable after Cargo has reported the paired executable
# and before the install recipe can stage it.
cat > tools/cargo <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == run && " $* " == *" -p rosec-tools "* ]]; then
    shift
    exec "$ROSEC_TEST_REAL_CARGO" run --manifest-path "$ROSEC_TEST_REPO/rosec-tools/Cargo.toml" "$@"
fi
"$ROSEC_TEST_REAL_CARGO" "$@"
if [[ $1 == build && " $* " == *" --target wasm32-wasip1 "* ]]; then
    [[ "$CARGO_TARGET_DIR" != "$ROSEC_TEST_SHARED_TARGET" ]]
    for artifact in "$CARGO_TARGET_DIR"/wasm32-wasip1/release/*.wasm; do
        cp "$artifact" "$ROSEC_TEST_WASM_OUTPUT/"
    done
fi
if [[ -n ${ROSEC_PACKAGED_PROVIDERS:-} && $1 == build ]]; then
    cp "$ROSEC_PACKAGED_PROVIDERS" "$ROSEC_TEST_WASM_OUTPUT/host-manifest.json"
    env -u ROSEC_PACKAGED_PROVIDERS CARGO_TARGET_DIR="$ROSEC_TEST_SHARED_TARGET" \
        "$ROSEC_TEST_REAL_CARGO" "$@" >/dev/null
fi
EOF
chmod +x tools/cargo

unset CARGO_BUILD_TARGET
just install
[[ $("$CARGO_TARGET_DIR/release/rosecd") == false ]]
[[ $("$DESTDIR/usr/local/bin/rosecd") == true ]]

# Exercise Cargo's target-triple output layout with the same interleaved build.
CARGO_BUILD_TARGET=$(rustc -vV | sed -n 's/^host: //p')
export CARGO_BUILD_TARGET
just install-bin
for name in rosec rosecd rosec-pam-unlock rosec-prompt; do
    [[ $("$CARGO_TARGET_DIR/$CARGO_BUILD_TARGET/release/$name") == false ]]
    [[ $("$DESTDIR/usr/local/bin/$name") == true ]]
done
for crate in "${crates[@]}"; do
    wasm="${crate//-/_}.wasm"
    [[ $(cat "$CARGO_TARGET_DIR/wasm32-wasip1/release/$wasm") == shared ]]
    cmp "$ROSEC_TEST_WASM_OUTPUT/$wasm" "$DESTDIR/usr/local/lib/rosec/providers/"*/"$wasm"
done

# Reconstruct the expected host input from the bytes and paths actually installed.
generation_dirs=("$DESTDIR/usr/local/lib/rosec/providers/"*/)
[[ ${#generation_dirs[@]} == 1 ]]
cmp rosec-bitwarden-sm/LICENSE-Bitwarden-SDK "${generation_dirs[0]}/LICENSE-Bitwarden-SDK"
bundles=()
for crate in "${crates[@]}"; do
    wasm="${generation_dirs[0]}${crate//-/_}.wasm"
    bundles+=(--bundle "$wasm" "$wasm.policy.toml" "${wasm#"$DESTDIR"}")
done
cargo run --quiet --locked --target host-tuple --manifest-path "$repo/rosec-tools/Cargo.toml" --no-default-features \
    --bin rosec-package-wasm -- manifest "${bundles[@]}" > expected.json
cmp expected.json "$ROSEC_TEST_WASM_OUTPUT/host-manifest.json"

# The generation name must match the previous installer's canonical manifest hash.
for ((i=3; i<${#bundles[@]}; i+=4)); do
    bundles[i]="/usr/local/lib/rosec/providers/${bundles[i]##*/}"
done
cargo run --quiet --locked --target host-tuple --manifest-path "$repo/rosec-tools/Cargo.toml" --no-default-features \
    --bin rosec-package-wasm -- manifest "${bundles[@]}" > initial.json
digest=$(sha256sum initial.json)
[[ $(basename "${generation_dirs[0]}") == "${digest%% *}" ]]
