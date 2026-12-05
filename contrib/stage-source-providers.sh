#!/usr/bin/env bash
# Run from the repository root after building the production guests.
set -euo pipefail
stage=${1:?staging directory}
destination=${2:?absolute installation directory}
shift 2
mkdir -p "$stage/providers"
bundles=()
for crate in "$@"; do
    name="${crate//-/_}.wasm"
    module="$stage/providers/$name"
    target=$(bash contrib/cargo-target-dir.sh "$crate/Cargo.toml")
    install -m644 "$target/wasm32-wasip1/release/$name" "$module"
    install -m644 "$crate/$name.policy.toml" "$module.policy.toml"
    bundles+=(--bundle "$module" "$module.policy.toml" "$destination/$name")
done
# Hash the canonical manifest before adding the generation to its paths.
cargo run --quiet --locked --target host-tuple -p rosec-tools --no-default-features --bin rosec-package-wasm -- manifest "${bundles[@]}" > "$stage/bundles.json"
digest=$(sha256sum "$stage/bundles.json")
generation="$destination/${digest%% *}"
for ((i=3; i<${#bundles[@]}; i+=4)); do
    bundles[i]="$generation/${bundles[i]##*/}"
done
cargo run --quiet --locked --target host-tuple -p rosec-tools --no-default-features --bin rosec-package-wasm -- manifest "${bundles[@]}" > "$stage/manifest.json"
printf '%s\n' "$generation"
