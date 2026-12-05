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
    install -m644 "$crate/target/wasm32-wasip1/release/$name" "$module"
    install -m644 "$crate/$name.policy.toml" "$module.policy.toml"
    bundles+=(--bundle "$module" "$module.policy.toml" "$destination/$name")
done
python3 contrib/packaged-providers.py "${bundles[@]}" > "$stage/manifest.json"
