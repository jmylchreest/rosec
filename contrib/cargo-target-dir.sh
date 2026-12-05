#!/usr/bin/env bash
# Query from the same working directory and with the same manifest as the build.
set -euo pipefail
cargo metadata --locked --no-deps --format-version 1 --manifest-path "${1:?Cargo manifest}" |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])'
