#!/usr/bin/env bash
# Collect verified release archives and publish a checksum for every asset.
set -euo pipefail
artifacts=$1
release=$2
mkdir -p "$release"
for archive in "$artifacts"/rosec-*/*.tar.gz; do
    name=${archive##*/}
    cp -- "$archive" "$release/"
    (cd "$release" && sha256sum -- "$name") | diff -- "$archive.sha256" - >&2
    cat -- "$archive.sha256"
done > "$release/checksums.txt"
cp -- "$artifacts"/rosec-sbom/*.sbom.cdx.json "$release/"
(cd "$release" && sha256sum -- *.sbom.cdx.json >> checksums.txt)
