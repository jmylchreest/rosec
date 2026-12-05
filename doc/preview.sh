#!/bin/sh
set -eu
site=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/rosec-preview.XXXXXXXX")
ROSEC_DOCS_BASE_URL=http://127.0.0.1:4292 "$site/build.sh" "$stage/public"
printf 'Serve the static preview with:\n  python3 -m http.server 4292 --bind 127.0.0.1 --directory "%s/public"\n' "$stage"
