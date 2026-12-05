#!/bin/sh
# Colophon reads branch editions from Git trees. Stage the current checkout's
# generated Markdown in a disposable repo so previewing never changes a release.
set -eu
site=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
stage=$(mktemp -d "${TMPDIR:-/tmp}/rosec-manual.XXXXXXXX")
cp -R "$site/colophon.yaml" "$site/themes" "$site/manual" "$stage/"
(cd "$site/.." && cargo run --locked -p rosec-gendoc -- --pretty-links --out "$stage/manual")
# Keep the provider comparison linked to the authored setup guides.
printf '\n[Provider setup guides](capabilities/)\n' >> "$stage/manual/providers.md"
git -C "$stage" init -q -b main
git -C "$stage" add manual
git -C "$stage" -c user.name=Preview -c user.email=preview@localhost -c commit.gpgsign=false commit -qm 'Preview the current edition'
(cd "$stage" && colophon build)
printf 'Serve the static preview with:\n  python3 -m http.server 4292 --bind 127.0.0.1 --directory "%s/public"\n' "$stage"
