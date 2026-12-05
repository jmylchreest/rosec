#!/bin/sh
# Colophon reads branch editions from Git trees. Stage the current checkout's
# generated Markdown in a disposable repo for both local previews and the published manual.
set -eu
site=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output=${1:?Pass the new output directory for the built site}
[ ! -e "$output" ] || { echo "Output already exists: $output" >&2; exit 1; }
stage=$(mktemp -d "${TMPDIR:-/tmp}/rosec-manual.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cp -R "$site/colophon.yaml" "$site/themes" "$site/manual" "$stage/"
(cd "$site/.." && cargo run --locked -p rosec-gendoc -- --pretty-links --out "$stage/manual")
# Keep the provider comparison linked to the authored setup guides.
printf '\n[Provider setup guides](capabilities/)\n' >> "$stage/manual/providers.md"
git -C "$stage" init -q -b main
git -C "$stage" add manual
git -C "$stage" -c user.name=Documentation -c user.email=docs@localhost -c commit.gpgsign=false commit -qm 'Build the current edition'
(cd "$stage" && colophon build)
python3 "$site/legacy-redirects.py" "$stage/public"
mv -- "$stage/public" "$output"
