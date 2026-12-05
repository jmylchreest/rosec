#!/bin/sh
# Colophon reads branch editions from Git trees. Stage the current checkout's
# generated Markdown in a disposable repo for both local previews and the published manual.
set -eu
site=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output=${1:?Pass the new output directory for the built site}
[ ! -e "$output" ] || { echo "Output already exists: $output" >&2; exit 1; }
stage=$(mktemp -d "${TMPDIR:-/tmp}/rosec-manual.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
cp -R "$site/colophon.yaml" "$site/themes" "$stage/"
git -C "$stage" init -q -b main

stage_edition() {
    source=$1
    cp -R "$source/doc/manual" "$stage/"
    (cd "$source" && cargo run --locked -p rosec-gendoc -- --pretty-links --out "$stage/manual")
    printf '\n[Provider setup guides](capabilities/)\n' >> "$stage/manual/providers.md"
    git -C "$stage" add -A manual
    git -C "$stage" -c user.name=Documentation -c user.email=docs@localhost \
        -c commit.gpgsign=false commit --allow-empty -qm "Build $2 edition"
}

stage_edition "$site/.." dev
dev_commit=$(git -C "$stage" rev-parse HEAD)

# Earlier releases shipped the previous manual and have no Colophon source tree.
git -C "$site/.." tag --list 'v*' | while IFS= read -r tag; do
    if ! git -C "$site/.." cat-file -e "$tag:doc/colophon.yaml" 2>/dev/null; then
        continue
    fi
    mkdir "$stage/release"
    git -C "$site/.." archive --output="$stage/release.tar" "$tag"
    tar -xf "$stage/release.tar" -C "$stage/release"
    rm -rf "$stage/manual"
    stage_edition "$stage/release" "$tag"
    git -C "$stage" tag "$tag"
    rm -rf "$stage/release" "$stage/release.tar"
done
git -C "$stage" reset --hard -q "$dev_commit"
(cd "$stage" && colophon build)
python3 "$site/legacy-redirects.py" "$stage/public"
mv -- "$stage/public" "$output"
