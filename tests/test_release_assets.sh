#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
version=0.2.0
mkdir -p artifacts/rosec-sbom native
sbom="rosec-cli-$version.sbom.cdx.json"
echo '{}' > "artifacts/rosec-sbom/$sbom"
for arch in x86_64 aarch64; do
    name="rosec-$version-$arch-unknown-linux-gnu.tar.gz"
    echo "$arch" > "native/$name"
    (cd native && sha256sum "$name" > "$name.sha256")
    dir="artifacts/rosec-$arch-unknown-linux-gnu"
    mkdir -p "$dir"
    cp "native/$name" "native/$name.sha256" "$dir/"
done
collect() { bash "$repo/contrib/collect-release-assets.sh" artifacts release; }
render() { bash "$repo/contrib/aur/render-binary-pkgbuild.sh" "$repo/contrib/aur/$1" "$version" native; }
collect
(cd release && sha256sum -c --strict checksums.txt)
[[ $(wc -l < release/checksums.txt) -eq 3 ]]
cmp "artifacts/rosec-sbom/$sbom" "release/$sbom"
for template in PKGBUILD-bin PKGBUILD-uhid-bin; do
    render "$template" > rendered
    ! grep -Eq '@[A-Z0-9_]+@' rendered || exit 1
    for arch in x86_64 aarch64; do
        read -r digest _ < "native/rosec-$version-$arch-unknown-linux-gnu.tar.gz.sha256"
        grep -Fqx "sha256sums_${arch}=('$digest')" rendered
    done
done
rm "artifacts/rosec-sbom/$sbom"
if collect; then exit 1; fi
echo '{}' > "artifacts/rosec-sbom/$sbom"
arm="rosec-$version-aarch64-unknown-linux-gnu.tar.gz"
echo corrupt >> "native/$arm"
if render PKGBUILD-bin; then exit 1; fi
rm "native/$arm.sha256"
if render PKGBUILD-uhid-bin; then exit 1; fi
rm "artifacts/rosec-aarch64-unknown-linux-gnu/$arm.sha256"
if collect; then exit 1; fi

# Exercise the prebuilt SM provider's package recipe against an extracted archive.
mkdir -p sm
cp "$repo/rosec-bitwarden-sm/LICENSE-Bitwarden-SDK" sm/
touch sm/rosec_bitwarden_sm.wasm{,.policy.toml,.minisig}
(
    srcdir="$PWD/sm"
    pkgdir="$PWD/sm-package"
    source "$repo/contrib/aur/PKGBUILD-provider-bitwarden-sm-bin"
    package
    cmp "$srcdir/LICENSE-Bitwarden-SDK" "$pkgdir/usr/share/licenses/$pkgname/LICENSE-Bitwarden-SDK"
)
