#!/usr/bin/env python3
"""Collect licence texts and provenance for Proton Pass binary packages."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True)


def collect_notices(notices, *, exist_ok=False, omit_source=False):
    root = Path(__file__).resolve().parents[1]
    guest = root / "rosec-protonpass"
    notices.mkdir(parents=True, exist_ok=exist_ok)
    for name in ("LICENSE", "UPSTREAM.txt"):
        shutil.copyfile(guest / name, notices / name)
    metadata = json.loads(run("cargo", "metadata", "--locked", "--offline", "--format-version", "1", "--filter-platform", "wasm32-wasip1", cwd=guest))
    tree = run("cargo", "tree", "--locked", "--offline", "--target", "wasm32-wasip1", "--edges", "normal,build", "--prefix", "none", "--format", "{p}", cwd=guest)
    linked = {tuple(line.split()[:2]) for line in tree.splitlines()}
    inventory = []
    # Explicit reviewed expressions. A new dependency/licence must be reviewed,
    # rather than silently included in a release using an optimistic fallback.
    allowed = {"MIT", "Apache-2.0", "BSD-3-Clause", "GPL-3.0-or-later",
        "MIT OR Apache-2.0", "Apache-2.0 OR MIT", "MIT/Apache-2.0",
        "Zlib OR Apache-2.0 OR MIT", "Unlicense OR MIT",
        "(MIT OR Apache-2.0) AND Unicode-3.0",
        "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"}
    for package in metadata["packages"]:
        if (package["name"], "v" + package["version"]) not in linked:
            continue
        if package["license"] not in allowed:
            raise SystemExit(f"Unreviewed licence: {package['name']} {package['license']}")
        directory = Path(package["manifest_path"]).parent
        dest = notices / (package["name"] + "-" + package["version"])
        files = [p for p in (directory.iterdir() if package["name"] == "rosec-protonpass" else directory.rglob("*")) if p.is_file() and p.name.lower().startswith(("license", "licence", "copying", "notice", "copyright"))]
        if not files and package["version"] == "1.42.0" and package["name"] in {
            "extism-convert", "extism-convert-macros", "extism-manifest"
        }:
            # These published crates omit the workspace licence. Preserve the
            # exact pinned upstream text and its provenance, never guess a text
            # from an SPDX expression or silently permit future versions.
            directory = guest / "notices/extism-1.42.0"
            licence = directory / "LICENSE"
            if hashlib.sha256(licence.read_bytes()).hexdigest() != "d01e60805075b591cbecc63b8582788e54e190f699037f1af19fb5294b7a47ab":
                raise SystemExit("Pinned Extism licence checksum mismatch")
            files = [licence, directory / "PROVENANCE.txt"]
        if not files:
            raise SystemExit(f"Missing licence text: {package['name']}")
        for path in files:
            target = dest / path.relative_to(directory)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)
        inventory.append({k: package[k] for k in ("name", "version", "license", "repository")})
    (notices / "dependencies.json").write_text(json.dumps(inventory, indent=2) + "\n")
    if not omit_source:
        commit = run("git", "rev-parse", "HEAD", cwd=root).strip()
        (notices / "SOURCE.txt").write_text(
            f"Source commit: {commit}\nRepository: https://github.com/jmylchreest/rosec\n"
        )
    print(f"Collected {len(inventory)} dependency notices at {notices}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("notices", type=Path, help="new output directory")
    parser.add_argument("--omit-source", action="store_true", help="packager supplies SOURCE.txt separately")
    args = parser.parse_args()
    collect_notices(args.notices.resolve(), omit_source=args.omit_source)


if __name__ == "__main__":
    main()
