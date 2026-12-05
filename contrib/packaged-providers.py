#!/usr/bin/env python3
"""Manifest entry point used by previously published rosec-git PKGBUILDs."""
import os
import sys

if __name__ == "__main__":
    os.execvp("cargo", [
        "cargo", "run", "--quiet", "--locked", "--target", "host-tuple",
        "-p", "rosec-tools", "--no-default-features", "--bin", "rosec-package-wasm",
        "--", "manifest", *sys.argv[1:],
    ])
