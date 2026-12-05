#!/usr/bin/env python3
"""Notices-only entry point used by previously published rosec-git PKGBUILDs."""
import argparse
from pathlib import Path
import runpy

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--notices-only", action="store_true", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    collector = runpy.run_path(str(Path(__file__).with_name("protonpass-notices.py")))
    collector["collect_notices"](args.output.resolve() / "notices", exist_ok=True)
