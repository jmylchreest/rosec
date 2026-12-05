"""Stage the requested executables reported by a successful Cargo build."""
import json
from pathlib import Path
import shutil
import sys


def main(destination, names):
    executables = {}
    for line in sys.stdin:
        message = json.loads(line)
        if message["reason"] != "compiler-artifact" or not message.get("executable"):
            continue
        target = message["target"]
        name = target["name"]
        if name in names and "bin" in target["kind"]:
            path = Path(message["executable"])
            if name in executables and executables[name] != path:
                raise SystemExit(f"Cargo reported multiple executables for {name}")
            executables[name] = path

    missing = set(names) - executables.keys()
    if missing:
        raise SystemExit(f"Cargo omitted required executables: {', '.join(sorted(missing))}")
    destination.mkdir()
    for name, path in executables.items():
        shutil.copyfile(path, destination / name)


if __name__ == "__main__":
    main(Path(sys.argv[1]), sys.argv[2:])
