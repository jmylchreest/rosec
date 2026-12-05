"""Install and remove source-built system files using a root-owned receipt."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile


def identity(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        return None
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(block)
    return [st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, digest.hexdigest()]


def save(path, records):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as file:
        json.dump(records, file)
        file.flush()
        os.fsync(file.fileno())
    os.replace(file.name, path)


def install_files(build, bindir, services, bundles, plugindir):
    files = {}
    # Publish the complete provider set before switching the daemon that trusts it.
    if bundles:
        modules = sorted(Path(bundles).glob("*.wasm"))
        if not modules:
            raise SystemExit("No staged provider modules")
        for module in modules:
            for source in (module, module.with_suffix(".wasm.policy.toml")):
                files[Path(plugindir) / source.name] = (source, 0o644)
    for name in ("rosec", "rosecd", "rosec-prompt", "rosec-pam-unlock"):
        files[Path(bindir) / name] = (Path(build) / name, 0o755)
    for source in Path(services).rglob("*"):
        if source.is_file():
            files[Path("/") / source.relative_to(services)] = (source, 0o644)
    return files


def main(root, statedir, operation, *args):
    def dest(path):
        path = Path(path)
        if not path.is_absolute() or ".." in path.parts:
            raise SystemExit(f"Expected absolute installation path: {path}")
        return Path(root or "/") / path.relative_to("/")

    os.umask(0o022)  # Installed directory paths must be traversable by desktop users.
    state = dest(statedir)
    receipt = state / "files.json"
    if operation == "uninstall" and not state.exists():
        return
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Lock the directory inode so replacing the receipt never changes the lock.
    lock = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        records = json.loads(receipt.read_text()) if receipt.exists() else {}
        if operation == "uninstall":
            for path, owned in records.items():
                target = dest(path)
                if not os.path.lexists(target):
                    continue
                if identity(target) in owned:
                    target.unlink()
                else:
                    print(f"Preserving replaced file: {target}", file=sys.stderr)
            receipt.unlink(missing_ok=True)
            return
        files = install_files(*args)
        for path, (source, _) in files.items():
            target = dest(path)
            if not source.is_file():
                raise SystemExit(f"Missing installation artifact: {source}")
            if os.path.lexists(target) and identity(target) not in records.get(str(path), []):
                raise SystemExit(f"Refusing to overwrite unmanaged or modified file: {target}")
        for path, (source, mode) in files.items():
            target = dest(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as file:
                staged = Path(file.name)
            try:
                shutil.copyfile(source, staged)
                staged.chmod(mode)
                new = identity(staged)
                previous = identity(target) if target.exists() else None
                if previous and previous[2:] == new[2:]:
                    continue
                with staged.open("rb") as file:
                    os.fsync(file.fileno())
                # Persist both valid identities across an interrupted replacement.
                records[str(path)] = [previous, new] if previous else [new]
                save(receipt, records)
                os.replace(staged, target)
                directory = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                records[str(path)] = [new]
            finally:
                staged.unlink(missing_ok=True)
        save(receipt, records)
    finally:
        os.close(lock)


if __name__ == "__main__":
    main(*sys.argv[1:])
