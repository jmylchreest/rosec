"""Check source installer ownership in a disposable installation root."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class SourceInstallTest(unittest.TestCase):
    def test_interrupted_upgrade_preserves_running_daemon_bundle(self):
        script = Path(__file__).resolve().parents[1] / "contrib/pam/source-install.py"
        install = runpy.run_path(str(script))["main"]
        replace = os.replace

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "root"
            build = base / "build"
            services = base / "services"
            bundles = base / "bundles"
            for directory in (build, services, bundles):
                directory.mkdir()

            provider_dir = "/usr/local/lib/rosec/providers"
            daemon = root / "usr/local/bin/rosecd"

            def installed_bundle(generation):
                return root / provider_dir.lstrip("/") / generation / "sample.wasm"

            def install_generation(generation):
                for name in ("rosec", "rosecd", "rosec-prompt", "rosec-pam-unlock"):
                    (build / name).write_text(generation)
                (bundles / "sample.wasm").write_text(generation)
                (bundles / "sample.wasm.policy.toml").write_text(generation)
                install(root, "/var/lib/rosec", "install", build, "/usr/local/bin",
                        services, bundles, f"{provider_dir}/{generation}")

            def fail_during_bundle_install(source, destination):
                if destination.name == "sample.wasm.policy.toml":
                    raise InterruptedError("stopped before the complete new bundle reached disk")
                return replace(source, destination)

            install_generation("old")
            with patch("os.replace", side_effect=fail_during_bundle_install):
                with self.assertRaises(InterruptedError):
                    install_generation("new")

            self.assertEqual(daemon.read_text(), "old")
            self.assertEqual(installed_bundle("old").read_text(), "old")
            self.assertEqual(installed_bundle("old").with_suffix(".wasm.policy.toml").read_text(), "old")

            events = []
            sync_directory = install.__globals__["sync_directory"]
            receipt_dir = root / "var/lib/rosec"
            bundle = installed_bundle("new")
            policy = bundle.with_suffix(".wasm.policy.toml")

            def record_sync(directory):
                sync_directory(directory)
                events.append(("sync", directory))

            def record_replace(source, destination):
                replace(source, destination)
                events.append(("replace", destination))

            with patch.dict(install.__globals__, sync_directory=record_sync):
                with patch("os.replace", side_effect=record_replace):
                    install_generation("new")

            # Even on a retry, persist the generation entry in its parent and
            # the bundle contents before the daemon that depends on them.
            policy_replace = events.index(("replace", policy))
            daemon_replace = events.index(("replace", daemon))
            self.assertIn(("sync", bundle.parent.parent), events[:policy_replace])
            self.assertIn(("sync", bundle.parent), events[policy_replace:daemon_replace])
            for index in (policy_replace, daemon_replace):
                self.assertEqual(events[index - 2:index], [
                    ("replace", receipt_dir / "files.json"),
                    ("sync", receipt_dir),
                ])

            self.assertEqual(daemon.read_text(), "new")
            self.assertEqual(installed_bundle("new").read_text(), "new")
            self.assertEqual(installed_bundle("new").with_suffix(".wasm.policy.toml").read_text(), "new")
            self.assertEqual(installed_bundle("old").read_text(), "old")

            install(root, "/var/lib/rosec", "uninstall")
            self.assertFalse(installed_bundle("old").exists())
            self.assertFalse(installed_bundle("new").exists())

    def test_collisions_upgrades_and_uninstall(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            root = base / "root"
            build = base / "build"
            build.mkdir()
            bundles = base / "providers"
            bundles.mkdir()
            for name in ("rosec", "rosecd", "rosec-prompt", "rosec-pam-unlock"):
                (build / name).write_text(name)
            for name in ("sample.wasm", "sample.wasm.policy.toml"):
                (bundles / name).write_text(name)
            args = ["make", "-s", "-C", str(Path(__file__).resolve().parents[1] / "contrib/pam"),
                    f"DESTDIR={root}", f"CLI_BUILD_DIR={build}", f"CLI_BUNDLE_DIR={bundles}"]
            cli = root / "usr/local/bin/rosec"
            daemon = cli.with_name("rosecd")
            policy = root / "usr/local/lib/rosec/providers/sample.wasm.policy.toml"
            cli.parent.mkdir(parents=True)
            cli.write_text("unmanaged")
            subprocess.run([*args, "uninstall-cli"], check=True)
            self.assertEqual(cli.read_text(), "unmanaged")
            collision = subprocess.run([*args, "install-cli"], capture_output=True, text=True)
            self.assertNotEqual(collision.returncode, 0)
            self.assertIn("unmanaged", collision.stderr)
            self.assertFalse(daemon.exists())
            cli.unlink()
            subprocess.run([*args, "install-cli"], check=True)
            (build / "rosec").write_text("upgrade")
            subprocess.run([*args, "install-cli"], check=True)
            self.assertEqual(cli.read_text(), "upgrade")
            # Replacing an installed file with identical bytes still changes ownership.
            replacement = base / "replacement"
            replacement.write_bytes(cli.read_bytes())
            replacement.chmod(cli.stat().st_mode)
            replacement.replace(cli)
            policy.write_text("locally edited")
            subprocess.run([*args, "uninstall-cli"], check=True)
            self.assertEqual(cli.read_text(), "upgrade")
            self.assertEqual(policy.read_text(), "locally edited")
            self.assertFalse(daemon.exists())
            self.assertFalse(policy.with_suffix("").with_suffix("").exists())
            self.assertFalse(list(root.rglob("org.rosec.PamIdentity1.service")))


if __name__ == "__main__":
    unittest.main()
