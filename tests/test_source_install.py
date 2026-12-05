"""Check source installer ownership in a disposable installation root."""
from pathlib import Path
import subprocess
import tempfile
import unittest


class SourceInstallTest(unittest.TestCase):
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
