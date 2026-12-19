import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import release


class MacReleaseTest(unittest.TestCase):
    def test_desktop_signs_and_notarizes_image_after_stapling_app(self):
        app = Path("products/UnEasyConnect.app")
        package = Path("uneasyconnect-desktop_v1.2.3_darwin_arm64")
        image = Path(f"{package}.dmg")
        args = SimpleNamespace(sign_macos="identity", notary_profile="profile", notary_keychain="keychain")
        steps = []
        dmgbuild = Mock()
        dmgbuild.build_dmg.side_effect = lambda *a, **kw: steps.append("build")
        with patch.dict(sys.modules, {"dmgbuild": dmgbuild}), \
             patch.object(release.subprocess, "run", side_effect=lambda cmd, **kw: steps.append(cmd)), \
             patch.object(release, "notarize", side_effect=lambda *a: steps.append(a)), \
             patch.object(release, "verify_dmg") as verify:
            result = release.archive_product(Path("."), package, app, {"hash"}, args)
        self.assertEqual(result, image)
        self.assertEqual(steps[:5], [
            ["xcrun", "stapler", "staple", app],
            "build",
            ["codesign", "--sign", "identity", "--timestamp", image],
            (image, "profile", "keychain"),
            ["xcrun", "stapler", "staple", image],
        ])
        settings = dmgbuild.build_dmg.call_args.kwargs["settings"]
        self.assertEqual(settings["symlinks"], {"Applications": "/Applications"})
        self.assertNotIn("hide_extensions", settings)
        verify.assert_called_once_with(image, app.name, {"hash"})

    def test_cli_stays_tar_gz(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            package = root / "uneasyconnect-cli_v1.2.3_darwin_amd64"
            package.mkdir()
            binary = package / "uneasyconnect"
            binary.write_bytes(b"test")
            result = release.archive_product(root, package, binary, None, None)
            self.assertEqual(result.name, package.name + ".tar.gz")
            with tarfile.open(result) as archive:
                self.assertEqual(archive.getnames(), ["uneasyconnect"])


if __name__ == "__main__":
    unittest.main()
