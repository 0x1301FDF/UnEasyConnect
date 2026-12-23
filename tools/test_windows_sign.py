import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import windows_sign as signing


class ReleaseSourceTest(unittest.TestCase):
    @patch("windows_sign.gh")
    def test_manual_and_legacy_runs_still_require_matching_tag(self, gh):
        for event in ("workflow_dispatch", "push"):
            with self.subTest(event=event):
                run = dict(path=".github/workflows/release.yml", event=event,
                           head_branch="v1.2.3", head_sha="abc", conclusion="success")
                gh.side_effect = [json.dumps(run), "different"]
                with self.assertRaisesRegex(ValueError, "Tag moved"):
                    signing.fetch(42, Path("."))

    @patch("windows_sign.gh")
    def test_reject_manual_branch_build(self, gh):
        gh.return_value = json.dumps(dict(path=".github/workflows/release.yml",
                                          event="workflow_dispatch", head_branch="main",
                                          head_sha="abc", conclusion="success"))
        with self.assertRaisesRegex(ValueError, "Release tag build"):
            signing.fetch(42, Path("."))
        gh.assert_called_once()


class SignatureTransferTest(unittest.TestCase):
    def setUp(self):
        pe = bytearray(1025)
        struct.pack_into("<I", pe, 60, 128)
        pe[128:132] = b"PE\0\0"
        pe[152:154] = b"\x0b\x02"
        self.original = bytes(pe)
        self.blob = b"csum" + struct.pack("<IHH", 16, 512, 2) + bytes(8)
        self.signed = signing.attach(self.original, self.blob)

    def test_alignment_and_round_trip(self):
        self.assertEqual(struct.unpack_from("<II", self.signed, 152 + 144), (1032, 16))
        self.assertEqual(signing.detach(self.original, self.signed), self.blob)

    def test_reject_modified_code(self):
        changed = bytearray(self.signed)
        changed[800] ^= 1
        with self.assertRaises(ValueError):
            signing.detach(self.original, changed)

    def test_reject_existing_signature_and_invalid_tables(self):
        with self.assertRaises(ValueError):
            signing.attach(self.signed, self.blob)
        for blob in (b"", bytes(20), self.blob[:-1]):
            with self.assertRaises(ValueError):
                signing.attach(self.original, blob)


if __name__ == "__main__":
    unittest.main()
