import struct
import unittest

import windows_sign as signing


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
