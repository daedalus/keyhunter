"""Tests for find_keys magic handling (uncompressed/compressed/legacy)."""

import hashlib
import tempfile
import unittest

import keyhunter
from keyhunter import find_keys

PRIV = hashlib.sha256(b"").digest()
UNCOMPRESSED_WIF = "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss"
COMPRESSED_WIF = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1"

LEGACY_MAGIC = b'\x01\x30\x82\x01\x13\x02\x01\x01\x04\x20'
UNCOMPRESSED_MAGIC = b'\x30\x82\x01\x13\x02\x01\x01\x04\x20'
COMPRESSED_MAGIC = b'\x30\x81\xd3\x02\x01\x01\x04\x20'
GENERIC_ANCHOR = b'\x02\x01\x01\x04\x20'

NAMED_CURVE_PARAMS = b'\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x01\x01\x07'


def scan(data):
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = f.name
    try:
        return find_keys(path)
    finally:
        import os
        os.unlink(path)


class FindKeysMagicTest(unittest.TestCase):
    def test_legacy_magic_uncompressed(self):
        data = LEGACY_MAGIC + PRIV + b'\xa0\x81\xa5' + b'\x00' * 165
        self.assertEqual(scan(data), {UNCOMPRESSED_WIF})

    def test_standalone_uncompressed(self):
        self.assertEqual(
            scan(UNCOMPRESSED_MAGIC + PRIV), {UNCOMPRESSED_WIF})

    def test_standalone_compressed(self):
        self.assertEqual(
            scan(COMPRESSED_MAGIC + PRIV), {COMPRESSED_WIF})

    def test_embedded_in_garbage(self):
        data = b'GARBAGE\x00\xff' + UNCOMPRESSED_MAGIC + PRIV
        self.assertEqual(scan(data), {UNCOMPRESSED_WIF})
        data = b'XX' + COMPRESSED_MAGIC + PRIV
        self.assertEqual(scan(data), {COMPRESSED_WIF})

    def test_generic_named_curve_uncompressed_pubkey(self):
        pub = b'\xa1\x44\x03\x42\x00\x04' + b'\x11' * 64
        data = b'\x30\x69' + GENERIC_ANCHOR + PRIV + NAMED_CURVE_PARAMS + pub
        self.assertEqual(scan(data), {UNCOMPRESSED_WIF})

    def test_generic_named_curve_compressed_pubkey(self):
        pub = b'\xa1\x24\x03\x22\x00\x03' + b'\x22' * 32
        data = b'\x30\x49' + GENERIC_ANCHOR + PRIV + NAMED_CURVE_PARAMS + pub
        self.assertEqual(scan(data), {COMPRESSED_WIF})

    def test_generic_anchor_without_pubkey_emits_both_forms(self):
        self.assertEqual(
            scan(GENERIC_ANCHOR + PRIV),
            {UNCOMPRESSED_WIF, COMPRESSED_WIF})

    def test_truncated_key_at_eof_not_emitted(self):
        self.assertEqual(scan(UNCOMPRESSED_MAGIC + PRIV[:10]), set())

    def test_no_key(self):
        self.assertEqual(scan(b'\x00' * 1000 + b'hello world'), set())

    def test_both_encodings_present(self):
        data = UNCOMPRESSED_MAGIC + PRIV + COMPRESSED_MAGIC + PRIV
        self.assertEqual(
            scan(data), {UNCOMPRESSED_WIF, COMPRESSED_WIF})

    def test_key_straddling_block_boundary(self):
        original = keyhunter.readlength
        try:
            keyhunter.readlength = 64
            data = b'\x00' * 50 + UNCOMPRESSED_MAGIC + PRIV + b'\x00' * 100
            self.assertEqual(scan(data), {UNCOMPRESSED_WIF})
        finally:
            keyhunter.readlength = original


if __name__ == "__main__":
    unittest.main()
