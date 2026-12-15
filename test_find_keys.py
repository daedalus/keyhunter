"""Tests for keyhunter helpers (find_keys magic handling, glob expansion)."""

import hashlib
import os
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

    def test_on_key_reports_while_scanning(self):
        original = keyhunter.readlength
        data = UNCOMPRESSED_MAGIC + PRIV + b'\x00' * 4096
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            path = f.name
        updates = []
        delivered = []
        real_update = keyhunter.ProgressBar.update

        def recording_update(self, n):
            updates.append(n)
            return real_update(self, n)

        try:
            keyhunter.readlength = 64
            keyhunter.ProgressBar.update = recording_update
            try:
                keys = find_keys(
                    path, on_key=lambda k: delivered.append((k, len(updates))))
            finally:
                keyhunter.ProgressBar.update = real_update
        finally:
            keyhunter.readlength = original
            os.unlink(path)

        self.assertEqual(keys, {UNCOMPRESSED_WIF})
        self.assertEqual([k for k, _ in delivered], [UNCOMPRESSED_WIF])
        # The key was reported well before the scan of the file ended.
        self.assertLess(delivered[0][1], len(updates))


class ExpandGlobTest(unittest.TestCase):
    def test_expands_matches_sorted(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("b.bin", "a.bin"):
                open(os.path.join(d, name), "wb").close()
            self.assertEqual(
                keyhunter.expand_glob(os.path.join(d, "*.bin")),
                [os.path.join(d, "a.bin"), os.path.join(d, "b.bin")])

    def test_literal_when_no_match(self):
        pattern = os.path.join(tempfile.gettempdir(), "keyhunter-*.nothing")
        self.assertEqual(keyhunter.expand_glob(pattern), [pattern])

    def test_existing_literal_path_passes_through(self):
        with tempfile.NamedTemporaryFile() as f:
            self.assertEqual(keyhunter.expand_glob(f.name), [f.name])

    def test_multiple_patterns_deduplicated(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a.bin", "b.dat"):
                open(os.path.join(d, name), "wb").close()
            patterns = [os.path.join(d, "*.bin"), os.path.join(d, "*.dat"),
                        os.path.join(d, "a.bin")]
            self.assertEqual(
                keyhunter.expand_glob(patterns),
                [os.path.join(d, "a.bin"), os.path.join(d, "b.dat")])


if __name__ == "__main__":
    unittest.main()
