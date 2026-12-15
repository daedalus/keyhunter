"""Tests for keyhunter helpers (find_keys magic handling, glob expansion)."""

import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import keyhunter
from keyhunter import find_keys

PRIV = hashlib.sha256(b"").digest()
UNCOMPRESSED_WIF = "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss"
COMPRESSED_WIF = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1"
BOTH_WIFS = {UNCOMPRESSED_WIF, COMPRESSED_WIF}

LEGACY_MAGIC = b'\x01\x30\x82\x01\x13\x02\x01\x01\x04\x20'
UNCOMPRESSED_MAGIC = b'\x30\x82\x01\x13\x02\x01\x01\x04\x20'
COMPRESSED_MAGIC = b'\x30\x81\xd3\x02\x01\x01\x04\x20'
GENERIC_ANCHOR = b'\x02\x01\x01\x04\x20'

NAMED_CURVE_PARAMS = b'\xa0\x0a\x06\x08\x2a\x86\x48\xce\x3d\x01\x01\x07'


def pubkey_field(public_key):
    """Encode a public key as the [1] BIT STRING of an ECPrivateKey."""
    return (b'\xa1' + bytes([len(public_key) + 3]) +
            b'\x03' + bytes([len(public_key) + 1]) + b'\x00' + public_key)


def scan(data):
    return scan_with_false(data)[0]


def scan_with_false(data):
    false_positives = []
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = f.name
    try:
        keys = find_keys(
            path,
            on_false_positive=lambda wif, reason: false_positives.append(wif))
    finally:
        import os
        os.unlink(path)
    return keys, false_positives


def scan_with_reasons(data):
    reasons = []
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(data)
        path = f.name
    try:
        find_keys(path,
                  on_false_positive=lambda wif, reason: reasons.append(reason))
    finally:
        import os
        os.unlink(path)
    return reasons


class FindKeysMagicTest(unittest.TestCase):
    def test_legacy_magic_uncompressed(self):
        data = LEGACY_MAGIC + PRIV + b'\xa0\x81\xa5' + b'\x00' * 165
        self.assertEqual(scan(data), BOTH_WIFS)

    def test_standalone_uncompressed(self):
        self.assertEqual(
            scan(UNCOMPRESSED_MAGIC + PRIV), BOTH_WIFS)

    def test_standalone_compressed(self):
        self.assertEqual(
            scan(COMPRESSED_MAGIC + PRIV), BOTH_WIFS)

    def test_embedded_in_garbage(self):
        data = b'GARBAGE\x00\xff' + UNCOMPRESSED_MAGIC + PRIV
        self.assertEqual(scan(data), BOTH_WIFS)
        data = b'XX' + COMPRESSED_MAGIC + PRIV
        self.assertEqual(scan(data), BOTH_WIFS)

    def test_generic_named_curve_uncompressed_pubkey(self):
        pub = keyhunter.derive_public_key(PRIV, False)
        data = (b'\x30\x69' + GENERIC_ANCHOR + PRIV +
                NAMED_CURVE_PARAMS + pubkey_field(pub))
        self.assertEqual(scan(data), BOTH_WIFS)

    def test_generic_named_curve_compressed_pubkey(self):
        pub = keyhunter.derive_public_key(PRIV, True)
        data = (b'\x30\x49' + GENERIC_ANCHOR + PRIV +
                NAMED_CURVE_PARAMS + pubkey_field(pub))
        self.assertEqual(scan(data), BOTH_WIFS)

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
            self.assertEqual(scan(data), BOTH_WIFS)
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

        self.assertEqual(keys, BOTH_WIFS)
        self.assertEqual([k for k, _ in delivered],
                         [UNCOMPRESSED_WIF, COMPRESSED_WIF])
        # The key was reported well before the scan of the file ended.
        self.assertLess(delivered[0][1], len(updates))


class Secp256k1Test(unittest.TestCase):
    def test_generator(self):
        one = (1).to_bytes(32, 'big')
        self.assertEqual(
            keyhunter.derive_public_key(one, True).hex(),
            '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
        self.assertEqual(
            keyhunter.derive_public_key(one, False).hex(),
            '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817'
            '98483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8')

    def test_double_generator(self):
        two = (2).to_bytes(32, 'big')
        self.assertEqual(
            keyhunter.derive_public_key(two, True).hex(),
            '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5')

    def test_range(self):
        self.assertFalse(keyhunter._is_valid_private_key(b'\x00' * 32))
        self.assertTrue(keyhunter._is_valid_private_key(b'\x00' * 31 + b'\x01'))
        n = keyhunter._SECP256K1_N
        self.assertFalse(
            keyhunter._is_valid_private_key(n.to_bytes(32, 'big')))
        self.assertTrue(
            keyhunter._is_valid_private_key((n - 1).to_bytes(32, 'big')))


class FalsePositiveTest(unittest.TestCase):
    def test_mismatched_uncompressed_pubkey(self):
        pub = b'\x04' + b'\x11' * 64
        data = GENERIC_ANCHOR + PRIV + pubkey_field(pub)
        self.assertEqual(scan_with_false(data),
                         (set(), [UNCOMPRESSED_WIF, COMPRESSED_WIF]))

    def test_mismatched_compressed_pubkey(self):
        pub = b'\x03' + b'\x22' * 32
        data = GENERIC_ANCHOR + PRIV + pubkey_field(pub)
        self.assertEqual(scan_with_false(data),
                         (set(), [COMPRESSED_WIF, UNCOMPRESSED_WIF]))

    def test_zero_scalar_is_false_positive(self):
        keys, false = scan_with_false(GENERIC_ANCHOR + b'\x00' * 32)
        self.assertEqual(keys, set())
        # No magic or public key to disambiguate the encoding: both forms.
        self.assertEqual(len(false), 2)

    def test_out_of_range_scalar_is_false_positive(self):
        bad = keyhunter._SECP256K1_N.to_bytes(32, 'big')
        keys, false = scan_with_false(GENERIC_ANCHOR + bad)
        self.assertEqual(keys, set())
        self.assertEqual(len(false), 2)

    def test_matching_pubkey_is_not_false_positive(self):
        pub = keyhunter.derive_public_key(PRIV, False)
        data = GENERIC_ANCHOR + PRIV + pubkey_field(pub)
        self.assertEqual(scan_with_false(data), (BOTH_WIFS, []))

    def test_rejection_reasons(self):
        out_of_range = keyhunter._SECP256K1_N.to_bytes(32, 'big')
        self.assertEqual(
            scan_with_reasons(GENERIC_ANCHOR + out_of_range),
            ['private key out of range'] * 2)
        self.assertEqual(
            scan_with_reasons(GENERIC_ANCHOR + PRIV + pubkey_field(b'\x04' + b'\x11' * 64)),
            ['public key mismatch'] * 2)
        self.assertEqual(
            scan_with_reasons(GENERIC_ANCHOR + b'\x01' * 32),
            ['low entropy'] * 2)


class EntropyTest(unittest.TestCase):
    def test_shannon_entropy(self):
        self.assertEqual(keyhunter._shannon_entropy(b''), 0.0)
        self.assertEqual(keyhunter._shannon_entropy(b'\x00' * 32), 0.0)
        self.assertEqual(keyhunter._shannon_entropy(b'\xab' * 32), 0.0)
        self.assertAlmostEqual(
            keyhunter._shannon_entropy(b'ab' * 16), 1.0)
        self.assertAlmostEqual(
            keyhunter._shannon_entropy(bytes(range(32))), 5.0)

    def test_low_entropy_candidate_is_false_positive(self):
        weak = b'\x01' * 32  # in scalar range, but zero entropy
        keys, false = scan_with_false(UNCOMPRESSED_MAGIC + weak)
        self.assertEqual(keys, set())
        self.assertEqual(false,
                         [keyhunter.private_key_to_wif(weak, False),
                          keyhunter.private_key_to_wif(weak, True)])

    def test_low_entropy_key_with_matching_pubkey_is_kept(self):
        weak = b'\x01' * 32
        pub = keyhunter.derive_public_key(weak, False)
        data = GENERIC_ANCHOR + weak + pubkey_field(pub)
        self.assertEqual(
            scan(data),
            {keyhunter.private_key_to_wif(weak, False),
             keyhunter.private_key_to_wif(weak, True)})


class MainOutputTest(unittest.TestCase):
    def test_false_positives_go_to_output_false_file(self):
        pub = b'\x04' + b'\x11' * 64
        data = GENERIC_ANCHOR + PRIV + pubkey_field(pub)
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, 'blob.bin')
            out = os.path.join(d, 'found.txt')
            with open(target, 'wb') as f:
                f.write(data)
            result = subprocess.run(
                [sys.executable, keyhunter.__file__, target, '-o', out],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(UNCOMPRESSED_WIF, result.stdout)
            self.assertIn('Scanned 1 file(s)', result.stderr)
            self.assertIn('Found 0 key(s) and 1 false positive(s)',
                          result.stderr)
            with open(out) as f:
                self.assertNotIn(UNCOMPRESSED_WIF, f.read())
            with open(out + '.false') as f:
                self.assertEqual(f.read().split(),
                                 [UNCOMPRESSED_WIF, COMPRESSED_WIF])


class StatsTest(unittest.TestCase):
    def test_empty_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
        stats = {}
        try:
            self.assertEqual(find_keys(path, stats=stats), set())
        finally:
            os.unlink(path)
        self.assertEqual(stats['bytes'], 0)
        self.assertEqual(stats['files'], 1)

    def test_stats_accumulate(self):
        data = (UNCOMPRESSED_MAGIC + PRIV + GENERIC_ANCHOR + b'\x00' * 32)
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            path = f.name
        stats = {}
        try:
            find_keys(path, stats=stats)
        finally:
            os.unlink(path)
        self.assertEqual(stats['files'], 1)
        self.assertEqual(stats['bytes'], len(data))
        self.assertEqual(stats['keys'], 1)
        self.assertEqual(stats['false_positives'], 1)

    def test_stats_count_scanned_bytes_after_skip(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b'\x00' * 1000)
            path = f.name
        stats = {}
        try:
            find_keys(path, skip_bytes=400, stats=stats)
        finally:
            os.unlink(path)
        self.assertEqual(stats['bytes'], 600)


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


class ProgressBarTest(unittest.TestCase):
    def _capture(self, tty, action):
        fake = FakeTTY() if tty else io.StringIO()
        old = sys.stderr
        sys.stderr = fake
        try:
            action()
        finally:
            sys.stderr = old
        return fake.getvalue()

    def test_silent_when_stderr_is_not_a_tty(self):
        def action():
            with keyhunter.ProgressBar(total=100) as pbar:
                pbar.update(100)
        self.assertEqual(self._capture(False, action), '')

    def test_key_line_not_overwritten_by_next_render(self):
        def action():
            with keyhunter.ProgressBar(total=100) as pbar:
                pbar.update(100)
                pbar.clear()
                sys.stderr.write('KEYLINE\n')
                pbar.update(100)
        out = self._capture(True, action)
        # The bar was erased before the key, and the redraw after the
        # key starts on a fresh line instead of cutting into it.
        prefix, rest = out.split('KEYLINE\n')
        self.assertTrue(prefix.endswith('\r'))
        self.assertIn('\r' + ' ' * 10, prefix)
        self.assertTrue(rest.startswith('\r'))

    def test_counters_rendered(self):
        def action():
            with keyhunter.ProgressBar(
                    total=100, counters=lambda: (3, 2, 1)) as pbar:
                pbar.update(100)
        self.assertIn('keys: F3 C2 R1', self._capture(True, action))

    def test_find_keys_feeds_counters(self):
        data = UNCOMPRESSED_MAGIC + PRIV + GENERIC_ANCHOR + b'\x00' * 32
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            path = f.name
        fake = FakeTTY()
        old = sys.stderr
        sys.stderr = fake
        try:
            find_keys(path)
        finally:
            sys.stderr = old
            os.unlink(path)
        # 1 confirmed key, 1 rejected key (the zero scalar).
        self.assertIn('keys: F2 C1 R1', fake.getvalue())


class FlakyReader(io.BytesIO):
    """A stream whose Nth read fails like a bad sector."""

    def __init__(self, data, fail_on_call):
        super().__init__(data)
        self.calls = 0
        self.fail_on_call = fail_on_call

    def read(self, n=-1):
        self.calls += 1
        if self.calls == self.fail_on_call:
            raise OSError(5, 'Input/output error')
        return super().read(n)


class StreamScanTest(unittest.TestCase):
    """The read-based path used for devices and non-mmappable sources."""

    def _scan(self, f, total_size, skip=0):
        found = []
        with keyhunter.ProgressBar(total=total_size) as pbar:
            errors = keyhunter._scan_stream(
                f, total_size, skip,
                lambda pk, compressed, public_key: found.append(pk),
                pbar, 512)
        return found, errors

    def test_key_across_chunk_boundary_found_once(self):
        data = b'\x00' * 50 + UNCOMPRESSED_MAGIC + PRIV + b'\x00' * 1000
        old = keyhunter.readlength
        keyhunter.readlength = 64
        try:
            found, errors = self._scan(io.BytesIO(data), len(data))
        finally:
            keyhunter.readlength = old
        self.assertEqual(set(found), {PRIV})
        self.assertEqual(errors, 0)

    def test_io_error_reports_lba_and_keeps_scanning(self):
        data = b'\x00' * 1200 + UNCOMPRESSED_MAGIC + PRIV + b'\x00' * 600
        fake = io.StringIO()
        old_stderr = sys.stderr
        old_readlen = keyhunter.readlength
        sys.stderr = fake
        keyhunter.readlength = 512
        try:
            # First read is fine, the second fails at byte 512 -> LBA 1.
            found, errors = self._scan(FlakyReader(data, 2), len(data))
        finally:
            sys.stderr = old_stderr
            keyhunter.readlength = old_readlen
        self.assertEqual(errors, 1)
        self.assertIn('I/O error at LBA 1', fake.getvalue())
        self.assertEqual(set(found), {PRIV})

    def test_mmap_failure_falls_back_to_reads(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(UNCOMPRESSED_MAGIC + PRIV)
            path = f.name
        try:
            with mock.patch('mmap.mmap', side_effect=OSError('nope')):
                self.assertEqual(find_keys(path), BOTH_WIFS)
        finally:
            os.unlink(path)


class ParseSizeTest(unittest.TestCase):
    def test_plain_bytes(self):
        self.assertEqual(keyhunter.parse_size("0"), 0)
        self.assertEqual(keyhunter.parse_size("512"), 512)

    def test_single_letter_suffixes(self):
        self.assertEqual(keyhunter.parse_size("1k"), 1024)
        self.assertEqual(keyhunter.parse_size("1K"), 1024)
        self.assertEqual(keyhunter.parse_size("1M"), 1024**2)
        self.assertEqual(keyhunter.parse_size("1G"), 1024**3)
        self.assertEqual(keyhunter.parse_size("2g"), 2 * 1024**3)
        self.assertEqual(keyhunter.parse_size("1T"), 1024**4)

    def test_long_suffixes_and_spaces(self):
        self.assertEqual(keyhunter.parse_size("10 KB"), 10 * 1024)
        self.assertEqual(keyhunter.parse_size("100 GB"), 100 * 1024**3)
        self.assertEqual(keyhunter.parse_size("7mb"), 7 * 1024**2)
        self.assertEqual(keyhunter.parse_size("1B"), 1)

    def test_fractional(self):
        self.assertEqual(keyhunter.parse_size("1.5K"), 1536)
        self.assertEqual(keyhunter.parse_size("0.5G"), 512 * 1024**2)

    def test_invalid(self):
        self.assertEqual(keyhunter.parse_size(""), 0)
        self.assertEqual(keyhunter.parse_size("abc"), 0)
        self.assertEqual(keyhunter.parse_size("1X"), 0)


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
