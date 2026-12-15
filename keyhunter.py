#!/usr/bin/python

import binascii
import glob
import math
import mmap
import os
import hashlib
import re
import stat
import time
import sys

# Bytes between progress updates: the scan itself is one continuous
# mmap search, this only bounds how often the progress bar redraws.
readlength = 10 * 1024 * 1024

# SEC1 ECPrivateKey magics: outer SEQUENCE header + version INTEGER (1)
# + OCTET STRING header for the 32-byte private key. Each entry is
# (magic, compressed) where `compressed` says whether the encoded
# public key is compressed, which determines the WIF trailing 0x01 byte:
#   - legacy wallet.dat-style record: leading 0x01, uncompressed pubkey
#   - standalone DER, uncompressed pubkey (279 bytes total, SEQUENCE
#     length 275 encoded as 82 01 13)
#   - standalone DER, compressed pubkey (214 bytes total, SEQUENCE
#     length 211 encoded as 81 d3)
magics = [
    (b'\x01\x30\x82\x01\x13\x02\x01\x01\x04\x20', False),
    (b'\x30\x82\x01\x13\x02\x01\x01\x04\x20', False),
    (b'\x30\x81\xd3\x02\x01\x01\x04\x20', True),
]

# Kept for backwards compatibility with importers of the old names.
magic = magics[0][0]
magiclen = len(magic)

# Length-invariant fallback anchor: version INTEGER (1) + OCTET STRING(32)
# header. Matches SEC1 keys with any outer length encoding or parameter
# style (e.g. named-curve parameters instead of explicit ones). The
# specific magics above are tried first and take precedence at the
# same offset.
generic_magic = b'\x02\x01\x01\x04\x20'

# Prefix of each specific magic before the shared anchor, longest
# first, so an anchor hit can be attributed to its magic in one pass.
_magic_prefixes = sorted(
    ((pattern[:pattern.find(generic_magic)], compressed)
     for pattern, compressed in magics),
    key=lambda entry: len(entry[0]), reverse=True)

# Bytes kept for the next read when scanning a stream: comfortably
# covers a whole ECPrivateKey record (279 bytes in the largest known
# encoding) so a record split across reads is still seen whole.
_record_margin = 512

# Sector size assumed for LBA numbers when the device doesn't tell us.
_DEFAULT_SECTOR_SIZE = 512


##### start code from pywallet.py #############

__b58chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
__b58base = len(__b58chars)

def b58encode(v):
    """ encode v, which is a string of bytes, to base58.
    """
    long_value = 0
    for i, c in enumerate(v[::-1]):
        long_value += (256**i) * (c if isinstance(c, int) else ord(c))

    result = ''
    while long_value >= __b58base:
        div, mod = divmod(long_value, __b58base)
        result = __b58chars[mod] + result
        long_value = div
    result = __b58chars[long_value] + result

    # Bitcoin does a little leading-zero-compression:
    # leading 0-bytes in the input become leading-1s
    nPad = 0
    for c in v:
        val = c if isinstance(c, int) else ord(c)
        if val != 0:
            break
        nPad += 1

    return (__b58chars[0]*nPad) + result

def Hash(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def EncodeBase58Check(secret):
    hash = Hash(secret)
    return b58encode(secret + hash[:4])

########## end code from pywallet.py ############

def private_key_to_wif(private_key, compressed):
    """Encode a 32-byte private key as WIF (base58check).

    Compressed keys carry an extra trailing 0x01 byte before the
    checksum; uncompressed keys do not. The two forms import as
    different (compressed vs. uncompressed) addresses.
    """
    secret = b"\x80" + private_key + (b"\x01" if compressed else b"")
    return EncodeBase58Check(secret)


# secp256k1 domain parameters, used to validate candidates. Pure
# Python on purpose: the scanner only validates the rare magic-byte
# hits, so speed doesn't matter and there are no dependencies.
_SECP256K1_P = 2**256 - 2**32 - 977
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _point_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % _SECP256K1_P == 0:
            return None
        lam = 3 * x1 * x1 * pow(2 * y1, -1, _SECP256K1_P) % _SECP256K1_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _SECP256K1_P) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return x3, y3


def _point_mul(k, point=_SECP256K1_G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def derive_public_key(private_key, compressed):
    """Derive the secp256k1 public key for a 32-byte private key.

    Returns the SEC1 encoding: 33 bytes (02/03 prefix) when
    `compressed`, 65 bytes (04 prefix) otherwise. Returns None for a
    scalar of zero.
    """
    point = _point_mul(int.from_bytes(private_key, 'big'))
    if point is None:
        return None
    x, y = point
    if compressed:
        return bytes([0x02 + (y & 1)]) + x.to_bytes(32, 'big')
    return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def _is_valid_private_key(private_key):
    """True when the scalar is in secp256k1's valid range [1, n-1]."""
    k = int.from_bytes(private_key, 'big')
    return 0 < k < _SECP256K1_N


# Minimum Shannon entropy (bits per byte) for a 32-byte candidate
# with no public key to verify against. A real private key is 32
# uniform random bytes: H ~ 4.88 +/- 0.08, and P(H < 4.0) is under
# 1e-5, so this threshold essentially never rejects a real key while
# still discarding degenerate junk (zero/0xff fill, repeated
# patterns, counters, low-alphabet binary data), all of which sit
# well below 4.
_MIN_KEY_ENTROPY = 4.0


def _shannon_entropy(data):
    """Shannon entropy of `data` in bits per byte (0 to 8)."""
    if not data:
        return 0.0
    counts = {}
    for byte in data:
        counts[byte] = counts.get(byte, 0) + 1
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _rejection_reason(private_key, public_key):
    """Why a candidate can't be a real secp256k1 key, or None if it can.

    Returns a short human-readable reason: 'private key out of
    range', 'public key mismatch' or 'low entropy'.
    """
    k = int.from_bytes(private_key, 'big')
    if not 0 < k < _SECP256K1_N:
        return 'private key out of range'
    if public_key is not None:
        # An embedded public key decides: a match proves the key, a
        # mismatch disproves it, regardless of the entropy.
        if not _public_key_matches(private_key, public_key):
            return 'public key mismatch'
        return None
    # Without a public key, fall back to entropy: real key material
    # is uniformly random, false positives tend to be structured.
    if _shannon_entropy(private_key) < _MIN_KEY_ENTROPY:
        return 'low entropy'
    return None


def _public_key_matches(private_key, public_key):
    """True when `public_key` is the one belonging to `private_key`."""
    if public_key[0] == 0x04:
        compressed = False
    elif public_key[0] in (0x02, 0x03):
        compressed = True
    else:
        return False
    return derive_public_key(private_key, compressed) == public_key


def _read_tlv(data, offset):
    """Parse one DER TLV at `offset`.

    Return (tag, content_start, content_end), or None if the TLV is
    malformed or extends past the end of `data`.
    """
    if offset < 0 or offset + 2 > len(data):
        return None
    tag = data[offset]
    first_len = data[offset + 1]
    pos = offset + 2
    if first_len & 0x80:
        num_len = first_len & 0x7F
        if num_len == 0 or num_len > 4 or pos + num_len > len(data):
            return None
        length = int.from_bytes(data[pos:pos + num_len], 'big')
        pos += num_len
    else:
        length = first_len
    end = pos + length
    if end > len(data):
        return None
    return tag, pos, end


def _find_public_key(data, offset):
    """Find the public key following a private key in an ECPrivateKey.

    `offset` points just past the 32-byte private-key OCTET STRING.
    Walk the following sibling fields: skip the optional [0]
    parameters, then return the contents of the optional [1] BIT
    STRING public key (04 = uncompressed, 02/03 = compressed), or
    None if no usable public key is present.
    """
    while offset < len(data):
        parsed = _read_tlv(data, offset)
        if parsed is None:
            return None
        tag, start, end = parsed
        if tag == 0xA0:  # [0] parameters
            offset = end
            continue
        if tag == 0xA1:  # [1] public key BIT STRING
            bit_string = _read_tlv(data, start)
            if bit_string is None or bit_string[0] != 0x03:
                return None
            _, content_start, content_end = bit_string
            # First content byte is the unused-bits count, then the
            # public key itself begins with its format prefix.
            if content_end - content_start >= 2 and data[content_start] == 0:
                return data[content_start + 1:content_end]
            return None
        return None
    return None


def _compression_from_pubkey(public_key):
    """True for a compressed SEC1 public key, False for uncompressed."""
    if public_key is None:
        return None
    if public_key[0] == 0x04:
        return False
    if public_key[0] in (0x02, 0x03):
        return True
    return None


def _detect_compressed(data, offset):
    """Detect public-key compression after a private key.

    Return True/False, or None if no usable public key is present.
    """
    return _compression_from_pubkey(_find_public_key(data, offset))


import os
import shutil

def _format_bytes(size):
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if abs(size) < 1024.0:
            return f'{size:.2f} {unit}'
        size /= 1024.0
    return f'{size:.2f} PB'


def _format_duration(seconds):
    seconds = int(seconds)
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f'{hours}h{minutes:02d}m{secs:02d}s'
    if minutes:
        return f'{minutes}m{secs:02d}s'
    return f'{secs}s'


class ProgressBar:
    def __init__(self, total=None, desc='Scanning', initial=0, counters=None):
        self.total = total
        self.desc = desc
        self.processed = initial
        self.start_time = None
        self.last_update = 0
        self.initial = initial
        self.counters = counters
        self._last_len = 0

    def __enter__(self):
        self.start_time = time.time()
        self.last_update = time.time()
        self._render()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._render(force=True)
        if self._last_len:
            sys.stderr.write('\n')
            sys.stderr.flush()
            self._last_len = 0

    def clear(self):
        """Erase the bar line so other output can be written safely.

        Without this, a key printed to stdout lands at the end of the
        padded bar line and the next redraw (which starts with \\r)
        overwrites and cuts it.
        """
        if self._last_len:
            sys.stderr.write('\r' + ' ' * self._last_len + '\r')
            sys.stderr.flush()
            self._last_len = 0

    def update(self, n):
        self.processed += n
        now = time.time()
        if now - self.last_update >= 0.05 or (self.total and self.processed >= self.total):
            self.last_update = now
            self._render()

    def _format_bytes(self, size):
        return _format_bytes(size)

    def _render(self, force=False):
        if not sys.stderr.isatty():
            # Not a terminal (log file, pipe): a redrawn bar would
            # only interleave with the key stream.
            return
        elapsed = time.time() - self.start_time
        # Speed should reflect current session performance, not including skipped bytes
        session_processed = self.processed - self.initial
        speed = session_processed / elapsed if elapsed > 0 else 0
        speed_str = f'{self._format_bytes(speed)}/s'
        proc_str = self._format_bytes(self.processed)
        counters_str = ''
        if self.counters is not None:
            # F(ound) = every reported WIF, C(onfirmed) = validated
            # keys, R(ejected) = false positives.
            found, confirmed, rejected = self.counters()
            counters_str = f' keys: F{found} C{confirmed} R{rejected}'
        try:
            term_width = shutil.get_terminal_size((80, 20)).columns
        except Exception:
            term_width = 80
        if self.total and self.total > 0:
            pct = min(1.0, self.processed / self.total)
            total_str = self._format_bytes(self.total)
            remaining = self.total - self.processed
            eta = remaining / speed if speed > 0 else 0
            eta_h, rem = divmod(int(eta), 3600)
            eta_m, eta_s = divmod(rem, 60)
            eta_str = f'{eta_h:02d}:{eta_m:02d}:{eta_s:02d}' if eta_h else f'{eta_m:02d}:{eta_s:02d}'
            status = (f' {pct*100:5.1f}% [{proc_str}/{total_str}] '
                      f'{speed_str} ETA: {eta_str}')
            # 6 fixed columns: \r, ': ', '|', '|' and the two spaces.
            bar_len = max(5, term_width - len(self.desc) - len(status) -
                          len(counters_str) - 6)
            filled = int(bar_len * pct)
            bar = '█' * filled + '░' * (bar_len - filled)
            line = f'\r{self.desc}: |{bar}|{counters_str}{status}'
        else:
            line = (f'\r{self.desc}:{counters_str} {proc_str} ({speed_str})')
        line = line[:term_width].ljust(term_width)
        sys.stderr.write(line)
        sys.stderr.flush()
        self._last_len = len(line)


_SIZE_UNITS = {
    "": 1, "B": 1,
    "K": 1024, "KB": 1024,
    "M": 1024**2, "MB": 1024**2,
    "G": 1024**3, "GB": 1024**3,
    "T": 1024**4, "TB": 1024**4,
}

def parse_size(size_str):
    """Parse a byte size like ``1024``, ``1k``, ``500 MB`` or ``2G``.

    Suffixes are case-insensitive binary multiples: K/KB = 1024,
    M/MB = 1024**2, G/GB = 1024**3, T/TB = 1024**4. Returns 0 for
    empty or unparseable input.
    """
    if not size_str:
        return 0
    match = re.fullmatch(r'(\d+(?:\.\d+)?)\s*([KMGT]?B?)',
                         size_str.strip().upper())
    if not match:
        return 0
    number, unit = match.groups()
    return int(float(number) * _SIZE_UNITS[unit])

def _sector_size(fd):
    """Logical sector size for LBA numbers, 512 when unknown."""
    try:
        import fcntl
        import struct
    except ImportError:
        return _DEFAULT_SECTOR_SIZE
    try:
        # BLKSSZGET: 4Kn drives count 4096-byte LBAs, not 512.
        return struct.unpack('i', fcntl.ioctl(fd, 0x1268, b'\x00' * 4))[0]
    except OSError:
        return _DEFAULT_SECTOR_SIZE


def _scan_mmap(data, total_size, skip_bytes, emit_wifs, pbar, sector_size):
    """Scan an mmapped file or device in windows, one anchor pass each.

    The mapping makes the whole record visible at every anchor, so no
    block-overlap bookkeeping is needed; `readlength` only paces the
    progress bar.
    """
    pos = skip_bytes
    window_start = skip_bytes
    while window_start < total_size:
        window_end = min(window_start + readlength, total_size)
        # A match must lie entirely inside the searched slice, so
        # extend the window by the anchor length to catch anchors
        # straddling the edge; `pos` keeps it from being processed
        # twice.
        search_end = min(window_end + len(generic_magic) - 1, total_size)
        while True:
            start = max(pos, window_start)
            try:
                anchor = data.find(generic_magic, start, search_end)
            except OSError as exc:
                pbar.clear()
                raise OSError(
                    f"I/O error near LBA {start // sector_size}: {exc}"
                ) from exc
            if anchor == -1:
                break
            pos = anchor + 1
            key_offset = anchor + len(generic_magic)
            if key_offset + 32 > total_size:
                # Truncated at EOF: never emit a short, bogus key.
                continue
            # The bytes right before the anchor identify the specific
            # magic (if any), which fixes the compression flag.
            # Longest prefix first: the legacy magic's prefix ends
            # with the standalone one.
            compressed = None
            for prefix, flag in _magic_prefixes:
                if data[anchor - len(prefix):anchor] == prefix:
                    compressed = flag
                    break
            public_key = _find_public_key(data, key_offset + 32)
            if compressed is None:
                compressed = _compression_from_pubkey(public_key)
            emit_wifs(data[key_offset:key_offset + 32], compressed,
                      public_key)
        pbar.update(window_end - window_start)
        window_start = window_end


def _scan_stream(f, total_size, skip_bytes, emit_wifs, pbar, sector_size):
    """Scan a source that can't be mmapped (device, pipe) with reads.

    Read errors (bad sectors on a failing drive) are reported with
    their LBA and skipped over, backing off while the same area keeps
    failing, so a scan can make it past damage. Returns the number of
    read errors seen.
    """
    offset = skip_bytes
    if skip_bytes > 0:
        f.seek(skip_bytes)
    carry = b''
    errors = 0
    retry = sector_size

    def process(data, final):
        # Unless this is the end of the stream, leave the last
        # `_record_margin` bytes for the next read so records can't be
        # cut short; the next call re-reads them with more data.
        limit = len(data) if final else max(0, len(data) - _record_margin)
        pos = 0
        while True:
            anchor = data.find(generic_magic, pos, limit)
            if anchor == -1:
                return
            pos = anchor + 1
            key_offset = anchor + len(generic_magic)
            if key_offset + 32 > len(data):
                continue  # truncated at EOF
            compressed = None
            for prefix, flag in _magic_prefixes:
                if data[anchor - len(prefix):anchor] == prefix:
                    compressed = flag
                    break
            public_key = _find_public_key(data, key_offset + 32)
            if compressed is None:
                compressed = _compression_from_pubkey(public_key)
            emit_wifs(data[key_offset:key_offset + 32], compressed,
                      public_key)

    while True:
        try:
            chunk = f.read(readlength)
        except OSError as exc:
            # The record stream is broken here: flush what we have,
            # report where it happened, and resume after a growing
            # skip so one bad patch can't stop the whole scan.
            process(carry, True)
            carry = b''
            pbar.clear()
            sys.stderr.write(
                f"error: I/O error at LBA {offset // sector_size} "
                f"(byte {offset}): {exc}; skipping {_format_bytes(retry)}\n")
            sys.stderr.flush()
            errors += 1
            step = retry
            retry = min(retry * 2, readlength)
            offset += step
            try:
                f.seek(offset)
            except OSError:
                break
            pbar.update(step)
            continue
        if not chunk:
            process(carry, True)
            break
        retry = sector_size
        data = carry + chunk
        offset += len(chunk)
        process(data, len(chunk) < readlength)
        carry = data[-_record_margin:] if len(chunk) == readlength else b''
        pbar.update(len(chunk))
    return errors


def find_keys(filename, skip_bytes=0, on_key=None, on_false_positive=None,
              stats=None):
    """Scan `filename` for SEC1 EC private keys.

    Returns the set of WIF keys found, both the compressed and the
    uncompressed encoding for each private key. If `on_key` is given,
    it is called with each WIF as soon as the key is final, so callers
    can report keys while the scan is still running. Candidates that
    can't be a real secp256k1 key (scalar out of range, implausibly
    low Shannon entropy when there is no public key to check, or an
    embedded public key that doesn't match the private key) are
    reported to `on_false_positive` instead, along with the reason.

    If `stats` is a dict, it is updated in place with this file's
    contribution to `files`, `bytes`, `keys` and `false_positives`.
    """
    # WIFs are tracked separately by verdict: the same 32 bytes can
    # show up once in a corrupt record (false positive) and once in a
    # clean one (real key), and neither report should hide the other.
    # Both address forms of every key are reported, so the sets hold
    # pairs of WIFs; the counters below track distinct private keys.
    keys = set()
    false_keys = set()
    confirmed = set()
    rejected = set()

    def emit_wifs(private_key, compressed, public_key):
        reason = _rejection_reason(private_key, public_key)
        # Always offer both encodings: a key recovered from a damaged
        # record may have lost the public key that tells wallets which
        # address form to use. Report the detected form first.
        uncompressed_wif = private_key_to_wif(private_key, False)
        compressed_wif = private_key_to_wif(private_key, True)
        if compressed:
            wifs = (compressed_wif, uncompressed_wif)
        else:
            wifs = (uncompressed_wif, compressed_wif)
        for wif in wifs:
            if reason is None:
                if wif not in keys:
                    keys.add(wif)
                    if on_key is not None:
                        pbar.clear()
                        on_key(wif)
            elif wif not in false_keys and wif not in keys:
                false_keys.add(wif)
                if on_false_positive is not None:
                    pbar.clear()
                    on_false_positive(wif, reason)
        if reason is None:
            confirmed.add(private_key)
            rejected.discard(private_key)
        elif private_key not in confirmed:
            rejected.add(private_key)

    errors = 0
    with open(filename, "rb") as f:
        f.seek(0, os.SEEK_END)
        total_size = f.tell()
        f.seek(0)
        sector_size = _sector_size(f.fileno())

        # mmap is the fast path, but page faults on bad media surface
        # as SIGBUS, which can't be turned into an LBA. So it is only
        # used for regular files; devices (where read errors happen)
        # go through the read path, which sees them as OSError.
        data = None
        if total_size > 0 and stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            try:
                data = mmap.mmap(f.fileno(), total_size,
                                 access=mmap.ACCESS_READ)
            except (OSError, ValueError):
                data = None
        try:
            pbar = ProgressBar(
                total=total_size, desc=f"Scanning {filename}",
                initial=skip_bytes,
                counters=lambda: (len(confirmed) + len(rejected),
                                  len(confirmed), len(rejected)))
            with pbar:
                if data is not None:
                    # Sequential scan: let the kernel read ahead and
                    # drop pages behind us instead of thrashing the
                    # page cache.
                    madvise = getattr(data, 'madvise', None)
                    sequential = getattr(mmap, 'MADV_SEQUENTIAL', None)
                    if madvise is not None and sequential is not None:
                        try:
                            madvise(sequential)
                        except (OSError, ValueError):
                            pass
                    _scan_mmap(data, total_size, skip_bytes, emit_wifs,
                               pbar, sector_size)
                else:
                    errors = _scan_stream(f, total_size, skip_bytes,
                                          emit_wifs, pbar, sector_size)
        finally:
            if data is not None:
                data.close()

    if stats is not None:
        stats['files'] = stats.get('files', 0) + 1
        stats['bytes'] = (stats.get('bytes', 0) +
                          max(0, total_size - skip_bytes))
        stats['keys'] = stats.get('keys', 0) + len(confirmed)
        stats['false_positives'] = (stats.get('false_positives', 0) +
                                    len(rejected))
        stats['errors'] = stats.get('errors', 0) + errors
    return keys

def expand_glob(patterns):
    """Expand shell-style globs into matching paths.

    `patterns` may be a single pattern or an iterable of them (a shell
    may have expanded the glob already, in which case each argument is
    a plain path). Returns sorted matches, de-duplicated, or the
    original pattern when nothing matches so that a plain path (or a
    misspelled one) still reaches open() and reports the usual error.
    Supports ``**`` when the shell-style pattern asks for it.
    """
    if isinstance(patterns, str):
        patterns = [patterns]
    matches = []
    seen = set()
    for pattern in patterns:
        for path in sorted(glob.glob(pattern, recursive=True)) or [pattern]:
            if path not in seen:
                seen.add(path)
                matches.append(path)
    return matches

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Search for Bitcoin private keys in files/devices.")
    parser.add_argument("filename", nargs="+",
                        help="Files or devices to scan (globs are expanded)")
    parser.add_argument("--skip", nargs="+",
                        help="Amount of data to skip (e.g. 1G, 500M, 10k, or 100 GB)")
    parser.add_argument("-o", "--output",
                        help="Append found keys to this file as they are found "
                             "(rejected candidates go to OUTPUT.false)")

    args = parser.parse_args()

    skip_val = " ".join(args.skip) if args.skip else "0"
    skip_bytes = parse_size(skip_val)

    out = open(args.output, "a") if args.output else None
    false_out = open(args.output + ".false", "a") if args.output else None
    stats = {}
    start_time = time.time()
    try:
        def report(key):
            print(key, flush=True)
            if out is not None:
                out.write(key + "\n")
                out.flush()

        def report_false(key, reason):
            print(f"false positive ({reason}): {key}",
                  file=sys.stderr, flush=True)
            if false_out is not None:
                false_out.write(key + "\n")
                false_out.flush()

        for filename in expand_glob(args.filename):
            find_keys(filename, skip_bytes=skip_bytes, on_key=report,
                      on_false_positive=report_false, stats=stats)
    finally:
        if out is not None:
            out.close()
        if false_out is not None:
            false_out.close()
        elapsed = time.time() - start_time
        scanned = stats.get('bytes', 0)
        speed = scanned / elapsed if elapsed > 0 else 0
        print(f"\nScanned {stats.get('files', 0)} file(s), "
              f"{_format_bytes(scanned)} in {_format_duration(elapsed)} "
              f"({_format_bytes(speed)}/s)", file=sys.stderr)
        print(f"Found {stats.get('keys', 0)} key(s) and "
              f"{stats.get('false_positives', 0)} false positive(s)"
              + (f", {stats['errors']} I/O error(s)"
                 if stats.get('errors') else ""),
              file=sys.stderr)

if __name__ == "__main__":
    main()