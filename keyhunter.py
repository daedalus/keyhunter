#!/usr/bin/python

import binascii
import glob
import os
import hashlib
import time
import sys

# bytes to read at a time from file (10meg)
readlength=10*1024*1024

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

# Bytes to rewind at a block boundary so a magic/key split across
# blocks is rescanned whole in the following block. 512 comfortably
# covers a whole ECPrivateKey record (279 bytes in the largest known
# encoding), so the generic fallback also rescans the trailing [1]
# public-key field used for compression detection.
_overlap = 512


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


def _detect_compressed(data, offset):
    """Detect public-key compression after a private key.

    `offset` points just past the 32-byte private-key OCTET STRING in
    an ECPrivateKey. Walk the following sibling fields: skip the
    optional [0] parameters, then inspect the optional [1] BIT STRING
    public key (04 = uncompressed, 02/03 = compressed).

    Return True/False, or None if no usable public key is present.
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
                prefix = data[content_start + 1]
                if prefix == 0x04:
                    return False
                if prefix in (0x02, 0x03):
                    return True
            return None
        return None
    return None


import os
import shutil

class ProgressBar:
    def __init__(self, total=None, desc='Scanning', initial=0):
        self.total = total
        self.desc = desc
        self.processed = initial
        self.start_time = None
        self.last_update = 0
        self.initial = initial

    def __enter__(self):
        self.start_time = time.time()
        self.last_update = time.time()
        self._render()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._render(force=True)
        sys.stderr.write('\n')
        sys.stderr.flush()

    def update(self, n):
        self.processed += n
        now = time.time()
        if now - self.last_update >= 0.05 or (self.total and self.processed >= self.total):
            self.last_update = now
            self._render()

    def _format_bytes(self, size):
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if abs(size) < 1024.0:
                return f'{size:.2f} {unit}'
            size /= 1024.0
        return f'{size:.2f} PB'

    def _render(self, force=False):
        elapsed = time.time() - self.start_time
        # Speed should reflect current session performance, not including skipped bytes
        session_processed = self.processed - self.initial
        speed = session_processed / elapsed if elapsed > 0 else 0
        speed_str = f'{self._format_bytes(speed)}/s'
        proc_str = self._format_bytes(self.processed)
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
            status = f' {pct*100:5.1f}% [{proc_str}/{total_str}] {speed_str} ETA: {eta_str}'
            bar_len = max(10, term_width - len(self.desc) - len(status) - 5)
            filled = int(bar_len * pct)
            bar = '█' * filled + '░' * (bar_len - filled)
            line = f'\r{self.desc}: |{bar}|{status}'
        else:
            line = f'\r{self.desc}: {proc_str} ({speed_str})'
        sys.stderr.write(line[:term_width].ljust(term_width))
        sys.stderr.flush()


def parse_size(size_str):
    if not size_str:
        return 0
    units = {"B": 1, "KB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4}
    size_str = size_str.upper().strip()
    
    # Try to find which unit is at the end
    for unit, multiplier in units.items():
        if size_str.endswith(unit):
            try:
                number_part = size_str[:-len(unit)].strip()
                return int(float(number_part) * multiplier)
            except ValueError:
                continue
    try:
        return int(size_str)
    except ValueError:
        return 0

def find_keys(filename, skip_bytes=0, on_key=None):
    """Scan `filename` for SEC1 EC private keys.

    Returns the set of WIF keys found. If `on_key` is given, it is
    called with each WIF as soon as the key is final, so callers can
    report keys while the scan is still running.
    """
    # Candidates keyed by the absolute file offset of the private
    # key, so an occurrence rescanned after a block-boundary rewind
    # (or matched by several magics) is resolved once, preferring a
    # specific/detected compression flag over an unknown one.
    # Values are [private_key_bytes, compressed-or-None].
    candidates = {}

    def record_candidate(data, chunk_start, key_offset, compressed):
        if key_offset + 32 > len(data):
            # Truncated: either at EOF (not a full key) or split
            # across blocks (rescanned whole after the rewind below).
            # Never emit a short, bogus key.
            return
        absolute_offset = chunk_start + key_offset
        private_key = data[key_offset:key_offset + 32]
        existing = candidates.get(absolute_offset)
        if existing is None:
            candidates[absolute_offset] = [private_key, compressed]
        elif existing[1] is None and compressed is not None:
            existing[1] = compressed

    keys = set()

    def emit_wifs(private_key, compressed):
        if compressed is None:
            # Public-key encoding unknown (no [1] field): the scalar
            # alone doesn't determine the address form, so emit both.
            wifs = (private_key_to_wif(private_key, False),
                    private_key_to_wif(private_key, True))
        else:
            wifs = (private_key_to_wif(private_key, compressed),)
        for wif in wifs:
            if wif not in keys:
                keys.add(wif)
                if on_key is not None:
                    on_key(wif)

    def emit_finalized(before_offset):
        # A candidate at absolute offset X can only be revisited (and
        # its compression flag refined) by a block containing the
        # magic that starts before X. Once the scan has moved past X,
        # no future block can match it again, so its WIF is final.
        for absolute_offset in [o for o in candidates if o < before_offset]:
            private_key, compressed = candidates.pop(absolute_offset)
            emit_wifs(private_key, compressed)

    try:
        with open(filename, 'rb') as f:
            f.seek(0, os.SEEK_END)
            total_size = f.tell()
    except Exception:
        try:
            total_size = os.path.getsize(filename)
        except OSError:
            total_size = None

    with open(filename, "rb") as f:
        if skip_bytes > 0:
            f.seek(skip_bytes)

        file_pos = skip_bytes if skip_bytes > 0 else 0
        with ProgressBar(total=total_size, desc=f"Scanning {filename}", initial=skip_bytes) as pbar:
            # read through target file one block at a time
            while True:
                # Everything before this block can no longer be
                # rescanned by the overlap rewind: report it now.
                emit_finalized(file_pos)
                data = f.read(readlength)
                if not data:
                    break
                chunk_start = file_pos
                file_pos += len(data)
                pbar.update(len(data))

                # look in this block for keys: specific magics first
                for pattern, compressed in magics:
                    pos = 0
                    while True:
                        pos = data.find(pattern, pos)
                        if pos == -1:
                            break
                        record_candidate(data, chunk_start,
                                         pos + len(pattern), compressed)
                        pos += 1

                # generic fallback for other SEC1 encodings
                pos = 0
                while True:
                    pos = data.find(generic_magic, pos)
                    if pos == -1:
                        break
                    key_offset = pos + len(generic_magic)
                    record_candidate(
                        data, chunk_start, key_offset,
                        _detect_compressed(data, key_offset + 32))
                    pos += 1

                # are we at the end of the file?
                if len(data) == readlength:
                    # Make sure we didn't miss any keys at the end of
                    # the block. Never rewind a whole block or more,
                    # so scanning always makes forward progress.
                    file_pos -= min(_overlap, len(data) - 1)
                    f.seek(file_pos)

    # Flush whatever is left (the last block's candidates and any
    # keys in the final, non-rewound block).
    emit_finalized(float('inf'))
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
    parser.add_argument("--skip", nargs="+", help="Amount of data to skip (e.g. 100 GB, 500 MB, 10 KB)")
    parser.add_argument("-o", "--output",
                        help="Append found keys to this file as they are found")

    args = parser.parse_args()

    skip_val = " ".join(args.skip) if args.skip else "0"
    skip_bytes = parse_size(skip_val)

    out = open(args.output, "a") if args.output else None
    try:
        def report(key):
            print(key, flush=True)
            if out is not None:
                out.write(key + "\n")
                out.flush()

        for filename in expand_glob(args.filename):
            find_keys(filename, skip_bytes=skip_bytes, on_key=report)
    finally:
        if out is not None:
            out.close()

if __name__ == "__main__":
    main()