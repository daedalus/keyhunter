#!/usr/bin/python

import binascii
import os
import hashlib
import time
import sys

# bytes to read at a time from file (10meg)
readlength=10*1024*1024

magic = b'\x01\x30\x82\x01\x13\x02\x01\x01\x04\x20'
magiclen = len(magic)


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

def find_keys(filename, skip_bytes=0):
    keys = set()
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
            
        with ProgressBar(total=total_size, desc=f"Scanning {filename}", initial=skip_bytes) as pbar:
            # read through target file one block at a time
            while True:
                data = f.read(readlength)
                if not data:
                    break
                pbar.update(len(data))

                # look in this block for keys
                pos = 0
                while True:
                    # find the magic number
                    pos = data.find(magic, pos)
                    if pos == -1:
                        break
                    key_offset = pos + magiclen
                    key_data = b"\x80" + data[key_offset:key_offset + 32]
                    keys.add(EncodeBase58Check(key_data))
                    pos += 1

                # are we at the end of the file?
                if len(data) == readlength:
                    # make sure we didn't miss any keys at the end of the block
                    f.seek(f.tell() - (32 + magiclen))
    return keys

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Search for Bitcoin private keys in files/devices.")
    parser.add_argument("filename", help="The file or device to scan")
    parser.add_argument("--skip", nargs="+", help="Amount of data to skip (e.g. 100 GB, 500 MB, 10 KB)")
    
    args = parser.parse_args()
    
    skip_val = " ".join(args.skip) if args.skip else "0"
    skip_bytes = parse_size(skip_val)

    keys = find_keys(args.filename, skip_bytes=skip_bytes)
    for key in keys:
        print(key)

if __name__ == "__main__":
    main()