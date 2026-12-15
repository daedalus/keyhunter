keyhunter
=========

A tool to recover lost bitcoin private keys from dead harddrives.

chmod +x keyhunter.py

./keyhunter.py /dev/sdc

./keyhunter.py /dev/sdc -o found_keys.txt

`-o` appends keys to the given file as they are found (the file is
never truncated, so repeated runs accumulate). Candidates that fail
validation (private scalar out of secp256k1's range, implausibly low
Shannon entropy when there is no public key to check, or an embedded
public key that doesn't match the private key) are written to
`OUTPUT.false` instead, and announced on stderr with the reason
(out-of-range key, low entropy, or public key mismatch). For example
`-o file` puts real keys in `file` and false positives in `file.false`.

`--skip` starts scanning that many bytes into each file, useful for
resuming an interrupted run: `./keyhunter.py /dev/sdc --skip 1G`.
Sizes accept K/M/G/T suffixes (case-insensitive, 1024-based), so
`1k` is one kilobyte, `1M` one megabyte, `1G` one gigabyte; plain
byte counts and spaced forms like `100 GB` work too.

output should list found private keys in base58 key import format.

bitcoind importprivkey 5K????????????? yay

bitcoind getbalance

DONATIONS --> 1YAyBtCwvZqNF9umZTUmfQ6vvLQRTG9qG
