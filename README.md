keyhunter
=========

A tool to recover lost bitcoin private keys from dead harddrives.

chmod +x keyhunter.py

./keyhunter.py /dev/sdc

./keyhunter.py /dev/sdc -o found_keys.txt

`-o` appends keys to the given file as they are found (the file is
never truncated, so repeated runs accumulate).

output should list found private keys in base58 key import format.

bitcoind importprivkey 5K????????????? yay

bitcoind getbalance

DONATIONS --> 1YAyBtCwvZqNF9umZTUmfQ6vvLQRTG9qG
