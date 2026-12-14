#!/usr/bin/env python3
"""Build a 1 MiB easyfs v3 disk image (self-test disk).

Layout (identical to tools/mkfs.py — the single on-disk format now):
  sector 0: superblock + file table
    [0:8]   magic "EASYFS03"
    [8:16]  entry count (u64 LE)
    [16:]   entries, 64 bytes each: name[48], data_sector(u64)@48, length(u64)@56
            (length bit63 = directory flag)
  file data laid sequentially from sector 1.
"""
import os
import struct
import sys

SECTOR = 512
MAGIC = b"EASYFS03"
NAME_FIELD = 48
DSEC_OFF = 48
LEN_OFF = 56
ENTRY = 64
TABLE_OFF = 16
DIR_BIT = 1 << 63

# A deliberately >512-byte file (multi-sector) plus small ones, and a directory.
FILES = [
    ("/welcome.txt", b"hello from easyos fs\n", False),
    ("/caps.txt", b"capability filesystem\n", False),
    ("/zerocopy.txt", b"zero-copy data plane\n", False),
    # multi-sector (>2 KiB) so multi-sector reads can be tested.
    ("/big.txt", b"multi-sector file line one\n" + b"padding-" * 400, False),
    ("/bin", b"", True),  # a directory entry (DIR bit, no data)
]
_H = os.environ.get("EASY_HELLO_ELF")
if _H and os.path.exists(_H):
    FILES.append(("/bin/hello", open(_H, "rb").read(), False))
_M = os.environ.get("EASY_M3ARGV_ELF")
if _M and os.path.exists(_M):
    FILES.append(("/bin/m3argv", open(_M, "rb").read(), False))


def main(path):
    # Compute the data placement first so the table can be written once.
    data_start = (TABLE_OFF + len(FILES) * ENTRY + SECTOR - 1) // SECTOR
    placements = []
    cur = data_start
    for name, data, is_dir in FILES:
        placements.append((name, data, is_dir, cur))
        if not is_dir:
            cur += (len(data) + SECTOR - 1) // SECTOR
    total = max(cur, data_start)

    img = bytearray(total * SECTOR)
    img[0:8] = MAGIC
    struct.pack_into("<Q", img, 8, len(placements))
    for i, (name, data, is_dir, dsec) in enumerate(placements):
        off = TABLE_OFF + i * ENTRY
        nb = name.encode()[:NAME_FIELD]
        img[off:off + len(nb)] = nb
        struct.pack_into("<Q", img, off + DSEC_OFF, dsec)
        struct.pack_into("<Q", img, off + LEN_OFF, (DIR_BIT if is_dir else len(data)))
        if not is_dir and data:
            img[dsec * SECTOR: dsec * SECTOR + len(data)] = data

    with open(path, "wb") as f:
        f.write(img)
    print(f"wrote {path}: {len(img)} bytes, {len(placements)} entries (easyfs v3)")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "build/disk.img")
