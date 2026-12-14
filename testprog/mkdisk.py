#!/usr/bin/env python3
"""Build a 1 MiB disk image with a tiny easyfs layout supporting multi-sector files.

Sector 0 (superblock + file table):
  [0:8]   magic "EASYFS01"
  [8:16]  file count (u64 LE)
  [16:]   file entries, 64 bytes each:
            name[32]
            data_sector (u64) at +32
            length      (u64) at +40

File data is laid out sequentially starting at sector 1; each file occupies
ceil(length/512) sectors (multi-sector supported).
"""
import struct, sys

SECTOR = 512
# A deliberately >512-byte file (3 sectors) plus small ones.
FILES = [
    ("welcome.txt", b"hello from easyos fs\n"),
    ("caps.txt", b"capability filesystem\n"),
    ("zerocopy.txt", b"zero-copy data plane\n"),
    # 4th file: multi-sector (>2 KiB) so multi-sector reads can be tested.
    ("big.txt", b"multi-sector file line one\n" + b"padding-" * 400),
]
import os
_H = os.environ.get("EASY_HELLO_ELF")
if _H and os.path.exists(_H):
    FILES.append(("/bin/hello", open(_H, "rb").read()))
_M = os.environ.get("EASY_M3ARGV_ELF")
if _M and os.path.exists(_M):
    FILES.append(("/bin/m3argv", open(_M, "rb").read()))

def main(path):
    img = bytearray(SECTOR)  # sector 0 superblock placeholder
    # superblock
    img[0:8] = b"EASYFS01"
    struct.pack_into("<Q", img, 8, len(FILES))
    cursector = 1
    for i, (name, content) in enumerate(FILES):
        entry = bytearray(64)
        nb = name.encode()[:31]
        entry[0:len(nb)] = nb
        struct.pack_into("<Q", entry, 32, cursector)
        struct.pack_into("<Q", entry, 40, len(content))
        img[16 + i*64: 16 + i*64 + 64] = entry
        # write data sector(s)
        off = cursector * SECTOR
        need = off + ((len(content) + SECTOR - 1)//SECTOR)*SECTOR
        if len(img) < need:
            img.extend(b"\x00" * (need - len(img)))
        img[off:off+len(content)] = content
        cursector += (len(content) + SECTOR - 1)//SECTOR
    if len(img) < 1024*1024:
        img.extend(b"\x00" * (1024*1024 - len(img)))
    with open(path, "wb") as f:
        f.write(img)
    print(f"wrote {path}: {len(img)} bytes, {len(FILES)} files")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "build/disk.img")
