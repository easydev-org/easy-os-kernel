#!/usr/bin/env python3
"""trim_dtb.py IN OUT — validate an FDT and write it truncated to its totalsize.

QEMU's `-machine virt,dumpdtb=FILE` pads the blob out to a full page/large size but
sets the real length in the header (big-endian u32 at offset 4). `-device loader`
loads the whole file, so we trim to exactly `totalsize` to keep the pinned blob tidy
and to fail loudly if the magic is wrong.
"""
import struct
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: trim_dtb.py IN OUT", file=sys.stderr)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    d = open(src, "rb").read()
    if len(d) < 8:
        print("dtb too small", file=sys.stderr)
        return 1
    magic, totalsize = struct.unpack(">II", d[:8])
    if magic != 0xD00DFEED:
        print(f"bad FDT magic {magic:#x}", file=sys.stderr)
        return 1
    if totalsize > len(d):
        print(f"totalsize {totalsize} > file {len(d)}", file=sys.stderr)
        return 1
    open(dst, "wb").write(d[:totalsize])
    print(f"DTB ok: magic 0x{magic:x}, trimmed {len(d)} -> {totalsize} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
