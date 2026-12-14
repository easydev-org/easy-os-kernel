#!/usr/bin/env python3
"""Build an easyos declarative manifest buffer (matches manifest/src/lib.rs).

Wire format (LE u64 words): [magic][version][n_services] then per service:
  [name_len][name pad8][need u32][flags u64][elf_len]
  if elf_len == PATH_MARKER (u64::MAX): name IS the fs path, no elf payload.
  else: [elf bytes pad8].

Usage: mkmanifest.py OUT path=/bin/name,need=0,persist=1  path=... ...
"""
import sys, struct
MAGIC = 0x4541_5359_4d46_5354
VERSION = 1
PATH_MARKER = (1 << 64) - 1

def align8(n): return (n + 7) & ~7

def main(argv):
    out = argv[1]
    svcs = []
    for spec in argv[2:]:
        d = {}
        for kv in spec.split(","):
            k, v = kv.split("=", 1)
            d[k] = v
        svcs.append(d)
    blob = bytearray()
    blob += struct.pack("<Q", MAGIC)
    blob += struct.pack("<Q", VERSION)
    blob += struct.pack("<Q", len(svcs))
    for sv in svcs:
        name = sv["path"].encode()
        need = int(sv.get("need", "0"))
        persist = int(sv.get("persist", "0"))
        blob += struct.pack("<Q", len(name))
        blob += name + b"\0" * (align8(len(name)) - len(name))
        blob += struct.pack("<Q", need & 0xffffffff)
        role = int(sv.get("role", "0"))
        flags = (persist & 1) | ((role & 0xffffff) << 8)
        blob += struct.pack("<Q", flags)
        blob += struct.pack("<Q", PATH_MARKER)  # path service, no inline elf
    open(out, "wb").write(blob)
    print(f"wrote {out}: {len(blob)} bytes, {len(svcs)} services")

if __name__ == "__main__":
    main(sys.argv)
