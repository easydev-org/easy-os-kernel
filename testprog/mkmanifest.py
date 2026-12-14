#!/usr/bin/env python3
"""Build an easyos declarative manifest buffer v2 (matches manifest/src/lib.rs).

Wire format (LE u64 words): [magic][version=2][n_services] then per service:
  [name_len][name pad8][path_len][path pad8][need u32][flags u64][elf_len]
  NAME = logical identity (used to diff generations); PATH = where the image lives
  in the rootfs capability. If elf_len == PATH_MARKER the image is loaded from PATH.

Usage: mkmanifest.py OUT name=blk,path=/bin/blk,need=0,persist=1,role=6 ...
"""
import sys, struct
MAGIC = 0x4541_5359_4d46_5354
VERSION = 2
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
        path = sv.get("path", sv.get("name", "")).encode()
        name = sv.get("name", path.decode() if path else "").encode()
        need = int(sv.get("need", "0"))
        persist = int(sv.get("persist", "0"))
        role = int(sv.get("role", "0"))
        blob += struct.pack("<Q", len(name))
        blob += name + b"\0" * (align8(len(name)) - len(name))
        blob += struct.pack("<Q", len(path))
        blob += path + b"\0" * (align8(len(path)) - len(path))
        blob += struct.pack("<Q", need & 0xffffffff)
        flags = (persist & 1) | ((role & 0xffffff) << 8)
        blob += struct.pack("<Q", flags)
        blob += struct.pack("<Q", PATH_MARKER)
    open(out, "wb").write(blob)
    print(f"wrote {out}: {len(blob)} bytes, {len(svcs)} services")
    for sv in svcs:
        print(f"  name={sv.get('name',sv.get('path'))} path={sv.get('path',sv.get('name'))} role={sv.get('role','0')}")

if __name__ == "__main__":
    main(sys.argv)
