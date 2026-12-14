#!/usr/bin/env python3
"""Build a cpio 'newc' (070701) initramfs from a directory of files.
Pure-python (no cpio binary needed). Usage: mkcpiramfs.py OUT.cpio FILE:NAME ...
"""
import os, sys, struct

def entry(name, data, ino, mode=0o100644):
    namez = name.encode() + b"\0"
    hdr = b"070701"
    fields = [
        ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(namez), 0,
    ]
    for f in fields:
        hdr += b"%08X" % f
    out = hdr + namez
    out += b"\0" * ((4 - (len(out) % 4)) % 4)
    out += data
    out += b"\0" * ((4 - (len(data) % 4)) % 4)
    return out

def main(argv):
    out_path = argv[1]
    specs = argv[2:]
    blob = b""
    ino = 1
    for spec in specs:
        host, name = spec.split(":", 1) if ":" in spec else (spec, os.path.basename(spec))
        data = open(host, "rb").read()
        blob += entry(name, data, ino); ino += 1
    # TRAILER
    namez = b"TRAILER!!!\0"
    hdr = b"070701" + b"".join(b"%08X" % f for f in [0,0,0,0,1,0,0,0,0,0,0,len(namez),0])
    blob += hdr + namez
    blob += b"\0" * ((4 - (len(blob) % 4)) % 4)
    open(out_path, "wb").write(blob)
    print(f"wrote {out_path}: {len(blob)} bytes, {len(specs)} files")

if __name__ == "__main__":
    main(sys.argv)
