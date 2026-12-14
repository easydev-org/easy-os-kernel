#!/usr/bin/env python3
"""mkdisk.py — build the self-test disk as a SQUASHFS image (easyfs is retired).

The self-test fs server is now sqfs_rs (squashfs v4). This produces a matching
read-only squashfs disk with the same demo files the old easyfs image carried.
"""
import os, subprocess, sys, tempfile, shutil

FILES = {
    "welcome.txt": b"hello from easyos fs\n",
    "caps.txt": b"capability filesystem\n",
    "zerocopy.txt": b"zero-copy data plane\n",
    "big.txt": b"multi-sector file line one\n" + b"padding-" * 400,
}

def main(path):
    d = tempfile.mkdtemp()
    try:
        os.makedirs(os.path.join(d, "bin"), exist_ok=True)
        for name, data in FILES.items():
            open(os.path.join(d, name), "wb").write(data)
        h = os.environ.get("EASY_HELLO_ELF")
        if h and os.path.exists(h):
            shutil.copy(h, os.path.join(d, "bin", "hello"))
        subprocess.run(["mksquashfs", d, path, "-noappend", "-comp", "gzip", "-b", "4096"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    print(f"wrote {path}: squashfs ({os.path.getsize(path)} bytes)")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "build/disk.img")
