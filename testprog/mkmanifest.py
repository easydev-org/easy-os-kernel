#!/usr/bin/env python3
"""Build an easyos declarative manifest buffer v3 (matches manifest/src/lib.rs).

Wire format (LE u64 words): [magic][version=3][n_services] then per service:
  [name_len][name pad8][path_len][path pad8][need u32][flags u64]
  [n_ifaces] n_ifaces x [(ty | arg<<32)] [elf_len]

Interfaces are declared EXPLICITLY (no integer role). For convenience a spec may
use `preset=NAME` (gpu/input/compositor/client/netclient/fetch/vmm/net) which the
tool expands into the exact interface list that `manifest::preset::NAME` holds —
the manifest on the wire still carries the explicit list, never a role number.
You can also give an explicit list: `ifaces=14,6:4,17,18` where `6:4` means
iface type 6 with arg 4.

Usage: mkmanifest.py OUT name=blk,path=/bin/blk,persist=1,preset=net ...
"""
import sys, struct
MAGIC = 0x4541_5359_4d46_5354
VERSION = 3
PATH_MARKER = (1 << 64) - 1

# Mirror of manifest::iface constants.
I = dict(NONE=0, GPU_DEVICE=1, FRAMEBUFFER_RW=2, DISPLAY_NOTIF_RECV=3, DISPLAY_NOTIF_SEND=4,
         INPUT_DEVICE=5, SCRATCH_PAGE_RW=6, INPUT_CFG_PAGE=7, INPUT_RING_RW=8, IRQ_NOTIF_RECV=9,
         INPUT_NOTIF_SEND=10, INPUT_NOTIF_RECV=11, CLIENT_EP_SEND=12, CLIENT_EP_RECV=13,
         NET_DEVICE=14, TCP_REQ_SEND=15, TCP_REP_RECV=16, TCP_REQ_RECV=17, TCP_REP_SEND=18,
         FS_CTL_PAGE_RW=19, FS_REQ_SEND=20, FS_REP_RECV=21, GUEST_RAM_REGION=22, DISK_REGION=23)

def i(ty): return (ty, 0)
def ic(ty, arg): return (ty, arg)

# Mirror of manifest::preset (explicit interface lists).
PRESET = {
    "gpu": [i(I["GPU_DEVICE"]), i(I["SCRATCH_PAGE_RW"]), i(I["FRAMEBUFFER_RW"]), i(I["DISPLAY_NOTIF_RECV"])],
    "input": [i(I["INPUT_DEVICE"]), i(I["SCRATCH_PAGE_RW"]), i(I["SCRATCH_PAGE_RW"]), i(I["INPUT_CFG_PAGE"]),
              i(I["INPUT_RING_RW"]), i(I["IRQ_NOTIF_RECV"]), i(I["INPUT_NOTIF_SEND"])],
    "compositor": [i(I["FRAMEBUFFER_RW"]), i(I["INPUT_RING_RW"]), i(I["INPUT_NOTIF_RECV"]),
                   i(I["DISPLAY_NOTIF_SEND"]), i(I["CLIENT_EP_RECV"])],
    "client": [i(I["CLIENT_EP_SEND"])],
    "netclient": [i(I["TCP_REQ_SEND"]), i(I["TCP_REP_RECV"])],
    "fetch": [i(I["TCP_REQ_SEND"]), i(I["TCP_REP_RECV"]), i(I["FS_CTL_PAGE_RW"]), i(I["FS_REQ_SEND"]), i(I["FS_REP_RECV"])],
    "vmm": [i(I["GUEST_RAM_REGION"]), i(I["DISK_REGION"]), i(I["FS_CTL_PAGE_RW"]), i(I["FS_REQ_SEND"]), i(I["FS_REP_RECV"])],
    "net": [i(I["NET_DEVICE"]), ic(I["SCRATCH_PAGE_RW"], 4), i(I["TCP_REQ_RECV"]), i(I["TCP_REP_SEND"])],
}

def align8(n): return (n + 7) & ~7

def parse_ifaces(sv):
    if "preset" in sv:
        return list(PRESET[sv["preset"]])
    if "ifaces" in sv and sv["ifaces"]:
        out = []
        for tok in sv["ifaces"].split(","):
            tok = tok.strip()
            if not tok: continue
            if ":" in tok:
                t, a = tok.split(":", 1); out.append((int(t), int(a)))
            else:
                out.append((int(tok), 0))
        return out
    return []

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
        ifaces = parse_ifaces(sv)
        blob += struct.pack("<Q", len(name))
        blob += name + b"\0" * (align8(len(name)) - len(name))
        blob += struct.pack("<Q", len(path))
        blob += path + b"\0" * (align8(len(path)) - len(path))
        blob += struct.pack("<Q", need & 0xffffffff)
        blob += struct.pack("<Q", persist & 1)
        blob += struct.pack("<Q", len(ifaces))
        for (t, a) in ifaces:
            blob += struct.pack("<Q", (t & 0xffff) | ((a & 0xffffffff) << 32))
        blob += struct.pack("<Q", PATH_MARKER)
    open(out, "wb").write(blob)
    print(f"wrote {out}: {len(blob)} bytes, {len(svcs)} services")
    for sv in svcs:
        print(f"  name={sv.get('name',sv.get('path'))} path={sv.get('path',sv.get('name'))} ifaces={parse_ifaces(sv)}")

if __name__ == "__main__":
    main(sys.argv)
