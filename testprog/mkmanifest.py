#!/usr/bin/env python3
"""Build an easyos declarative manifest buffer (interface v0.1) (matches manifest/src/lib.rs).

Wire format (LE u64 words): [magic][version=3][n_services] then per service:
  [name_len][name pad8][path_len][path pad8][need u32][flags u64]
  [n_ifaces] n_ifaces x [(ty | arg<<32)] [elf_len]

Interfaces are declared EXPLICITLY (no integer role). For convenience a spec may
use `preset=NAME` (gpu/input/compositor/client/netclient/fetch/vmm/net) which the
tool expands into the exact interface list that `manifest::preset::NAME` holds —
the manifest on the wire still carries the explicit list, never a role number.
You can also give an explicit list: `ifaces=14,6:4,17,18` where `6:4` means
iface type 6 with arg 4 (comma-separated; the parser is key-aware so the commas
inside `ifaces=` are not mistaken for field separators).

Usage: mkmanifest.py OUT name=blk,path=/bin/blk,persist=1,preset=net ...
"""
import sys, struct
MAGIC = 0x4541_5359_4d46_5354
VERSION = 3
PATH_MARKER = (1 << 64) - 1

# Mirror of manifest::iface constants (single source of truth:
# userland/manifest/src/lib.rs `mod iface`). Keep this EXACTLY in sync —
# end to end verified by `--selfcheck`.
I = dict(NONE=0, GPU_DEVICE=1, FRAMEBUFFER_RW=2, DISPLAY_NOTIF_RECV=3, DISPLAY_NOTIF_SEND=4,
         INPUT_DEVICE=5, SCRATCH_PAGE_RW=6, INPUT_CFG_PAGE=7, INPUT_RING_RW=8, IRQ_NOTIF_RECV=9,
         INPUT_NOTIF_SEND=10, INPUT_NOTIF_RECV=11, CLIENT_EP_SEND=12, CLIENT_EP_RECV=13,
         NET_DEVICE=14, TCP_REQ_SEND=15, TCP_REP_RECV=16, TCP_REQ_RECV=17, TCP_REP_SEND=18,
         FS_CTL_PAGE_RW=19, FS_OPEN_SEND=20, BLK_DATA_RW=21, GUEST_RAM_REGION=22, DISK_REGION=23,
         ZONE_CFG_REGION=24, ZONE_ADMIN=25, SUBZONE_ADMIN=26,
         NET_SESSION_OPEN_RECV=27, NET_SESSION_OPEN_SEND=28, NET_SESSION=29,
         NET_POLICY_RECV=30, NET_POLICY_SEND=31,
         NET_LOCAL=32, NET_PUBLISH=33)

# tag -> stable WIRE NAME (manifest::IFACE_NAMES). puts the NAME on the wire, not
# the integer, so a manifest is readable and a third party never needs our tags.
NAME = {
    1:"gpu-device", 2:"framebuffer-rw", 3:"display-notif-recv", 4:"display-notif-send",
    5:"input-device", 6:"scratch-page-rw", 7:"input-cfg-page", 8:"input-ring-rw",
    9:"irq-notif-recv", 10:"input-notif-send", 11:"input-notif-recv",
    12:"client-ep-send", 13:"client-ep-recv",
    14:"net-device", 15:"tcp-req-send", 16:"tcp-rep-recv", 17:"tcp-req-recv", 18:"tcp-rep-send",
    19:"fs-ctl-page-rw", 20:"fs-open-send", 21:"blk-data-rw", 22:"guest-ram-region", 23:"disk-region",
    24:"zone-cfg-region", 25:"zone-admin", 26:"subzone-admin",
    27:"net-open-recv", 28:"net-open-send", 29:"net-session",
    30:"net-policy-recv", 31:"net-policy-send",
    32:"net-local", 33:"net-publish",
}
NAME2TAG = {v: k for k, v in NAME.items()}

def i(ty): return (ty, 0)
def ic(ty, arg): return (ty, arg)

# Mirror of manifest::preset (explicit interface lists).
PRESET = {
    "gpu": [i(I["GPU_DEVICE"]), i(I["SCRATCH_PAGE_RW"]), i(I["FRAMEBUFFER_RW"]), i(I["DISPLAY_NOTIF_RECV"])],
    "input": [i(I["INPUT_DEVICE"]), ic(I["SCRATCH_PAGE_RW"], 2), i(I["INPUT_CFG_PAGE"]),
              i(I["INPUT_RING_RW"]), i(I["IRQ_NOTIF_RECV"]), i(I["INPUT_NOTIF_SEND"])],
    "compositor": [i(I["FRAMEBUFFER_RW"]), i(I["INPUT_RING_RW"]), i(I["INPUT_NOTIF_RECV"]),
                   i(I["DISPLAY_NOTIF_SEND"]), i(I["CLIENT_EP_RECV"])],
    "client": [i(I["CLIENT_EP_SEND"])],
    "netclient": [i(I["TCP_REQ_SEND"]), i(I["TCP_REP_RECV"])],
    "fetch": [i(I["TCP_REQ_SEND"]), i(I["TCP_REP_RECV"]), i(I["FS_CTL_PAGE_RW"]), i(I["FS_OPEN_SEND"])],
    "vmm": [i(I["GUEST_RAM_REGION"]), i(I["DISK_REGION"]), i(I["FS_CTL_PAGE_RW"]), i(I["FS_OPEN_SEND"])],
    "net": [i(I["NET_DEVICE"]), ic(I["SCRATCH_PAGE_RW"], 4), i(I["TCP_REQ_RECV"]), i(I["TCP_REP_SEND"]),
            i(I["NET_SESSION_OPEN_RECV"]), i(I["NET_POLICY_RECV"])],
}

def align8(n): return (n + 7) & ~7

# Recognized spec keys. `ifaces=` is the only key whose VALUE contains commas, so
# a key-aware scan is required (a naive `split(",")` shatters `ifaces=22,23`).
_KEYS = ("name", "zone", "path", "need", "persist", "ifaces", "preset", "provides", "wants", "elf")

def parse_spec(spec):
    """Split a `k=v,k=v,...` spec into a dict, keeping commas inside `ifaces=`'s
    value (bug 2: the old parser split on ',' globally and crashed on multi-iface
    lists). Strategy: find each `KEY=` occurrence at a field boundary, and take the
    value up to the next recognized `KEY=` (or end)."""
    d = {}
    # Positions of "<key>=" at a boundary (start or after a comma).
    hits = []
    for k in _KEYS:
        needle = k + "="
        idx = 0
        while True:
            p = spec.find(needle, idx)
            if p < 0: break
            if p == 0 or spec[p - 1] == ",":
                hits.append((p, k))
                idx = p + len(needle)
            else:
                idx = p + len(needle)
    if not hits:
        # Bare "k=v" without a known key: fall back to single split (preserve old
        # behaviour for anything unexpected).
        k, v = spec.split("=", 1)
        return {k: v}
    hits.sort()
    for j, (p, k) in enumerate(hits):
        vstart = p + len(k) + 1
        vend = hits[j + 1][0] - 1 if j + 1 < len(hits) else len(spec)  # -1 drops the ','
        d[k] = spec[vstart:vend]
    return d

def parse_ifaces(sv):
    """Return a list of (tag, arg). `preset=` expands a bundle; `ifaces=` accepts
    stable NAMES (`fs-open-send,disk-region`) — the named contract — and ALSO numeric
    tags (`20,23`) for convenience, mapped to names for emission. Each token may
    carry `:arg` (`scratch-page-rw:4`)."""
    if "preset" in sv:
        return list(PRESET[sv["preset"]])
    if "ifaces" in sv and sv["ifaces"]:
        out = []
        for tok in sv["ifaces"].split(","):
            tok = tok.strip()
            if not tok: continue
            if ":" in tok:
                t, a = tok.split(":", 1)
                if t in ("net-publish", "33") and ":" in a:
                    e_, l_ = a.split(":", 1)
                    a = (int(e_) << 16) | int(l_)
                else:
                    a = int(a)
            else:
                t, a = tok, 0
            if t.isdigit():
                tag = int(t)
            else:
                if t not in NAME2TAG:
                    raise ValueError(f"unknown interface name '{t}' (known: {sorted(NAME2TAG)})")
                tag = NAME2TAG[t]
            out.append((tag, a))
        return out
    return []

def main(argv):
    out = argv[1]
    svcs = []
    zones = []
    args = argv[2:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--zone":
            # --zone name,cfg=/path,inmgr=name  (v3 zones section entry)
            spec = args[i + 1]; i += 2
            parts = spec.split(",")
            zn = parts[0].encode()
            kv = {}
            for p in parts[1:]:
                if "=" in p:
                    k, v = p.split("=", 1); kv[k] = v
            zones.append((zn, kv.get("cfg", "").encode(), kv.get("manager", "").encode()))
            continue
        svcs.append(parse_spec(a)); i += 1
    blob = bytearray()
    blob += struct.pack("<Q", MAGIC)
    blob += struct.pack("<Q", VERSION)
    blob += struct.pack("<Q", len(svcs))
    for sv in svcs:
        path = sv.get("path", sv.get("name", "")).encode()
        name = sv.get("name", path.decode() if path else "").encode()
        zone = sv.get("zone", "").encode()
        if len(zone) > 31: raise ValueError("zone name too long (max 31)")
        need = int(sv.get("need", "0"))
        persist = int(sv.get("persist", "0"))
        ifaces = parse_ifaces(sv)
        blob += struct.pack("<Q", len(name))
        blob += name + b"\0" * (align8(len(name)) - len(name))
        # v2: zone name (empty = root zone). Zones are a policy boundary (cap
        # isolation + own init subtree), not a kernel object.
        blob += struct.pack("<Q", len(zone))
        blob += zone + b"\0" * (align8(len(zone)) - len(zone))
        blob += struct.pack("<Q", len(path))
        blob += path + b"\0" * (align8(len(path)) - len(path))
        blob += struct.pack("<Q", need & 0xffffffff)
        blob += struct.pack("<Q", persist & 1)
        blob += struct.pack("<Q", len(ifaces))
        for (t, a) in ifaces:
            nm = NAME.get(t)
            if nm is None:
                raise ValueError(f"iface tag {t} has no wire name (not in NAME)")
            nb = nm.encode()
            blob += struct.pack("<Q", len(nb))
            blob += nb + b"\0" * (align8(len(nb)) - len(nb))
            blob += struct.pack("<Q", a & 0xffffffff)
        # provides / wants name lists (B-class named service sessions).
        for key in ("provides", "wants"):
            names = [x.strip().encode() for x in sv.get(key, "").split(",") if x.strip()]
            blob += struct.pack("<Q", len(names))
            for nb in names:
                blob += struct.pack("<Q", len(nb))
                blob += nb + b"\0" * (align8(len(nb)) - len(nb))
        # Inline ELF (initramfs-style): embed the image bytes so init needs no fs.
        if sv.get("elf"):
            data = open(sv["elf"], "rb").read()
            blob += struct.pack("<Q", len(data))
            blob += data + b"\0" * (align8(len(data)) - len(data))
        else:
            blob += struct.pack("<Q", PATH_MARKER)
    # v3 zones section
    blob += struct.pack("<Q", len(zones))
    for (zn, cfg, mgr) in zones:
        for b in (zn, cfg, mgr):
            blob += struct.pack("<Q", len(b))
            blob += b + b"\0" * (align8(len(b)) - len(b))
    open(out, "wb").write(blob)
    print(f"wrote {out}: {len(blob)} bytes, {len(svcs)} services")
    for sv in svcs:
        print(f"  name={sv.get('name',sv.get('path'))} path={sv.get('path',sv.get('name'))} ifaces={parse_ifaces(sv)}")


def selfcheck(lib_rs_path):
    """Verify this tool's I-table and PRESET bundles match the SINGLE SOURCE OF
    TRUTH (userland/manifest/src/lib.rs). This is the guard that would have caught
    bug 1 (a stale mirror that silently diverged when the fs iface became
    FS_OPEN_SEND=20 and type 21 was removed). Exit non-zero on any mismatch."""
    import re
    src = open(lib_rs_path).read()
    errs = []

    # 1) interface constants: `pub const NAME: u16 = <num>;` inside `mod iface`.
    body = src[src.find("pub mod iface"):]
    body = body[:body.find("pub mod preset")]
    rust_if = {}
    for m in re.finditer(r"pub const ([A-Z0-9_]+): u16 = (\d+);", body):
        rust_if[m.group(1)] = int(m.group(2))
    for name, val in rust_if.items():
        if I.get(name) != val:
            errs.append(f"iface {name}: tool={I.get(name)} rust={val}")
    for name in I:
        if name not in rust_if and I[name] != 0:
            errs.append(f"iface {name}: present in tool but NOT in rust")

    # 2) presets: parse each `pub const NAME: &[Iface] = &[ ... ];` list of
    #    i(I::X) / ic(I::X, n) and compare to the tool's expanded PRESET.
    pbody = src[src.find("pub mod preset"):]
    pbody = pbody[:pbody.find("pub const fn is_endpoint_iface")]
    rust_preset = {}
    for m in re.finditer(r"pub const ([A-Z_]+): &\[Iface\] = &\[(.*?)\];", pbody, re.S):
        pname, items = m.group(1), m.group(2)
        lst = []
        for im in re.finditer(r"i(?:c)?\(I::([A-Z0-9_]+)(?:\s*,\s*(\d+))?\)", items):
            lst.append((rust_if[im.group(1)], int(im.group(2)) if im.group(2) else 0))
        rust_preset[pname.lower()] = lst
    for pname, rust_list in rust_preset.items():
        tool_list = PRESET.get(pname)
        if tool_list != rust_list:
            errs.append(f"preset {pname}: tool={tool_list} rust={rust_list}")

    if errs:
        print("SELFCHECK FAIL:")
        for e in errs: print("  " + e)
        return 1

    # 3) round-trip: a multi-iface spec given as NAMES must resolve, and the
    #    numeric-tag form must still map to the same tags (bug 2 regression guard).
    d = parse_spec("name=v,path=/bin/v,ifaces=guest-ram-region,disk-region,fs-ctl-page-rw,fs-open-send")
    got = parse_ifaces(d)
    if got != [(22, 0), (23, 0), (19, 0), (20, 0)]:
        print(f"SELFCHECK FAIL: named multi-iface parse -> {got}")
        return 1
    d1 = parse_spec("name=v,path=/bin/v,ifaces=22,23,19,20")
    if parse_ifaces(d1) != got:
        print(f"SELFCHECK FAIL: numeric multi-iface parse -> {parse_ifaces(d1)}")
        return 1
    d2 = parse_spec("name=vmm,path=/bin/vmm,preset=vmm")
    if parse_ifaces(d2) != PRESET["vmm"]:
        print("SELFCHECK FAIL: preset=vmm expansion")
        return 1

    # 4) NAME table must match the Rust IFACE_NAMES exactly.
    nbody = src[src.find("pub const IFACE_NAMES"):]
    nbody = nbody[:nbody.find("];")]
    rust_names = {}
    for m in re.finditer(r'\(\s*"([a-z0-9-]+)"\s*,\s*iface::([A-Z0-9_]+)\s*\)', nbody):
        rust_names[m.group(2)] = m.group(1)
    for const, nm in rust_names.items():
        tag = rust_if[const]
        if NAME.get(tag) != nm:
            errs2 = f"name {const}({tag}): tool={NAME.get(tag)} rust={nm}"
            print("SELFCHECK FAIL:", errs2); return 1
    if len(rust_names) != len(NAME):
        print(f"SELFCHECK FAIL: NAME count tool={len(NAME)} rust={len(rust_names)}")
        return 1

    print(f"SELFCHECK OK: {len(rust_if)} ifaces, {len(rust_preset)} presets, "
          f"{len(rust_names)} names match; named+numeric+preset parse OK")
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--selfcheck":
        # Resolve the source of truth relative to this file (testprog/.. = kernel
        # repo root; the manifest crate lives in the sibling userland checkout).
        import os
        cand = sys.argv[2] if len(sys.argv) >= 3 else os.path.join(
            os.path.dirname(__file__), "..", "..", "easy-os-userland", "manifest", "src", "lib.rs")
        sys.exit(selfcheck(cand))
    main(sys.argv)
