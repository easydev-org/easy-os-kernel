#!/usr/bin/env python3
"""ABI consistency check: easyrt must share the kernel's seL4 ABI definitions.

After the merge the ABI has a single source of truth (`abi/src/abi_consts.rs`
and `abi/src/abi_invocation.rs`), referenced by the kernel (`src/main.rs`
`#[path]`) and by easyrt (`easy-abi` crate). This script verifies that the
kernel and easyrt really point at the shared ABI and that easyrt still uses
only the seL4 syscall set (no easyos extension syscalls/objects).
"""
import os, re, sys

here = os.path.dirname(os.path.abspath(__file__))
rt = os.path.dirname(here)
kernel = os.path.dirname(rt)

bad = 0
# 1) kernel compiles the shared abi file via #[path]
main = open(os.path.join(kernel, "src", "main.rs")).read()
if "abi/src/abi_consts.rs" not in main:
    print("kernel src/main.rs does not include abi/src/abi_consts.rs"); bad += 1
# 2) easyrt depends on easy-abi crate (shared source)
cargo = open(os.path.join(rt, "Cargo.toml")).read()
if "easy-abi" not in cargo:
    print("easyrt Cargo.toml does not depend on easy-abi"); bad += 1
lib = open(os.path.join(rt, "src", "lib.rs")).read()
if "easy_abi" not in lib:
    print("easyrt src/lib.rs does not re-export easy_abi"); bad += 1
# 3) abi crate exists and has both constants + invocation labels
abi = os.path.join(kernel, "abi", "src")
for f in ("abi_consts.rs", "abi_invocation.rs"):
    if not os.path.isfile(os.path.join(abi, f)):
        print("missing shared abi file:", f); bad += 1
consts = open(os.path.join(abi, "abi_consts.rs")).read()
if 'include!("abi_invocation.rs")' not in consts:
    print("abi_consts.rs does not include abi_invocation.rs"); bad += 1

# 4) seL4 system calls present; easyos extension syscalls absent
syscalls = re.findall(r"pub const (SYS_[A-Z0-9_]+): i64 = (-?\d+);", consts)
want = {
    "SYS_CALL": -1, "SYS_REPLY_RECV": -2, "SYS_NBSEND_RECV": -3,
    "SYS_NBSEND_WAIT": -4, "SYS_SEND": -5, "SYS_NBSEND": -6, "SYS_RECV": -7,
    "SYS_NB_RECV": -8, "SYS_WAIT": -9, "SYS_NB_WAIT": -10, "SYS_YIELD": -11,
    "SYS_DEBUG_PUT_CHAR": -12, "SYS_DEBUG_HALT": -14, "SYS_SET_TLS_BASE": -33,
}
sc = dict((n, int(v)) for n, v in syscalls)
for n, v in want.items():
    if sc.get(n) != v:
        print("SYSCALL MISMATCH: %s kernel=%s expected=%d" % (n, sc.get(n), v)); bad += 1
for stale in ("SYS_LOG", "SYS_EXIT", "SYS_SLEEP", "SYS_SELF", "SYS_INVOKE",
              "SYS_CONSOLE_PUT", "SYS_NOTIFY", "SYS_WAIT_NOTIFY", "SYS_SENDV",
              "SYS_RECVV", "SYS_CALLV", "SYS_SPAWN"):
    if stale in sc:
        print("STALE easyos extension syscall in ABI:", stale); bad += 1

# 5) easyrt source itself must not reintroduce extension syscalls/objects
for f in ("lib.rs", "linux.rs", "error.rs"):
    src = open(os.path.join(rt, "src", f)).read()
    for stale in ("SYS_LOG", "SYS_EXIT", "SYS_SLEEP", "SYS_SELF", "SYS_INVOKE",
                  "SYS_CONSOLE_PUT", "SYS_NOTIFY", "SYS_SENDV", "SYS_RECVV",
                  "SYS_CALLV", "SYS_SPAWN", "SharedPage", "SharedRegion",
                  "named_slot", "NAMED_TABLE"):
        if re.search(r"\b" + re.escape(stale) + r"\b", src):
            print("STALE in easyrt/%s: %s" % (f, stale)); bad += 1

# 6) seL4 error codes are the seL4 numbering
errs = dict((n, int(v)) for n, v in re.findall(r"pub const (SE_[A-Z_]+): u64 = (\d+);", consts))
for n, v in (("SE_NO_ERROR", 0), ("SE_INVALID_ARGUMENT", 1), ("SE_INVALID_CAPABILITY", 2),
             ("SE_ILLEGAL_OPERATION", 3), ("SE_RANGE_ERROR", 4), ("SE_ALIGNMENT_ERROR", 5),
             ("SE_FAILED_LOOKUP", 6), ("SE_TRUNCATED_MESSAGE", 7), ("SE_DELETE_FIRST", 8),
             ("SE_REVOKE_FIRST", 9), ("SE_NOT_ENOUGH_MEMORY", 10)):
    if errs.get(n) != v:
        print("ERROR CODE MISMATCH: %s=%s expected=%d" % (n, errs.get(n), v)); bad += 1

if bad:
    print("ABI_CHECK_FAIL (%d problems)" % bad); sys.exit(1)
print("ABI_CHECK_PASS (%d syscalls checked, shared source abi/src/)" % len(want))
