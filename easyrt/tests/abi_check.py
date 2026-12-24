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

# 7) architecture invocation labels (x86 VTX/IOMMU/MMU, aarch64, riscv) are
#    present with the seL4 XML numbering, and the kernel enables VTX + IOMMU.
inv = open(os.path.join(abi, "abi_invocation.rs")).read()
arch_want = {
    "INV_X86PDPTMAP": 39, "INV_X86PDPTUNMAP": 40,
    "INV_X86VCPUREADMSR": 41, "INV_X86VCPUWRITEMSRS": 42,
    "INV_X86PAGEDIRECTORYMAP": 43, "INV_X86PAGEDIRECTORYUNMAP": 44,
    "INV_X86PAGETABLEMAP": 45, "INV_X86PAGETABLEUNMAP": 46,
    "INV_X86IOPAGETABLEMAP": 47, "INV_X86IOPAGETABLEUNMAP": 48,
    "INV_X86PAGEMAP": 49, "INV_X86PAGEUNMAP": 50,
    "INV_X86PAGEMAPIO": 51, "INV_X86PAGEGETADDRESS": 52,
    "INV_X86PAGEMAPEPT": 53,
    "INV_X86ASIDCONTROLMAKEPOOL": 54, "INV_X86ASIDPOOLASSIGN": 55,
    "INV_X86IOPORTCONTROLISSUE": 56,
    "INV_X86IOPORTIN8": 57, "INV_X86IOPORTOUT32": 62,
    "INV_X86IRQISSUEIRQHANDLERIOAPIC": 63, "INV_X86IRQISSUEIRQHANDLERMSI": 64,
    "INV_TCBSETEPTROOT": 65, "INV_X86VCPUSETTCB": 66,
    "INV_X86VCPUREADVMCS": 67, "INV_X86VCPUWRITEVMCS": 68,
    "INV_X86VCPUWRITEREGISTERS": 71,
    "INV_X86EPTPDPTMAP": 72, "INV_X86EPTPDPTUNMAP": 73,
    "INV_X86EPTPDMAP": 74, "INV_X86EPTPDUNMAP": 75,
    "INV_X86EPTPTMAP": 76, "INV_X86EPTPTUNMAP": 77,
    "INV_ARMPAGETABLEMAP": 44, "INV_ARMPAGETABLEUNMAP": 45,
    "INV_ARMPAGEMAP": 46, "INV_ARMPAGEUNMAP": 47,
    "INV_ARMPAGECLEAN_DATA": 48, "INV_ARMPAGEINVALIDATE_DATA": 49,
    "INV_ARMPAGECLEANINVALIDATE_DATA": 50, "INV_ARMPAGEUNIFY_INSTRUCTION": 51,
    "INV_ARMPAGEGETADDRESS": 52,
    "INV_ARMASIDCONTROLMAKEPOOL": 53, "INV_ARMASIDPOOLASSIGN": 54,
    "INV_ARMVCPUSETTCB": 55, "INV_ARMVCPUINJECTIRQ": 56,
    "INV_ARMVCPUREADREG": 57, "INV_ARMVCPUWRITEREG": 58,
    "INV_ARMVCPUACKVPPI": 59,
    "INV_ARMIRQISSUEIRQHANDLERTRIGGER": 60,
    "INV_ARMIRQISSUEIRQHANDLERTRIGGERCORE": 61,
    "INV_ARMVSPACECLEAN_DATA": 39, "INV_ARMVSPACEINVALIDATE_DATA": 40,
    "INV_ARMVSPACECLEANINVALIDATE_DATA": 41, "INV_ARMVSPACEUNIFY_INSTRUCTION": 42,
    "INV_ARMSMCCALL": 43,
    "INV_RISCVASIDPOOLASSIGN": 45,
}
inv_map = dict((n, int(v)) for n, v in re.findall(r"pub const (INV_[A-Z0-9_]+): u32 = (\d+);", inv))
for n, v in arch_want.items():
    if inv_map.get(n) != v:
        print("ARCH LABEL MISMATCH: %s kernel=%s expected=%d" % (n, inv_map.get(n), v)); bad += 1
# The kernel configuration mirror must keep VTX and IOMMU on (labels above
# assume both, per the audit reference config).
for flag in ("CONFIG_VTX: bool = true", "CONFIG_IOMMU: bool = true",
             "CONFIG_X86_64_VTX_64BIT_GUESTS: bool = true"):
    if flag not in consts:
        print("CONFIG MISMATCH: missing", flag); bad += 1
# easyrt linux mock cap_type_word must know the arch/vcpu/io cap tags.
lx = open(os.path.join(rt, "src", "linux.rs")).read()
m = re.search(r"unsafe fn cap_type_word\(k: u64\) -> u64 \{(.*?)\n\}", lx, re.S)
if not m:
    print("linux.rs mock cap_type_word not found"); bad += 1
else:
    body = m.group(1)
    for tag in ("K_ZOMBIE => 18", "K_EPT_PML4 => 29", "K_VCPU => 21",
                "K_IO_PORT => 19", "K_IO_PAGE_TABLE => 17", "K_IO_SPACE => 15"):
        if tag not in body:
            print("MOCK cap_type_word missing", tag); bad += 1
# easyrt must expose the ASIDPoolAssign wrapper used by init/easy-svc and the
# VCPU/EPT/VSpace arch labels must not have easyos-specific additions.
if "pub unsafe fn asid_pool_assign(" not in lib:
    print("easyrt missing asid_pool_assign wrapper"); bad += 1
# riscv must not define a VCPU object type (seL4 riscv has none).
if re.search(r"pub const OT_RISCV_VCPU\b", consts):
    print("STALE OT_RISCV_VCPU extension in ABI"); bad += 1

if bad:
    print("ABI_CHECK_FAIL (%d problems)" % bad); sys.exit(1)
print("ABI_CHECK_PASS (%d syscalls, %d arch labels checked, shared source abi/src/)" % (len(want), len(arch_want)))
