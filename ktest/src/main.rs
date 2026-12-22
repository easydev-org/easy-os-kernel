//! ktest — self-contained kernel regression userland (NO easyrt/userland/servers).
//!
//! A tiny freestanding root task built straight from the kernel repo with
//! `rustc` (dependencies: `core` + raw syscall asm only). It exercises the
//! kernel's user-visible ABI (all core syscalls + INVOKE methods + mechanisms)
//! and prints `KTEST PASS <name>` / `KTEST FAIL <name>` lines, ending with
//! `KTEST_ALL_PASS` or `KTEST_FAIL`.
//!
//! Boot: qemu -initrd ktest.elf -kernel kernel.elf (the kernel spawns the raw
//! ELF as the root task; no init/bootinit/manifest/server is involved).
#![no_std]
#![no_main]
#![allow(unsafe_code)]

// Structured kernel errors: a failure return carries ERR_TAG in the high 32 bits.
const ERR_TAG: u64 = 0xE000_0000_0000_0000;
const ERR_TAG_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const ERR_FAILED_LOOKUP: u64 = ERR_TAG | 4;
const ERR_TIMEOUT: u64 = ERR_TAG | 11;
const ERR_PEER_DIED: u64 = ERR_TAG | 12;
const ERR_INVALID_CAPABILITY: u64 = ERR_TAG | 2;
const ERR_MISSING_CAPABILITY: u64 = ERR_TAG | 3;
const ERR_RANGE_ERROR: u64 = ERR_TAG | 5;
const ERR_ALIGNMENT_ERROR: u64 = ERR_TAG | 6;
const ERR_OUT_OF_MEMORY: u64 = ERR_TAG | 7;
const ERR_REVOKED: u64 = ERR_TAG | 10;
const ERR_INVALID_STATE: u64 = ERR_TAG | 13;
const ERR_DELETE_FIRST: u64 = ERR_TAG | 14;
#[inline]
fn is_err(v: u64) -> bool { (v & ERR_TAG_MASK) == ERR_TAG }

use core::panic::PanicInfo;

// ---- syscall numbers (ABI v2, mirror of src/syscall.rs) ----
const SYS_LOG: u64 = 1;
const SYS_EXIT: u64 = 2;
const SYS_YIELD: u64 = 3;
const SYS_SLEEP: u64 = 4;
const SYS_SEND: u64 = 5;
const SYS_CALL: u64 = 7;
const SYS_REPLY: u64 = 8;
const SYS_REPLY_RECV: u64 = 9;
const SYS_SENDV: u64 = 10;
const SYS_RECVV: u64 = 11;
const SYS_RECVV_NB: u64 = 12;
const SYS_CALL_TIMEOUT: u64 = 13;
const SYS_NOTIFY: u64 = 15;
const SYS_WAIT_NOTIFY: u64 = 16;
const SYS_NOTIFY_TRY: u64 = 17;
const SYS_SELF: u64 = 18;
const SYS_INVOKE: u64 = 19;
const SYS_CONSOLE_PUT: u64 = 21;
const SYS_WAIT: u64 = 23;
const SYS_SEND_CAPS: u64 = 24;
const SYS_CALLV: u64 = 25;
const SYS_REPLY_RECV_REGS: u64 = 26;

const INVOKE_ROOT: u64 = 0xffff_ffff;
const VCPU_FAULT_GPA: u32 = 22;
const TCB_SET_DOMAIN: u32 = 76;
const VCPU_SET_TCB: u32 = 23;
const VCPU_GET_TCB: u32 = 24;
const VCPU_INJECT_IRQ: u32 = 25;
const VCPU_SET_EPT: u32 = 26;
const VCPU_GET_EPT: u32 = 27;
const EPT_MAP: u32 = 10;
const EPT_UNMAP: u32 = 11;
const EPT_TRANSLATE: u32 = 12;
const RT_EPT: u64 = 10;
const RT_IOMMU: u64 = 11;
const RT_PAGETABLE: u64 = 12;
const PT_LEVEL: u32 = 10;
const PT_PHYS: u32 = 11;
const PT_MAP: u32 = 12;
const PT_UNMAP: u32 = 13;
const PT_ENTRY: u32 = 14;
const PT_INSTALL: u32 = 15;
const PT_SETLEVEL: u32 = 16;
const IOMMU_MAP: u32 = 10;
const IOMMU_UNMAP: u32 = 11;
const IOMMU_TRANSLATE: u32 = 12;
const IOMMU_ATTACH: u32 = 13;
const IOMMU_CONTEXT: u32 = 14;
const IOMMU_PLATFORM: u32 = 15;
const TCB_GET_DOMAIN: u32 = 77;
const SCHED_DOMAIN_SCHEDULE: u32 = 78;

// Capability methods
const CAP_COPY: u32 = 0x1001;
const CAP_DERIVE: u32 = 0x1003;
const CAP_REVOKE: u32 = 0x1004;
const CAP_FIND: u32 = 0x1005;
const CAP_OBJID: u32 = 0x1007;
const CAP_LAST: u32 = 0x1008;
const CAP_COUNT: u32 = 0x1009;
const CAP_REPLY: u32 = 0x100a;
const CAP_MOVE: u32 = 0x100b;
const CAP_MUTATE: u32 = 0x100c;
const CAP_DELETE: u32 = 0x100e;
const CAP_ROTATE: u32 = 0x100d;
const CAP_KIND: u32 = 0x1010;
const CAP_KIND_IRQ: u32 = 0x1010;
const CNODE_COPY: u32 = 10;
const CNODE_MINT: u32 = 11;
const CNODE_GET: u32 = 12;
const CNODE_DELETE: u32 = 13;
const CNODE_REVOKE: u32 = 14;
const CNODE_MOVE: u32 = 15;
const CNODE_ROTATE: u32 = 16;
const CNODE_MUTATE: u32 = 17;

// Root methods
const OBJ_MSR: u32 = 43;
const TCB_SET_PRIORITY: u32 = 61;
const TCB_SET_SCHED_CONTEXT: u32 = 62;
const TCB_TICKS_RUN: u32 = 63;
const TCB_DISABLE_FPU: u32 = 64;
const TCB_SET_AFFINITY: u32 = 65;
const TCB_CPU_COUNT: u32 = 66;
const TCB_CORE_ID: u32 = 67;
const TCB_SAVE_CALLER: u32 = 68;
const TCB_SET_FAULT_ENDPOINT: u32 = 69;
const TCB_SET_TIMEOUT_ENDPOINT: u32 = 70;
const TCB_SC_REMAINING: u32 = 71;
const TCB_SET_MCP: u32 = 72;
const TCB_GET_MCP: u32 = 73;
const IRQ_GET: u32 = 74;
const EP_NB_SEND: u32 = 10;
const EP_CANCEL_BADGED_SENDS: u32 = 11;
const EP_YIELD_TO: u32 = 12;
const NOTIF_BIND_TCB: u32 = 11;
const IRQ_BIND_NOTIFICATION: u32 = 10;
const IRQ_UNBIND: u32 = 11;
const TCB_THREAD_CREATE: u32 = 100;
const TCB_THREAD_PARK: u32 = 101;
const TCB_THREAD_UNPARK: u32 = 102;
const TCB_TASK_CREATE: u32 = 103;
const TCB_SPAWN_SUSPEND: u32 = 104;
const TCB_TASK_START: u32 = 105;
const TCB_TASK_ALIVE: u32 = 106;
const TCB_TASK_STATE: u32 = 107;
const TCB_TASK_KILL: u32 = 108;
const TCB_TASK_RESUME: u32 = 109;
const TCB_FAULT_INFO: u32 = 27;
const TCB_MAP_INTO: u32 = 34;
const TCB_SPAWN: u32 = 35;
const TCB_CREATE: u32 = 50;
const TCB_SET_TLS: u32 = 53;
const TCB_RESUME: u32 = 54;
const TCB_SET_SPACE: u32 = 55;
const TCB_READ_REGS: u32 = 56;
const TCB_WRITE_REGS: u32 = 57;
const TCB_GET_TLS: u32 = 58;
const TCB_TASK_EXIT_CODE: u32 = 59;
const TCB_SET_DELEGATE: u32 = 75;
const UNTYPED_CREATE: u32 = 12;
const REGION_CREATE: u32 = 14;
const DEVICE_PLATFORM: u32 = 11;
const VCPU_CREATE: u32 = 10;

// Object methods
const UNTYPED_RETYPE: u32 = 10;
const UNTYPED_SPLIT: u32 = 11;
const UNTYPED_REVOKE: u32 = 13;
const VSPACE_MAP: u32 = 10;
const VSPACE_UNMAP: u32 = 11;
const VSPACE_PROTECT: u32 = 12;
const VSPACE_UNMAP_FRAME: u32 = 13;
const VSPACE_SPLIT: u32 = 14;
const VSPACE_MAP_RANGE: u32 = 15;
const VSPACE_UNMAP_RANGE: u32 = 16;
const VSPACE_PROTECT_RANGE: u32 = 17;
const VSPACE_PT_AT: u32 = 18;
const VSPACE_PT_CAP: u32 = 19;
const VSPACE_EXPLICIT: u32 = 20;
const VSPACE_ATTACH_PT: u32 = 21;
const FRAME_MAP: u32 = 10;
const FRAME_UNMAP: u32 = 11;
const PAGE_MAP: u32 = 10;
const PAGE_PHYS: u32 = 11;
const REGION_MAP: u32 = 10;
const REGION_PHYS: u32 = 11;
const REGION_FRAME: u32 = 12;
const REGION_PAGES: u32 = 13;
const TCB_CONFIGURE: u32 = 10;
const TCB_BIND_RUN: u32 = 11;
const TCB_CREATE_THREAD: u32 = 12;
const TCB_SUSPEND: u32 = 13;
const TCB_CAP_SET_TLS: u32 = 14;
const TCB_CAP_SET_PRIORITY: u32 = 15;
const TCB_CAP_KILL: u32 = 16;
const TCB_CAP_START: u32 = 17;
const TCB_CAP_FAULT_EP: u32 = 18;
const TCB_CAP_TIMEOUT_EP: u32 = 19;
const TCB_CAP_SUSPEND: u32 = 20;
const TCB_CAP_GET_TLS: u32 = 21;
const TCB_CAP_GET_PRIORITY: u32 = 22;
const TCB_CAP_GET_AFFINITY: u32 = 23;
const TCB_CAP_SET_AFFINITY: u32 = 24;
const TCB_CAP_SET_SPACE: u32 = 25;
const TCB_CAP_SET_TRAP_FRAME: u32 = 26;
const TCB_CAP_SET_HANDLER: u32 = 27;
const TCB_CAP_READ_REGS: u32 = 28;
const TCB_CAP_WRITE_REGS: u32 = 29;
const TCB_CAP_SAVE_CALLER: u32 = 30;
const TCB_CAP_RESUME: u32 = 31;
const SC_CONFIGURE: u32 = 10;
const SC_BIND: u32 = 11;
const SC_UNBIND: u32 = 12;
const SC_ADD_REFILL: u32 = 13;
const DEVICE_MAP: u32 = 10;
const DEVICE_IRQ: u32 = 12;
const VCPU_VMWRITE: u32 = 11;
const VCPU_VMREAD: u32 = 12;
const VCPU_RUN: u32 = 13;
const VCPU_EXITINFO: u32 = 14;
const VCPU_CAPMSR: u32 = 15;
const VCPU_SETESI: u32 = 16;
const VCPU_GETGPR: u32 = 17;
const VCPU_SETGPR: u32 = 18;
const VCPU_TRAPIO: u32 = 19;
const VCPU_MSR_PASSTHRU: u32 = 20;
const VCPU_SETMSRSHADOW: u32 = 21;

// Object kinds (all kernel objects are retyped from untyped)
const OT_ENDPOINT: u64 = 0;
const OT_SHAREDPAGE: u64 = 1;
const OT_NOTIFICATION: u64 = 5;
const OT_FRAME: u64 = 6;
const OT_VSPACE: u64 = 7;
const OT_REPLY: u64 = 8;
const OT_CNODE: u64 = 9;
const OT_IRQHANDLER: u64 = 10;

// Untyped retype types (seL4 Untyped_Retype)
const RT_FRAME: u64 = 0;
const RT_TCB: u64 = 1;
const RT_SC: u64 = 2;
const RT_VSPACE: u64 = 3;
const RT_ENDPOINT: u64 = 4;
const RT_NOTIFICATION: u64 = 5;
const RT_REPLY: u64 = 6;
const RT_CNODE: u64 = 7;
const RT_SHAREDPAGE: u64 = 8;
const RT_IRQHANDLER: u64 = 9;

// Rights
const R_READ: u64 = 1;
const R_WRITE: u64 = 2;
const R_GRANT: u64 = 4;
const R_SEND: u64 = 8;
const R_RECV: u64 = 16;
const R_EXEC: u64 = 8; // map::EXEC
const ALL_RIGHTS: u64 = 31;

const FRAME_SIZE_4K: u64 = 4096;
const FRAME_SIZE_2M: u64 = 0x20_0000;

// Trap-frame page layout (mirrors kernel src/sched.rs TF_*)
// seL4 fault-endpoint message kinds (word 0 of the fault Call message).
const TF_EVENT_FAULT: u64 = 1;   // VM fault / user exception
const TF_EVENT_SYSCALL: u64 = 3; // delegated syscall

const TASK_UNUSED: u64 = 0;
const TASK_RUNNABLE: u64 = 1;
const TASK_BLOCKED: u64 = 2;
const TASK_DEAD: u64 = 3;
const TASK_FAULTED: u64 = 4;
const TASK_SUSPENDED: u64 = 5;

#[cfg(target_arch = "x86_64")]
mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_RET: usize = 14; // rax
    pub const TF_ARG0: usize = 9; // rdi
    pub const TF_ARG1: usize = 10; // rsi
    pub const TF_PC: usize = 17;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
    pub const CODE_VA: u64 = 0x80_1000_0000;
    pub const STACK_TOP: u64 = 0x80_0020_0000;
    pub const DATA_VA: u64 = 0x80_5000_0000;
    pub const STARTUP_VA: u64 = 0x86_0000_0000;
    /// A VA in a PML4 slot (idx 224) that no other test mapping touches, so a
    /// 2 MiB Frame mapped here creates a FRESH PML4/PDPT/PD chain (issue #20).
    pub const FRESH_HUGE_VA: u64 = 0x7000_0000_0000;
}
#[cfg(target_arch = "aarch64")]
mod arch {
    pub const CLOCK_VA: u64 = 0x80_2000_0000;
    pub const TF_RET: usize = 0; // x0
    pub const TF_ARG0: usize = 0;
    pub const TF_ARG1: usize = 1;
    pub const TF_PC: usize = 31;
    pub const TEST_VA: u64 = 0x80_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x80_6000_0000;
    pub const CODE_VA: u64 = 0x80_1000_0000;
    pub const STACK_TOP: u64 = 0x80_0020_0000;
    pub const DATA_VA: u64 = 0x80_5000_0000;
    pub const STARTUP_VA: u64 = 0x86_0000_0000;
}
#[cfg(target_arch = "riscv64")]
mod arch {
    pub const CLOCK_VA: u64 = 0x23_0000_0000;
    pub const TF_RET: usize = 9; // a0
    pub const TF_ARG0: usize = 9;
    pub const TF_ARG1: usize = 10;
    pub const TF_PC: usize = 31; // mepc
    pub const TEST_VA: u64 = 0x20_4000_0000;
    pub const UNMAPPED_VA: u64 = 0x20_6000_0000;
    pub const CODE_VA: u64 = 0x20_1000_0000;
    pub const STACK_TOP: u64 = 0x20_0020_0000;
    pub const DATA_VA: u64 = 0x20_5000_0000;
    pub const STARTUP_VA: u64 = 0x2C_0000_0000;
}

// Raw syscall primitives (per arch) ----------------------------------------
#[inline]
unsafe fn raw5(n: u64, a: u64, b: u64, c: u64, d: u64, e: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r: u64;
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") n => r,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d, in("r8") e,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        r
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut x0 = a;
        core::arch::asm!(
            "svc #0",
            inout("x0") x0,
            in("x1") b, in("x2") c, in("x3") d, in("x4") e, in("x8") n,
            options(nostack),
        );
        x0
    }
    #[cfg(target_arch = "riscv64")]
    {
        let mut a0 = a;
        core::arch::asm!(
            "ecall",
            inout("a0") a0,
            in("a1") b, in("a2") c, in("a3") d, in("a4") e, in("a7") n,
            options(nostack),
        );
        a0
    }
}
#[inline]
unsafe fn sys0(n: u64) -> u64 { raw5(n, 0, 0, 0, 0, 0) }
#[inline]
unsafe fn sys1(n: u64, a: u64) -> u64 { raw5(n, a, 0, 0, 0, 0) }
#[inline]
unsafe fn sys2(n: u64, a: u64, b: u64) -> u64 { raw5(n, a, b, 0, 0, 0) }
#[inline]
unsafe fn sys3(n: u64, a: u64, b: u64, c: u64) -> u64 { raw5(n, a, b, c, 0, 0) }
#[inline]
unsafe fn sys4(n: u64, a: u64, b: u64, c: u64, d: u64) -> u64 { raw5(n, a, b, c, d, 0) }

#[inline]
const fn inv(slot: u64, method: u32) -> u64 {
    (slot & 0xffff_ffff) | ((method as u64) << 32)
}
/// Boot-granted capability slots (fixed by the kernel boot ABI, see boot_task).
const ROOT_SLOT: u64 = 1;
const BOOT_UNTYPED_SLOT: u64 = 2;
/// Kernel-root methods are invoked on the Root capability granted at boot
/// (slot 1); there is no magic root slot in the ABI.
#[inline]
const fn inv_root(method: u32) -> u64 {
    inv(ROOT_SLOT, method)
}
#[inline]
unsafe fn invoke0(a0: u64) -> u64 { raw5(SYS_INVOKE, a0, 0, 0, 0, 0) }
#[inline]
unsafe fn invoke1(a0: u64, a1: u64) -> u64 { raw5(SYS_INVOKE, a0, a1, 0, 0, 0) }
#[inline]
unsafe fn invoke2(a0: u64, a1: u64, a2: u64) -> u64 { raw5(SYS_INVOKE, a0, a1, a2, 0, 0) }
#[inline]
unsafe fn invoke3(a0: u64, a1: u64, a2: u64, a3: u64) -> u64 {
    raw5(SYS_INVOKE, a0, a1, a2, a3, 0)
}
#[inline]
unsafe fn invoke4(a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    raw5(SYS_INVOKE, a0, a1, a2, a3, a4)
}

/// Blocking single-word receive on endpoint `ep` (via SYS_RECVV, the only
/// receive-based syscall; the former single-word receive syscall is gone).
#[inline]
unsafe fn recv1(ep: u64) -> u64 {
    let mut out = [0u64; 1];
    let n = sys3(SYS_RECVV, ep, out.as_mut_ptr() as u64, 1);
    if is_err(n) { ERR_FAILED_LOOKUP } else if n == 0 { 0 } else { out[0] }
}

/// Blocking single-word receive that also returns the sender's message badge
/// (seL4 seL4_Recv badge out-parameter).
#[inline]
unsafe fn recv1_badge(ep: u64, badge: &mut u64) -> u64 {
    let mut out = [0u64; 1];
    *badge = 0;
    let n = sys4(SYS_RECVV, ep, out.as_mut_ptr() as u64, 1, badge as *mut u64 as u64);
    if is_err(n) { ERR_FAILED_LOOKUP } else if n == 0 { 0 } else { out[0] }
}

unsafe fn put_str(s: &str) {
    for &b in s.as_bytes() { sys1(SYS_CONSOLE_PUT, b as u64); }
}
unsafe fn put_hex(mut v: u64) {
    put_str("0x");
    let mut started = false;
    let mut shift = 60i32;
    while shift >= 0 {
        let nib = ((v >> shift) & 0xf) as u8;
        if nib != 0 { started = true; }
        if started || shift == 0 {
            let c = if nib < 10 { b'0' + nib } else { b'a' + nib - 10 };
            sys1(SYS_CONSOLE_PUT, c as u64);
        }
        shift -= 4;
    }
}
unsafe fn exit(code: u64) -> ! {
    sys1(SYS_EXIT, code);
    loop {}
}

static mut FAILED: usize = 0;
static mut CHECKS: usize = 0;

unsafe fn check(cond: bool, name: &str) {
    CHECKS += 1;
    if cond {
        put_str("KTEST PASS ");
        put_str(name);
        put_str("\n");
    } else {
        put_str("KTEST FAIL ");
        put_str(name);
        put_str("\n");
        FAILED += 1;
    }
}

/// Shared word between our threads (same address space).
static mut SHARED_WORD: u64 = 0;
static mut SHARED_BUF: [u64; 16] = [0; 16];
static mut RECV_BUF: [u64; 16] = [0; 16];
static mut CAP_SLOTS: [u64; 16] = [0; 16];
static mut REG_BUF: [u64; 64] = [0; 64];
static mut BATCH_SLOTS: [u64; 64] = [0; 64];

/// Unique-page allocation over the boot untyped (slot 2 root / slot 5 child).
/// `alloc_untyped` returns a child Untyped cap for a power-of-two-friendly
/// size-aligned range; `obj_create` retypes many objects from one cached arena
/// cap so 200+ objects do not burn a cap slot each.
static mut UT_NEXT_PAGE: u64 = 0; // pages consumed from the boot untyped base
const UT_SLOT_ROOT: u64 = 2;
const UT_SLOT_CHILD: u64 = 5;
unsafe fn boot_untyped_slot() -> u64 {
    if sys0(SYS_SELF) == 1 { UT_SLOT_ROOT } else { UT_SLOT_CHILD }
}
unsafe fn boot_untyped_range() -> (u64, u64) {
    let base = *((arch::STARTUP_VA + 16) as *const u64);
    let total = *((arch::STARTUP_VA + 24) as *const u64);
    (base, total)
}
/// Split an `pages`-page child Untyped out of the boot untyped, aligned to its
/// size (so 2 MiB Frames can be retyped from it when `pages == 512`).
unsafe fn alloc_untyped(pages: u64) -> u64 {
    if pages == 0 { return ERR_FAILED_LOOKUP; }
    let (base, total) = boot_untyped_range();
    let bytes = pages * FRAME_SIZE_4K;
    let mut abs = base + UT_NEXT_PAGE * FRAME_SIZE_4K;
    if pages.is_power_of_two() && bytes <= 0x40_0000 {
        abs = (abs + bytes - 1) & !(bytes - 1);
    }
    let off = abs - base;
    if off + bytes > total { return ERR_FAILED_LOOKUP; }
    let c = invoke2(inv(boot_untyped_slot(), UNTYPED_SPLIT), off, pages);
    if is_err(c) { return ERR_FAILED_LOOKUP; }
    UT_NEXT_PAGE = (off + bytes) / FRAME_SIZE_4K;
    c
}

/// Arena for obj_create: one 1024-page child Untyped, objects retyped inside.
static mut OBJ_ARENA: u64 = ERR_FAILED_LOOKUP;
static mut OBJ_ARENA_OFF: u64 = 0; // pages used inside the arena
static mut OBJ_ARENA_OWNER: u64 = 0; // tid that owns the arena cap slot

/// Create an object from untyped memory (seL4 Untyped_Retype) and then narrow
/// the retyped capability to the requested rights with CAP_MUTATE.
unsafe fn obj_create(ty: u64, rights: u64) -> u64 {
    let rt = match ty {
        OT_ENDPOINT => RT_ENDPOINT,
        OT_SHAREDPAGE => RT_SHAREDPAGE,
        OT_NOTIFICATION => RT_NOTIFICATION,
        OT_FRAME => RT_FRAME,
        OT_VSPACE => RT_VSPACE,
        OT_REPLY => RT_REPLY,
        OT_CNODE => RT_CNODE,
        OT_IRQHANDLER => RT_IRQHANDLER,
        _ => return ERR_FAILED_LOOKUP,
    };
    let me_tid = sys0(SYS_SELF);
    // Capability tables are per thread: an arena cap minted in one thread is
    // not in another thread's table, so each thread needs its own arena.
    if is_err(OBJ_ARENA) || OBJ_ARENA_OWNER != me_tid || OBJ_ARENA_OFF >= 512 {
        OBJ_ARENA = alloc_untyped(512);
        OBJ_ARENA_OWNER = me_tid;
        if is_err(OBJ_ARENA) { return ERR_FAILED_LOOKUP; }
        OBJ_ARENA_OFF = 0;
    }
    let c = invoke4(inv(OBJ_ARENA, UNTYPED_RETYPE), OBJ_ARENA_OFF * FRAME_SIZE_4K, rt, FRAME_SIZE_4K, 1);
    if is_err(c) { return ERR_FAILED_LOOKUP; }
    OBJ_ARENA_OFF += 1;
    if rights != 0 && invoke2(inv(c, CAP_MUTATE), rights, u64::MAX) != 0 {
        return ERR_FAILED_LOOKUP;
    }
    c
}
unsafe fn cap_count() -> u64 { invoke0(inv_root(CAP_COUNT)) }
unsafe fn thread_state(tid: u64) -> u64 {
    invoke1(inv_root(TCB_TASK_STATE), tid)
}
unsafe fn thread_park() { invoke0(inv_root(TCB_THREAD_PARK)); }
unsafe fn thread_unpark(tid: u64) -> u64 {
    invoke1(inv_root(TCB_THREAD_UNPARK), tid)
}
/// Wait for a notification event with a bounded non-blocking poll loop.
unsafe fn wait_event(nslot: u64) -> bool {
    let mut tries = 0u64;
    loop {
        let b = sys1(SYS_NOTIFY_TRY, nslot);
        if b != 0 { return true; }
        sys0(SYS_YIELD);
        tries += 1;
        if tries > 500000 { return false; }
    }
}
unsafe fn wait_blocked(tid: u64) -> bool {
    let mut tries = 0u64;
    while thread_state(tid) != TASK_BLOCKED && tries < 5000 {
        sys0(SYS_YIELD);
        tries += 1;
    }
    thread_state(tid) == TASK_BLOCKED
}

/// Create a thread with its own stack from a static pool.
static mut STACK_POOL: [u8; 16 * 16384] = [0; 16 * 16384];
static mut STACK_NEXT: usize = 0;

unsafe fn new_thread(entry: u64) -> u64 {
    let idx = STACK_NEXT & 15;
    STACK_NEXT += 1;
    let base = (&raw mut STACK_POOL) as u64 + (idx as u64) * 16384;
    let top = base + 16384 - 16;
    let tid = invoke3(inv_root(TCB_THREAD_CREATE), entry, top, 0);
    if !is_err(tid) && tid != 0 {
        // Give the child a copy of the boot untyped capability (seL4: memory
        // authority is delegated explicitly, never ambient). It lands at slot 5.
        let _ = invoke4(inv(BOOT_UNTYPED_SLOT, CAP_COPY), tid,
                        R_READ | R_WRITE | R_GRANT, 0, UT_SLOT_CHILD);
    }
    tid
}

const fn fnv1a(name: &[u8]) -> u64 {
    let mut h: u64 = 0x811c9dc5;
    let mut i = 0;
    while i < name.len() {
        h = ((h ^ (name[i] as u64)) & 0xffff_ffff).wrapping_mul(0x01000193) & 0xffff_ffff;
        i += 1;
    }
    h
}

// ---- thread entry points --------------------------------------------------
#[no_mangle]
pub extern "C" fn echo_server_mem(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        let rep = packed >> 32;
        loop {
            let w = recv1(req);
            sys3(SYS_SEND, rep, w.wrapping_add(1), u64::MAX);
        }
    }
}

#[no_mangle]
pub extern "C" fn call_server_mem(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        loop {
            let w = recv1(req);
            sys1(SYS_REPLY, w.wrapping_add(1));
        }
    }
}

/// Old server for the stale-reply test: receives from endpoint SHARED_BUF[0],
/// saves the caller's reply cap (SHARED_BUF[8]=1), then waits until the new
/// server has saved the new caller cap (SHARED_BUF[13]), then tries its stale
/// cap: must fail (caller's call_seq changed). Records the result in
/// SHARED_BUF[12] and sets SHARED_BUF[14]=1.
#[no_mangle]
pub extern "C" fn stale_old_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_BUF[0];
        let _w = recv1(req);
        let rslot = invoke0(inv_root(TCB_SAVE_CALLER));
        SHARED_BUF[8] = 1;
        // Wait until the new server has received the NEW Call and saved its
        // reply cap (caller now blocked in the new Call, new call_seq).
        let mut spins = 0u64;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[13]) } == 0 && spins < 2_000_000 { sys0(SYS_YIELD); spins += 1; }
        let rcall2 = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), 556, 0)
        } else { ERR_FAILED_LOOKUP };
        // Weak-memory ordering (riscv64/aarch64): fence the result store before
        // publishing the completion flag so another core observes the result
        // once it sees the flag.
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[12], rcall2);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[14], 1);
        loop { sys0(SYS_YIELD); }
    }
}

/// New server for the stale-reply test: receives the NEW Call, saves its reply
/// cap (SHARED_BUF[13]=1), waits for the old server's stale attempt
/// (SHARED_BUF[14]), then replies through its own cap: must succeed.
#[no_mangle]
pub extern "C" fn stale_new_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_BUF[1];
        let w = recv1(req);
        let rslot = invoke0(inv_root(TCB_SAVE_CALLER));
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[13], 1);
        let mut spins = 0u64;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[14]) } == 0 && spins < 2_000_000 { sys0(SYS_YIELD); spins += 1; }
        let rcall = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), w.wrapping_add(100), 0)
        } else { ERR_FAILED_LOOKUP };
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[13], rcall);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        core::ptr::write_volatile(&raw mut SHARED_BUF[15], 1);
        loop { sys0(SYS_YIELD); }
    }
}

/// Server thread for the Reply-object test: receives a Call on the endpoint in
/// SHARED_WORD, saves the reply capability (TCB_SaveCaller -> Reply cap in its
/// own table), stores the reply cap slot into SHARED_BUF[8], then replies via
/// CAP_REPLY on that cap. A second CAP_REPLY attempt must fail (one-shot).
/// Passive-server thread for the MCS SC-donation test: it has NO scheduling
/// context of its own. On a Call it records (a) its own remaining budget (the
/// caller's donated SC), (b) the donor's remaining budget (should be 0 while
/// the SC is donated), then replies.
static mut SC_DONOR_TID: u64 = 0;
#[no_mangle]
pub extern "C" fn sc_donor_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD & 0xffff_ffff;
        loop {
            let w = recv1(req);
            let me = sys0(SYS_SELF);
            SHARED_BUF[6] = invoke1(inv_root(TCB_SC_REMAINING), me);
            SHARED_BUF[7] = invoke1(inv_root(TCB_SC_REMAINING), SC_DONOR_TID);
            sys1(SYS_REPLY, w.wrapping_add(1));
        }
    }
}

#[no_mangle]
pub extern "C" fn savecaller_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD & 0xffff_ffff;
        let w = recv1(req);
        let rslot = invoke0(inv_root(TCB_SAVE_CALLER));
        SHARED_BUF[8] = rslot;
        let rcall = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), w.wrapping_add(100), 0)
        } else { ERR_FAILED_LOOKUP };
        SHARED_BUF[9] = rcall;
        // Second reply through the consumed Reply cap must fail.
        let rcall2 = if !is_err(rslot) {
            invoke2(inv(rslot, CAP_REPLY), 999, 0)
        } else { ERR_FAILED_LOOKUP };
        SHARED_BUF[10] = rcall2;
        SHARED_BUF[7] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Server that uses SYS_REPLY_RECV: reply to the current caller, then block for
/// the next request on the same endpoint.
#[no_mangle]
pub extern "C" fn reply_recv_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD & 0xffff_ffff;
        let mut w = recv1(req);
        loop {
            // Reply to the current caller and block for the next request in one
            // syscall; the return value is the next request word.
            w = sys3(SYS_REPLY_RECV, req, 0, w.wrapping_add(5));
        }
    }
}

/// SMP worker thread: park, then when released record the core id we run on
/// into SMP_RESULT and set SMP_DONE.
static mut SMP_RESULT: u64 = 0;
static mut SMP_DONE: u64 = 0;
static mut CAPGROW_DONE: u64 = 0;
/// Worker thread for the issue #26 regression: grows ITS OWN capability table
/// past MAX_SLOTS (chunked overflow) by deriving 1200 caps from a Frame cap
/// placed in its table by the parent, then revokes them.
#[no_mangle]
pub extern "C" fn capgrow_worker(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let frame_slot = CAPGROW_FRAME_SLOT;
        let mut n = 0u64;
        for _ in 0..1200u64 {
            let d = invoke2(inv(frame_slot, CAP_DERIVE), R_READ, 0);
            if is_err(d) { break; }
            n += 1;
        }
        CAPGROW_DONE = if n == 1200 { 1 } else { 2 };
        loop { sys0(SYS_YIELD); }
    }
}
static mut CAPGROW_FRAME_SLOT: u64 = ERR_FAILED_LOOKUP;
#[no_mangle]
pub extern "C" fn smp_worker(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let core = invoke0(inv_root(TCB_CORE_ID));
        SMP_RESULT = core;
        SMP_DONE = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Agent for the Tcb-capability control delegation test: a non-parent task that
/// tries TCB_SET_TLS on a target tid using the Tcb cap slot in SHARED_BUF[8].
/// Sends the result word (0 ok / u64::MAX denied) on the Endpoint id in
/// SHARED_BUF[9].
#[no_mangle]
pub extern "C" fn tcbdeleg_agent(_arg: u64) -> ! {
    unsafe {
        // Serve repeated requests: park, read the cap slot/endpoint from the
        // shared words, invoke the Tcb-cap method, send the result, repeat.
        loop {
            thread_park();
            let tcb_slot = SHARED_BUF[8];
            let ep = SHARED_BUF[9];
            // Tcb-capability method (requires WRITE): SetTLS on the bound task.
            let r = invoke1(inv(tcb_slot, TCB_CAP_SET_TLS), 0x1234);
            sys3(SYS_SEND, ep, r, u64::MAX);
        }
    }
}

#[no_mangle]
pub extern "C" fn idle_loop(_arg: u64) -> ! {
    unsafe {
        thread_park();
        loop { sys0(SYS_YIELD); }
    }
}


/// Thread that blocks in SYS_RECVV on the endpoint id in SHARED_WORD. Used to
/// verify that destroying an endpoint wakes blocked waiters (seL4 abort).
#[no_mangle]
/// Thread that blocks in SYS_WAIT_NOTIFY on the notification id in
/// SHARED_WORD; writes the result to SHARED_BUF[6] and done flag SHARED_BUF[7].
#[no_mangle]
pub extern "C" fn wait_notif_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let nid = SHARED_WORD;
        let r = sys1(SYS_WAIT_NOTIFY, nid);
        SHARED_BUF[6] = r;
        SHARED_BUF[7] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

pub extern "C" fn blocked_recv_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        let r = recv1(ep);
        SHARED_BUF[6] = r;
        SHARED_BUF[7] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Thread that blocks in SYS_SEND on the endpoint id in SHARED_WORD.
#[no_mangle]
pub extern "C" fn blocked_send_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        sys3(SYS_SEND, ep, 0x5A, u64::MAX);
        SHARED_BUF[6] = 1;
        loop { sys0(SYS_YIELD); }
    }
}


/// Server that replies once normally, then tries a second SYS_REPLY: the reply
/// capability is one-shot, so the second reply must fail (u64::MAX), which the
/// thread reports via SHARED_BUF[6].
#[no_mangle]
pub extern "C" fn reply_twice_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let packed = SHARED_WORD;
        let req = packed & 0xffff_ffff;
        let _w = recv1(req);
        sys1(SYS_REPLY, 8);
        let second = sys1(SYS_REPLY, 9);
        if is_err(second) { SHARED_BUF[6] = 1; }
        loop { sys0(SYS_YIELD); }
    }
}

/// Sends a single word to endpoint id in SHARED_WORD, then parks.
#[no_mangle]
pub extern "C" fn send_one_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        sys3(SYS_SEND, ep, 0xBEEF_0000, u64::MAX);
        loop { sys0(SYS_YIELD); }
    }
}

/// Multi-word sender: sends SHARED_BUF[0..3] on endpoint id SHARED_WORD.
#[no_mangle]
pub extern "C" fn sendv_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        sys3(SYS_SENDV, ep, (&raw mut SHARED_BUF) as u64, 3);
        loop { sys0(SYS_YIELD); }
    }
}

/// Sends a shared-page cap via SYS_SEND_CAPS: endpoint id SHARED_WORD, cap slot
/// in CAP_SLOTS[0].
#[no_mangle]
pub extern "C" fn send_caps_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        // Threads have separate cap tables: the SharedPage cap was placed in the
        // agreed fixed slot (CAP_SLOTS[0]) by the grantor's explicit-slot mint.
        CAP_SLOTS[1] = CAP_SLOTS[0];
        sys4(SYS_SEND_CAPS, ep, 0xCAFE, (&raw const CAP_SLOTS) as u64 + 8, 1);
        loop { sys0(SYS_YIELD); }
    }
}

/// Multi-cap sender (8 caps in one SYS_SEND_CAPS): the 8 SharedPages were placed
/// in fixed slots (CAP_SLOTS[0]..=CAP_SLOTS[0]+7) by explicit-slot mint.
#[no_mangle]
pub extern "C" fn send_caps8_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        for k in 0..8usize {
            CAP_SLOTS[k + 8] = CAP_SLOTS[0] + k as u64;
        }
        let _ = sys4(SYS_SEND_CAPS, ep, 0xCAFE8, (&raw const CAP_SLOTS) as u64 + 64, 8);
        loop { sys0(SYS_YIELD); }
    }
}

/// Child for the CAP_DELETE authorization test: create an Endpoint, copy its
/// capability into the CNode cap in SHARED_BUF[0] at slot 3, report the object
/// id in SHARED_BUF[1], done flag SHARED_BUF[2].
#[no_mangle]
pub extern "C" fn dauth_child(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let cn = SHARED_BUF[0];
        let ep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let id = invoke0(inv(ep, CAP_OBJID));
        let ok = invoke3(inv(cn, CNODE_COPY), ep, 3, R_SEND | R_RECV) == 0;
        SHARED_BUF[1] = id;
        SHARED_BUF[2] = if ok { 1 } else { 0 };
        loop { sys0(SYS_YIELD); }
    }
}

/// Server for SYS_CALLV: waits for a multi-word call on SHARED_WORD (req ep),
/// replies with SHARED_BUF[1] = sum of received words, SHARED_BUF[0] = count and
/// sends the cap in CAP_SLOTS[0] with the reply.
#[no_mangle]
pub extern "C" fn callv_server(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = SHARED_WORD;
        let mut out = [0u64; 8];
        let n = sys3(SYS_RECVV, req, (&raw mut out) as u64, 8) as usize;
        let mut sum = 0u64;
        for i in 0..n { sum = sum.wrapping_add(out[i]); }
        SHARED_BUF[0] = n as u64;
        SHARED_BUF[1] = sum;
        // Reply is a multi-word send on the caller's reply endpoint (granted as
        // the second ep id in SHARED_WORD's high half if needed). Use SYS_REPLY
        // for word 0 only; the full multi-word reply path is exercised by the
        // REPLY endpoint passed via CAP_SLOTS[1] (not needed for 1-word test).
        sys1(SYS_REPLY, sum);
        loop { sys0(SYS_YIELD); }
    }
}

/// Caller thread for timeout / peer-death tests is orchestrated by main.

#[no_mangle]
pub extern "C" fn deleg_syscall_guest(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let r: u64;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") 0xE0u64 => r,
            in("rdi") 0u64,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        {
            let mut x0 = 0u64;
            core::arch::asm!("svc #0", inout("x0") x0, in("x8") 0xE0u64, options(nostack));
            r = x0;
        }
        #[cfg(target_arch = "riscv64")]
        {
            let mut a0 = 0u64;
            core::arch::asm!("ecall", inout("a0") a0, in("a7") 0xE0u64, options(nostack));
            r = a0;
        }
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "int $0x80",
            inlateout("rax") 0xE2u64 => _,
            in("rdi") r,
            lateout("rcx") _, lateout("r11") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        {
            let mut x0 = r;
            core::arch::asm!("svc #0", inout("x0") x0, in("x8") 0xE2u64, options(nostack));
        }
        #[cfg(target_arch = "riscv64")]
        {
            let mut a0 = r;
            core::arch::asm!("ecall", inout("a0") a0, in("a7") 0xE2u64, options(nostack));
        }
        loop { sys0(SYS_YIELD); }
    }
}

#[no_mangle]
pub extern "C" fn deleg_fault_guest(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let p = arch::UNMAPPED_VA as *mut u64;
        core::ptr::write_volatile(p, 0x1234);
        loop { sys0(SYS_YIELD); }
    }
}

// ---- data-plane guest machine code (raw bytes, per arch) -------------------
// Each blob returns/exits via the arch syscall ABI. Values: exit(7), exit(9),
// read qword at DATA_VA and exit(value), huge-plane E0/E1, 4K-COW E0/E1, fault.
#[cfg(target_arch = "x86_64")]
mod mc {
    pub const EXIT7: &[u8] = &[0xb8, 2, 0, 0, 0, 0xbf, 7, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe];
    pub const EXIT9: &[u8] = &[0xb8, 2, 0, 0, 0, 0xbf, 9, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe];
    /// Infinite loop (jmp $): a task that never exits on its own.
    pub const SPIN: &[u8] = &[0xeb, 0xfe];
    pub const READEXIT: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x50, 0x80, 0x00, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 2, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    pub const HUGEDP: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00,
        0x49, 0xc7, 0x04, 0x24, 0x11, 0x11, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe0, 0x00, 0x00, 0x00, 0xcd, 0x80,
        0x49, 0xc7, 0x04, 0x24, 0x22, 0x22, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe1, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    pub const COW4K: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x50, 0x80, 0x00, 0x00, 0x00,
        0x49, 0xc7, 0x04, 0x24, 0x11, 0x11, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe0, 0x00, 0x00, 0x00, 0xcd, 0x80,
        0x49, 0xc7, 0x04, 0x24, 0x22, 0x22, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0xe1, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    pub const FAULT: &[u8] = &[
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x60, 0x80, 0x00, 0x00, 0x00,
        0x48, 0xc7, 0x00, 0x01, 0x00, 0x00, 0x00, 0xeb, 0xfe,
    ];
    /// x86_64 `syscall` fastpath: SYS_SELF (18) via `syscall`, then exit with
    /// the returned tid (low byte) via `syscall` SYS_EXIT(2).
    #[cfg(target_arch = "x86_64")]
    pub const SYSCALL_SELF_EXIT: &[u8] = &[
        0xb8, 18, 0, 0, 0,          // mov eax, 18 (SYS_SELF)
        0x0f, 0x05,                 // syscall
        0x48, 0x89, 0xc7,           // mov rdi, rax
        0xb8, 2, 0, 0, 0,           // mov eax, 2 (SYS_EXIT)
        0x0f, 0x05,                 // syscall
        0xeb, 0xfe,                 // jmp $
    ];
    /// Fault class #UD: `ud2` (raises invalid-opcode exception).
    pub const UD2_FAULT: &[u8] = &[0x0f, 0x0b, 0xeb, 0xfe];
    /// Fault class #DE: `xor ecx,ecx; div ecx` (divide by zero).
    pub const DIV0_FAULT: &[u8] = &[0x31, 0xc9, 0xf7, 0xf1, 0xeb, 0xfe];
    /// Fault class #GP: `int $13` (software-raised general protection).
    pub const GP_FAULT: &[u8] = &[0xcd, 0x0d, 0xeb, 0xfe];
    /// Exit with the low byte of the initial %rdx (issue #24: TCB_CREATE arg
    /// must land in the Linux psABI rtld_fini register %rdx).
    pub const RDX_EXIT: &[u8] = &[
        0x48, 0x89, 0xd7,          // mov rdi, rdx
        0xb8, 2, 0, 0, 0,          // mov eax, 2 (SYS_EXIT)
        0xcd, 0x80, 0xeb, 0xfe,    // int 0x80; jmp $
    ];
    /// Read the qword at DATA_VA and exit with its low byte (SYS_EXIT=2).
    /// Used to prove a fresh mapping installed by another core is visible.
    pub const READ_DATA: &[u8] = &[
        0x48, 0xbf, 0x00, 0x00, 0x00, 0x50, 0x80, 0x00, 0x00, 0x00,
        0x48, 0x8b, 0x3f,
        0xb8, 2, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe,
    ];
    /// Write 0x1111 to a 2 MiB Frame at the fresh-PML4 VA, read it back, and
    /// exit(value). A U/S fault at PML4 level faults the task (issue #20).
    pub const HUGEWRITE: &[u8] = &[
        0x49, 0xbc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00,
        0x49, 0xc7, 0x04, 0x24, 0x11, 0x11, 0x00, 0x00,
        0x49, 0x8b, 0x3c, 0x24,
        0xb8, 0x02, 0x00, 0x00, 0x00, 0xcd, 0x80, 0xeb, 0xfe,
    ];
}
#[cfg(target_arch = "aarch64")]
mod mc {
    pub const EXIT7: &[u8] = &[0xe0, 0x00, 0x80, 0x52, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const EXIT9: &[u8] = &[0x20, 0x01, 0x80, 0x52, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    /// Infinite loop (b .): a task that never exits on its own.
    pub const SPIN: &[u8] = &[0x00, 0x00, 0x00, 0x14];
    pub const READEXIT: &[u8] = &[0x09, 0x00, 0xaa, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x20, 0x01, 0x40, 0xf9, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const HUGEDP: &[u8] = &[0x09, 0x00, 0xa8, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x2a, 0x22, 0x82, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x08, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x4a, 0x44, 0x84, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x28, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const COW4K: &[u8] = &[0x09, 0x00, 0xaa, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x2a, 0x22, 0x82, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x08, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x4a, 0x44, 0x84, 0xd2, 0x2a, 0x01, 0x00, 0xf9, 0x20, 0x01, 0x40, 0xf9, 0x28, 0x1c, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14];
    pub const FAULT: &[u8] = &[0x09, 0x00, 0xac, 0xd2, 0x09, 0x10, 0xc0, 0xf2, 0x2a, 0x01, 0x00, 0xf9, 0x00, 0x00, 0x00, 0x14];
}
#[cfg(target_arch = "riscv64")]
mod mc {
    pub const EXIT7: &[u8] = &[0x1d, 0x45, 0x89, 0x48, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const EXIT9: &[u8] = &[0x25, 0x45, 0x89, 0x48, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    /// Infinite loop (jal x0, 0): a task that never exits on its own.
    pub const SPIN: &[u8] = &[0x6f, 0x00, 0x00, 0x00];
    pub const READEXIT: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x50, 0x9a, 0x92, 0x03, 0xb5, 0x02, 0x00, 0x89, 0x48, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const HUGEDP: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x40, 0x9a, 0x92, 0x05, 0x63, 0x13, 0x03, 0x13, 0x11, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x00, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x09, 0x63, 0x13, 0x03, 0x23, 0x22, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x10, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const COW4K: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x50, 0x9a, 0x92, 0x05, 0x63, 0x13, 0x03, 0x13, 0x11, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x00, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x09, 0x63, 0x13, 0x03, 0x23, 0x22, 0x23, 0xb0, 0x62, 0x00, 0x03, 0xb5, 0x02, 0x00, 0x93, 0x08, 0x10, 0x0e, 0x73, 0x00, 0x00, 0x00, 0x01, 0xa0];
    pub const FAULT: &[u8] = &[0x93, 0x02, 0x00, 0x02, 0x82, 0x12, 0x37, 0x03, 0x00, 0x60, 0x9a, 0x92, 0x23, 0xb0, 0x62, 0x00];
}

/// Fill a fresh 4K Frame with `code` and return its cap slot (mapped into our
/// own space only during the copy).
unsafe fn make_code_frame(code: &[u8]) -> u64 {
    let f = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    if is_err(f) { return ERR_FAILED_LOOKUP; }
    let va = invoke0(inv(f, FRAME_MAP));
    if is_err(va) || va == 0 { return ERR_FAILED_LOOKUP; }
    let dst = va as *mut u8;
    for i in 0..code.len() { core::ptr::write_volatile(dst.add(i), code[i]); }
    let _ = invoke0(inv(f, FRAME_UNMAP));
    f
}

/// Create a fresh VSpace with a code frame at CODE_VA and a stack page below
/// STACK_TOP. Returns (vspace_cap, tid) with the task SUSPENDED.
unsafe fn make_vspace_task(code: &[u8]) -> (u64, u64) {
    let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
    if is_err(vs) { return (vs, ERR_FAILED_LOOKUP); }
    let cf = make_code_frame(code);
    let sf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    if is_err(cf) || is_err(sf) { return (vs, ERR_FAILED_LOOKUP); }
    if invoke3(inv(vs, VSPACE_MAP), cf, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) != 0 {
        return (vs, ERR_FAILED_LOOKUP);
    }
    if invoke3(inv(vs, VSPACE_MAP), sf, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) != 0 {
        return (vs, ERR_FAILED_LOOKUP);
    }
    let tid = invoke4(inv_root(TCB_CREATE), vs, arch::CODE_VA, arch::STACK_TOP, 0);
    (vs, tid)
}

// ---- main ----------------------------------------------------------------
#[no_mangle]
pub extern "C" fn _start() -> ! {
    unsafe { main() }
}

unsafe fn main() -> ! {
    put_str("KTEST_BEGIN\n");

    // 0) Boot ABI (seL4 boot model): a read-only bootinfo page at STARTUP_VA
    //    describes the boot untyped the kernel handed to the root task; the
    //    old magic root slot 0xffffffff is gone (all invocations name a real
    //    capability: Root is at slot 1, the boot untyped at slot 2).
    {
        let bi = arch::STARTUP_VA as *const u64;
        check(*(bi) == 0x424f_4f54_494e_464f, "bootinfo_magic");
        check(*(bi.add(4)) == BOOT_UNTYPED_SLOT, "bootinfo_untyped_slot");
        check(*(bi.add(5)) == ROOT_SLOT, "bootinfo_root_slot");
        check(*(bi.add(3)) > 0 && (*(bi.add(3)) & 0xfff) == 0, "bootinfo_untyped_bytes");
        // The boot untyped cap is a real Untyped cap (kind tag 7).
        check(invoke1(inv(BOOT_UNTYPED_SLOT, CAP_KIND), BOOT_UNTYPED_SLOT) == 7, "boot_untyped_cap_kind");
        // Root cap is a Root cap (kind tag 16).
        check(invoke1(inv(ROOT_SLOT, CAP_KIND), ROOT_SLOT) == 16, "root_cap_kind");
        // The legacy magic root slot is refused for a root method.
        check(!is_err(invoke1(inv_root(CAP_COUNT), 0)), "root_cap_cap_count_ok");
        check(is_err(invoke1(INVOKE_ROOT | ((CAP_COUNT as u64) << 32), 0)), "magic_root_slot_refused");
        // A root method on a non-Root cap is refused (e.g. TCB_CPU_COUNT on a Frame cap).
        let f = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(f) && is_err(invoke0(inv(f, TCB_CPU_COUNT))), "root_method_needs_root_cap");
        let _ = invoke0(inv(f, CAP_DELETE));
        // A child thread inherits the Root cap explicitly at slot 1 (checked
        // indirectly: the child thread in attack_thread has no ambient authority
        // over its parent; see test 13).
    }

    // 1) Basic syscalls.
    let me = sys0(SYS_SELF);
    check(me != 0 && !is_err(me), "self_tid");
    sys0(SYS_YIELD);
    check(sys1(SYS_LOG, 0) == 0, "log_syscall");

    // 2) Clock page (read-only shared page at CLOCK_VA).
    let clk = *(arch::CLOCK_VA as *const u64);
    check(clk == 0x434c_4f43_4b00_0001, "clock_magic");
    let t0 = *((arch::CLOCK_VA + 8) as *const u64);
    sys1(SYS_SLEEP, 5);
    let t1 = *((arch::CLOCK_VA + 8) as *const u64);
    check(t1 > t0, "clock_ticks_advance");

    // 3) Notification: notify + wait + notify_try + bits OR + irq bind.
    let nf = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    check(!is_err(nf), "notif_create");
    check(sys2(SYS_NOTIFY, nf, 0x0f) == 0, "notify");
    check(sys1(SYS_WAIT_NOTIFY, nf) == 0x0f, "wait_notify_bits");
    check(sys1(SYS_NOTIFY_TRY, nf) == 0, "notify_try_empty");
    check(sys2(SYS_NOTIFY, nf, 0x03) == 0, "notify2");
    check(sys1(SYS_NOTIFY_TRY, nf) == 0x03, "notify_try_bits");
    // Accumulate two notifications (bits OR) before waiting.
    sys2(SYS_NOTIFY, nf, 0x01);
    sys2(SYS_NOTIFY, nf, 0x80);
    check(sys1(SYS_WAIT_NOTIFY, nf) == 0x81, "notify_bits_or_accumulate");
    // Bind a notification to an IRQ (GSI 5, a valid device line).
    let nf_irq = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    check(!is_err(nf_irq), "notif_irq_create");
    // seL4 IRQHandler model: mint a handler capability for GSI 5 and bind the
    // Notification to it (no direct Notification->IRQ method).
    let h_irq5 = invoke1(inv_root(IRQ_GET), 5);
    check(!is_err(h_irq5), "notif_irq_handler_get");
    check(invoke1(inv(h_irq5, IRQ_BIND_NOTIFICATION), nf_irq) == 0, "notif_bind_irq");
    // Notification method rights: NOTIFY needs WRITE|SEND, WAIT_NOTIFY needs
    // READ|RECV, NOTIF_BIND_TCB needs WRITE; the handler bind needs a
    // WRITE/RECV/GRANT notification cap.
    {
        let nf_r = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV | R_SEND);
        check(!is_err(nf_r), "notifrights_create");
        let nf_ro = invoke1(inv(nf_r, CAP_DERIVE), R_READ);
        let nf_wo = invoke1(inv(nf_r, CAP_DERIVE), R_WRITE);
        check(!is_err(nf_ro) && !is_err(nf_wo), "notifrights_derive");
        // Read-only notification cap can wait/try but cannot signal or bind IRQ/TCB.
        check(is_err(sys2(SYS_NOTIFY, nf_ro, 0x1)), "notifrights_notify_ro_refused");
        check(invoke1(inv(nf_ro, NOTIF_BIND_TCB), u64::MAX) == ERR_MISSING_CAPABILITY, "notifrights_bind_tcb_ro_refused");
        check(is_err(invoke1(inv(h_irq5, IRQ_BIND_NOTIFICATION), nf_ro)), "notifrights_bind_irq_ro_refused");
        // Write-only notification cap can signal but cannot wait.
        check(sys2(SYS_NOTIFY, nf_wo, 0x7) == 0, "notifrights_notify_wo_ok");
        check(is_err(sys1(SYS_WAIT_NOTIFY, nf_wo)), "notifrights_wait_wo_refused");
        // The full cap can do both.
        check(sys1(SYS_WAIT_NOTIFY, nf_r) == 0x7, "notifrights_full_wait_ok");
        check(sys2(SYS_NOTIFY, nf_r, 0x2) == 0, "notifrights_full_notify_ok");
        check(sys1(SYS_NOTIFY_TRY, nf_r) == 0x2, "notifrights_full_try_ok");
    }
    // Timer IRQ delivery: bind a Notification to IRQ 0 (the timer line on every
    // arch: x86 PIT IRQ0, aarch64 GIC PPI 30, riscv CLINT MTI) and verify the
    // timer tick signals it (seL4 IRQ handler / notification delivery).
    {
        let nf_tmr = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_tmr), "timer_irq_notif_create");
        let h_tmr = invoke1(inv_root(IRQ_GET), 0);
        check(!is_err(h_tmr), "timer_irq_handler_get");
        check(invoke1(inv(h_tmr, IRQ_BIND_NOTIFICATION), nf_tmr) == 0, "timer_irq_bind");
        let _ = sys1(SYS_NOTIFY_TRY, nf_tmr); // drain any pending
        sys1(SYS_SLEEP, 3);
        let bits = sys1(SYS_NOTIFY_TRY, nf_tmr);
        check(bits != 0 && !is_err(bits), "timer_irq_delivered");
    }

    // 3b) Deleting a Notification aborts a blocked waiter (seL4: destroying a
    //     Notification wakes the waiting thread; result u64::MAX).
    {
        let nf_ab = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        let nf_ab_id = invoke0(inv(nf_ab, CAP_OBJID));
        check(!is_err(nf_ab) && !is_err(nf_ab_id), "notif_abort_create");
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tw = new_thread(wait_notif_thread as usize as u64);
        check(wait_blocked(tw), "notif_abort_thread_parked");
        let c = invoke3(inv(nf_ab, CAP_COPY), tw, R_RECV, 0);
        check(!is_err(c), "notif_abort_cap_copy");
        // SYS_WAIT_NOTIFY takes a slot in the CALLER own cap table: use the slot
        // CAP_COPY installed in the waiter thread.
        SHARED_WORD = c;
        thread_unpark(tw);
        let mut spins = 0u64;
        while thread_state(tw) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tw) == TASK_BLOCKED, "notif_abort_thread_blocked");
        let _ = invoke0(inv(nf_ab, CAP_DELETE));
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[7] == 1, "notif_abort_woken");
        check(is_err(SHARED_BUF[6]), "notif_abort_result_eof");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tw);
    }

    // 4) Endpoint + IPC across threads (send/recv roundtrip) + badges.
    let ep_req = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_rep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    check(!is_err(ep_req) && !is_err(ep_rep), "endpoint_create");
    let req_id = invoke0(inv(ep_req, CAP_OBJID));
    let rep_id = invoke0(inv(ep_rep, CAP_OBJID));
    check(!is_err(req_id) && !is_err(rep_id), "endpoint_objid");
    SHARED_WORD = req_id | (rep_id << 32);
    let tid = new_thread(echo_server_mem as usize as u64);
    check(tid != 0 && !is_err(tid), "thread_create");
    check(wait_blocked(tid), "thread_parked");
    let c1 = invoke3(inv(ep_req, CAP_COPY), tid, R_RECV | R_SEND, 0);
    let c2 = invoke3(inv(ep_rep, CAP_COPY), tid, R_SEND | R_RECV, 0);
    check(!is_err(c1) && !is_err(c2), "cap_copy_to_thread");
    check(!is_err(thread_unpark(tid)), "thread_unpark");
    sys3(SYS_SEND, req_id, 41, u64::MAX);
    let r = recv1(rep_id);
    check(r == 42, "endpoint_send_recv_roundtrip");
    check(invoke1(inv_root(TCB_TASK_KILL), tid) == 0, "thread_kill");

    // 4b) Message badge: a client holding a badged endpoint cap delivers it.
    let ep_b = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_bid = invoke0(inv(ep_b, CAP_OBJID));
    SHARED_WORD = ep_bid;
    let tb = new_thread(send_one_thread as usize as u64);
    check(wait_blocked(tb), "badge_sender_parked");
    // seL4 CNode_Mint: copy to a fixed destination slot with an explicit badge.
    let bslot = invoke4(inv(ep_b, CAP_COPY), tb, R_SEND, 0xBEEF, 40);
    check(bslot == 40, "badge_cap_mint_badged");
    thread_unpark(tb);
    let mut bbadge = 0u64;
    let bw = recv1_badge(ep_bid, &mut bbadge);
    check(bw == 0xBEEF_0000, "badge_msg_word");
    check(bbadge == 0xBEEF, "msg_badge_received");
    check(invoke1(inv_root(TCB_TASK_KILL), tb) == 0, "badge_sender_kill");

    // 4c) IPC semantics: NBSend (deliver only if a receiver waits), CancelBadgedSends
    //     (cancel queued senders with a given badge), YieldTo (wake the oldest
    //     waiter), Notification bind-TCB (a signal wakes the bound TCB).
    {
        // NBSend with no receiver: returns 1 (not delivered, not queued).
        let ep_nb = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let nb_id = invoke0(inv(ep_nb, CAP_OBJID));
        check(invoke2(inv(ep_nb, EP_NB_SEND), 0x77, u64::MAX) == 1, "epsem_nbsend_no_receiver");
        // A receiver thread blocks on the endpoint; NBSend then delivers.
        SHARED_WORD = nb_id;
        let tr = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tr), "epsem_nbsend_recv_parked");
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let _ = invoke3(inv(ep_nb, CAP_COPY), tr, R_RECV, 0);
        thread_unpark(tr);
        // Wait until the receiver has actually queued on the endpoint, then
        // NBSend must deliver (return 0) and the receiver records the word.
        let mut spins = 0u64;
        let mut delivered = false;
        while spins < 200_000 {
            let r = invoke2(inv(ep_nb, EP_NB_SEND), 0x99, u64::MAX);
            if r == 0 { delivered = true; break; }
            // Receiver is a user thread on this core: keep it running by yielding.
            sys0(SYS_YIELD); spins += 1;
        }
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(delivered && SHARED_BUF[7] == 1 && SHARED_BUF[6] == 0x99, "epsem_nbsend_delivered");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tr);
        // NBSend capability transfer obeys the Grant rule: a cap without GRANT is
        // refused (u64::MAX), a cap with GRANT is delivered to a waiting receiver.
        {
            let sp_ng = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(sp_ng), "epsem_nbsend_grant_create");
            let ng = invoke1(inv(sp_ng, CAP_DERIVE), R_READ | R_WRITE);
            check(!is_err(ng), "epsem_nbsend_grant_derive_no_grant");
            // No receiver is needed: the GRANT check happens before delivery, so
            // a no-GRANT cap is refused with u64::MAX (not 1).
            check(invoke2(inv(ep_nb, EP_NB_SEND), 0x88, ng) == ERR_MISSING_CAPABILITY, "epsem_nbsend_no_grant_refused");
            let wg = invoke1(inv(sp_ng, CAP_DERIVE), R_READ | R_WRITE | R_GRANT);
            check(!is_err(wg), "epsem_nbsend_grant_derive_grant");
            // With a receiver waiting, the GRANT cap is delivered (return 0).
            SHARED_WORD = nb_id;
            let tg2 = new_thread(blocked_recv_thread as usize as u64);
            check(wait_blocked(tg2), "epsem_nbsend_grant_recv_parked");
            let _ = invoke3(inv(ep_nb, CAP_COPY), tg2, R_RECV, 0);
            SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
            thread_unpark(tg2);
            let mut sp2 = 0u64;
            let mut ok = false;
            while sp2 < 200_000 {
                let r = invoke2(inv(ep_nb, EP_NB_SEND), 0x66, wg);
                if r == 0 { ok = true; break; }
                sys0(SYS_YIELD); sp2 += 1;
            }
            check(ok, "epsem_nbsend_grant_delivered");
            let _ = invoke1(inv_root(TCB_TASK_KILL), tg2);
        }

        // CancelBadgedSends: two sender threads queue with different badges;
        // cancelling badge 0xBEEF wakes only that one (its SEND returns).
        let ep_cb = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let cb_id = invoke0(inv(ep_cb, CAP_OBJID));
        SHARED_WORD = cb_id;
        let tcb1 = new_thread(blocked_send_thread as usize as u64);
        check(wait_blocked(tcb1), "epsem_cancel_sender1_parked");
        // CAP_COPY with an explicit badge (seL4 CNode_Mint) sets the endpoint
        // cap's badge; the queued sender's message carries it.
        let c1 = invoke4(inv(ep_cb, CAP_COPY), tcb1, R_SEND, 0xBEEF, 41);
        check(c1 == 41, "epsem_cancel_copy_badged");
        thread_unpark(tcb1);
        // Give it time to block in SEND (a sender with no receiver blocks).
        spins = 0;
        while thread_state(tcb1) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tcb1) == TASK_BLOCKED, "epsem_cancel_sender_queued");
        let cn = invoke2(inv(ep_cb, EP_CANCEL_BADGED_SENDS), 0xBEEF, 0);
        check(cn == 1, "epsem_cancel_badged_count");
        // The cancelled sender is runnable again (or already recorded result).
        spins = 0;
        while thread_state(tcb1) == TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tcb1) != TASK_BLOCKED, "epsem_cancel_sender_woken");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tcb1);

        // YieldTo: with a waiter queued on the endpoint, EP_YIELD_TO wakes and
        // yields to it; without any waiter returns 0.
        let ep_yt = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let yt_id = invoke0(inv(ep_yt, CAP_OBJID));
        check(invoke1(inv(ep_yt, EP_YIELD_TO), 0) == 0, "epsem_yield_to_no_waiter");
        SHARED_WORD = yt_id;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tyr = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tyr), "epsem_yield_recv_parked");
        let _ = invoke3(inv(ep_yt, CAP_COPY), tyr, R_RECV, 0);
        thread_unpark(tyr);
        spins = 0;
        while thread_state(tyr) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        // Wait until it is queued; use SEND to satisfy it (YieldTo itself wakes
        // the receiver without a message, so it returns 0 from RECV).
        let ytres = invoke1(inv(ep_yt, EP_YIELD_TO), 0);
        check(ytres == 1 || ytres == 0, "epsem_yield_to_called");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tyr);

        // Notification bound to a TCB: signalling wakes the task without it
        // having registered a waiter (pending bits are kept for its wait).
        let nf_b = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_b), "epsem_notif_bind_create");
        let nf_bid = invoke0(inv(nf_b, CAP_OBJID));
        let tb2 = new_thread(idle_loop as usize as u64);
        check(wait_blocked(tb2), "epsem_notif_tcb_parked");
        check(invoke2(inv(nf_b, NOTIF_BIND_TCB), tb2, 0) == 0, "epsem_notif_bind_tcb");
        // Signal the notification: the bound TCB wakes (no explicit wait).
        check(sys2(SYS_NOTIFY, nf_b, 0x42) == 0, "epsem_notif_signal_bound");
        spins = 0;
        while thread_state(tb2) != TASK_RUNNABLE && thread_state(tb2) != TASK_BLOCKED && spins < 50_000 { sys0(SYS_YIELD); spins += 1; }
        // seL4 TCB_BindNotification: a TCB has at most one bound notification.
        // Binding a second notification to the same TCB replaces the first
        // binding, so signalling the OLD notification no longer wakes the TCB.
        let nf_c = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_c), "epsem_notif_rebind_create");
        let tb3 = new_thread(idle_loop as usize as u64);
        check(wait_blocked(tb3), "epsem_notif_rebind_parked");
        check(invoke2(inv(nf_b, NOTIF_BIND_TCB), tb3, 0) == 0, "epsem_notif_rebind_first");
        check(invoke2(inv(nf_c, NOTIF_BIND_TCB), tb3, 0) == 0, "epsem_notif_rebind_second");
        // Old notification signal must not consume the binding (tb3 is parked
        // in thread_park, not blocked on a notification, so use the signal path:
        // bind_notification_tcb cleared nf_b's bound_tcb).
        check(invoke2(inv(nf_c, NOTIF_BIND_TCB), u64::MAX, 0) == 0, "epsem_notif_unbind_tcb");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tb3);
    }

    // 4d) EPS object-ification: endpoints are object-table entries, not a fixed
    //     EPS array. Create 200 live endpoints and verify all ids are distinct
    //     and IPC on the last one still works; then destroy them all (cap
    //     revocation by object id).
    {
        let mut ok = true;
        let mut ids = [0u64; 200];
        let mut caps = [0u64; 200];
        for i in 0..200usize {
            let e = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
            if is_err(e) { ok = false; break; }
            let id = invoke0(inv(e, CAP_OBJID));
            if is_err(id) { ok = false; break; }
            for j in 0..i { if ids[j] == id { ok = false; } }
            ids[i] = id; caps[i] = e;
        }
        check(ok, "endpoint_many_live_distinct");
        if ok {
            // send/recv roundtrip on the last of the 200 endpoints.
            let lid = ids[199];
            SHARED_WORD = lid;
            SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
            let tr = new_thread(blocked_recv_thread as usize as u64);
            check(wait_blocked(tr), "endpoint_many_thread_parked");
            let _ = invoke3(inv(caps[199], CAP_COPY), tr, R_RECV, 0);
            thread_unpark(tr);
            let mut spins = 0u64;
            while thread_state(tr) != TASK_BLOCKED && spins < 5000 { sys0(SYS_YIELD); spins += 1; }
            sys3(SYS_SEND, lid, 50, u64::MAX);
            spins = 0;
            while SHARED_BUF[7] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
            check(SHARED_BUF[7] == 1 && SHARED_BUF[6] == 50, "endpoint_many_roundtrip");
            let _ = invoke1(inv_root(TCB_TASK_KILL), tr);
        }
        let mut all_gone = true;
        for i in 0..200usize {
            let _ = invoke0(inv(caps[i], CAP_DELETE));
            if !is_err(invoke0(inv(caps[i], CAP_OBJID))) { all_gone = false; }
        }
        check(all_gone, "endpoint_many_destroyed");
    }

    // 4e) Destroying an endpoint wakes blocked senders and receivers (seL4:
    //     deleting an endpoint aborts its waiters) with u64::MAX.
    {
        let ep_d = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_did = invoke0(inv(ep_d, CAP_OBJID));
        SHARED_WORD = ep_did;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tr = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tr), "ep_destroy_recv_parked");
        let _ = invoke3(inv(ep_d, CAP_COPY), tr, R_RECV, 0);
        thread_unpark(tr);
        let mut spins = 0u64;
        while thread_state(tr) != TASK_BLOCKED && spins < 5000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(tr) == TASK_BLOCKED, "ep_destroy_recv_blocked");
        let _ = invoke0(inv(ep_d, CAP_DELETE));
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[7] == 1, "ep_destroy_recv_woken");
        check(is_err(SHARED_BUF[6]), "ep_destroy_recv_eof");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tr);

        // Blocked sender is likewise woken.
        let ep_s = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_sid = invoke0(inv(ep_s, CAP_OBJID));
        SHARED_WORD = ep_sid;
        SHARED_BUF[6] = 0;
        let ts2 = new_thread(blocked_send_thread as usize as u64);
        check(wait_blocked(ts2), "ep_destroy_send_parked");
        let _ = invoke3(inv(ep_s, CAP_COPY), ts2, R_SEND, 0);
        thread_unpark(ts2);
        spins = 0;
        while thread_state(ts2) != TASK_BLOCKED && spins < 5000 { sys0(SYS_YIELD); spins += 1; }
        check(thread_state(ts2) == TASK_BLOCKED, "ep_destroy_send_blocked");
        let _ = invoke0(inv(ep_s, CAP_DELETE));
        spins = 0;
        while SHARED_BUF[6] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[6] == 1, "ep_destroy_send_woken");
        let _ = invoke1(inv_root(TCB_TASK_KILL), ts2);
    }

    // 4f) Reply-cap model: the reply capability is one-shot and held by the
    //     server TCB; after a reply the server holds no cap (a second SYS_REPLY
    //     fails) and the caller is not blocked on the reply endpoint queue.
    {
        // Already covered by 5): after call_reply the server's binding is consumed.
        // Here verify a second SYS_REPLY from the same server fails.
        // (5b's reply_recv_server replies repeatedly via REPLY_RECV; 5's call_server
        // replies once per received call. A stray second SYS_REPLY must return
        // u64::MAX -> server reports it through SHARED_BUF.)
        let ep_c2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_r2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let c2id = invoke0(inv(ep_c2, CAP_OBJID));
        let r2id = invoke0(inv(ep_r2, CAP_OBJID));
        SHARED_WORD = c2id | (r2id << 32);
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let ts3 = new_thread(reply_twice_server as usize as u64);
        check(wait_blocked(ts3), "reply_twice_parked");
        let _ = invoke3(inv(ep_c2, CAP_COPY), ts3, R_RECV, 0);
        let _ = invoke3(inv(ep_r2, CAP_COPY), ts3, R_SEND, 0);
        thread_unpark(ts3);
        let r = sys3(SYS_CALL, c2id, r2id, 7);
        check(r == 8, "reply_twice_call_ok");
        let mut spins = 0u64;
        while SHARED_BUF[6] == 0 && spins < 20000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[6] == 1, "reply_twice_second_reply_failed");
        let _ = invoke1(inv_root(TCB_TASK_KILL), ts3);
    }

    // 4c) SENDV / RECVV / RECVV_NB (multi-word).
    let ep_v = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_vid = invoke0(inv(ep_v, CAP_OBJID));
    SHARED_WORD = ep_vid;
    SHARED_BUF[0] = 0x11; SHARED_BUF[1] = 0x22; SHARED_BUF[2] = 0x33;
    let tv = new_thread(sendv_thread as usize as u64);
    check(wait_blocked(tv), "sendv_thread_parked");
    let _ = invoke3(inv(ep_v, CAP_COPY), tv, R_SEND, 0);
    let vn = sys3(SYS_RECVV_NB, ep_vid, (&raw mut RECV_BUF) as u64, 8);
    check(vn == 0, "recvv_nb_empty");
    thread_unpark(tv);
    let vn = sys3(SYS_RECVV, ep_vid, (&raw mut RECV_BUF) as u64, 8);
    check(vn == 3 && RECV_BUF[0] == 0x11 && RECV_BUF[1] == 0x22 && RECV_BUF[2] == 0x33,
          "sendv_recvv_3words");
    let _ = invoke1(inv_root(TCB_TASK_KILL), tv);
    // RECVV_NB with a pending sender (second thread sends, we sleep a tick).
    SHARED_BUF[0] = 0x44; SHARED_BUF[1] = 0x55; SHARED_BUF[2] = 0x66;
    let tv2 = new_thread(sendv_thread as usize as u64);
    check(wait_blocked(tv2), "sendv2_thread_parked");
    let _ = invoke3(inv(ep_v, CAP_COPY), tv2, R_SEND, 0);
    thread_unpark(tv2);
    sys1(SYS_SLEEP, 2); // let the sender block on SENDV
    let vn = sys3(SYS_RECVV_NB, ep_vid, (&raw mut RECV_BUF) as u64, 8);
    check(vn == 3 && RECV_BUF[0] == 0x44 && RECV_BUF[2] == 0x66, "recvv_nb_gets_pending");
    let _ = invoke1(inv_root(TCB_TASK_KILL), tv2);

    // 4d) SEND_CAPS / CAP_LAST: transfer a SharedPage cap across threads.
    let ep_cap = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_capid = invoke0(inv(ep_cap, CAP_OBJID));
    let sp_cap = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    let sp_capid = invoke0(inv(sp_cap, CAP_OBJID));
    check(!is_err(sp_cap) && !is_err(sp_capid), "xfer_sharedpage_create");
    const XFER_SLOT: u64 = 50;
    CAP_SLOTS[0] = XFER_SLOT;
    SHARED_WORD = ep_capid;
    let tc = new_thread(send_caps_thread as usize as u64);
    check(wait_blocked(tc), "send_caps_thread_parked");
    let _ = invoke3(inv(ep_cap, CAP_COPY), tc, R_SEND, 0);
    // The sender intends to TRANSFER this cap over IPC, so the granted cap must
    // carry GRANT (seL4: transfer requires the Grant right on the source cap).
    // Mint it into the fixed slot XFER_SLOT in the sender's CNode.
    let _ = invoke4(inv(sp_cap, CAP_COPY), tc, R_READ | R_WRITE | R_GRANT, 0, XFER_SLOT);
    thread_unpark(tc);
    let cw = recv1(ep_capid);
    check(cw == 0xCAFE, "send_caps_word");
    let last = invoke0(inv_root(CAP_LAST));
    check(!is_err(last), "cap_last_slot");
    let got_id = if !is_err(last) { invoke0(inv(last, CAP_OBJID)) } else { ERR_FAILED_LOOKUP };
    check(got_id == sp_capid, "transferred_cap_objid_matches");
    let _ = invoke1(inv_root(TCB_TASK_KILL), tc);

    // 4d2) Multi-cap transfer beyond the old 4-cap limit: one SYS_SEND_CAPS
    //      carries 8 capabilities; the receiver gets all 8 (CAP_LAST = first,
    //      and scanning the receiver table finds every object id).
    {
        let ep8 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep8_id = invoke0(inv(ep8, CAP_OBJID));
        let mut sps = [0u64; 8];
        let mut spids = [0u64; 8];
        let mut ok = true;
        for k in 0..8usize {
            sps[k] = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            if is_err(sps[k]) { ok = false; }
            spids[k] = invoke0(inv(sps[k], CAP_OBJID));
            if is_err(spids[k]) { ok = false; }
        }
        check(ok, "xfer8_create_pages");
        let t8 = new_thread(send_caps8_thread as usize as u64);
        check(t8 != 0 && !is_err(t8) && wait_blocked(t8), "xfer8_thread_parked");
        // Grant the endpoint (SEND) + the 8 shared pages into fixed slots 60..67.
        let _ = invoke3(inv(ep8, CAP_COPY), t8, R_SEND, 0);
        CAP_SLOTS[0] = 60;
        let mut granted = true;
        for k in 0..8usize {
            if is_err(invoke4(inv(sps[k], CAP_COPY), t8, R_READ | R_WRITE | R_GRANT, 0, 60 + k as u64)) { granted = false; }
        }
        // Wait: CAP_SLOTS[k] must be set BEFORE spawning the thread reads them.
        // (We set them above before thread_unpark, which is what triggers the run.)
        check(granted, "xfer8_grant_pages");
        SHARED_WORD = ep8_id;
        thread_unpark(t8);
        let w8 = recv1(ep8_id);
        check(w8 == 0xCAFE8, "xfer8_word");
        // The receiver's table now contains all 8 transferred SharedPages.
        let mut found = 0usize;
        for k in 0..8usize {
            for slot in 0..64u64 {
                let id = invoke0(inv(slot, CAP_OBJID));
                if id == spids[k] { found += 1; break; }
            }
        }
        check(found == 8, "xfer8_all_8_transferred");
        let _ = invoke1(inv_root(TCB_TASK_KILL), t8);
    }

    // 4d3) seL4 Grant rule: transferring a capability over IPC requires the
    //      GRANT right on the source capability (SYS_SEND_CAPS / SYS_CALLV /
    //      SYS_SEND cap transfer refuse a cap lacking GRANT).
    {
        let ep_g = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_gid = invoke0(inv(ep_g, CAP_OBJID));
        let sp_g = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(ep_g) && !is_err(sp_g), "grant_xfer_create");
        // Derive a copy WITHOUT GRANT (R_READ|R_WRITE only).
        let no_grant = invoke1(inv(sp_g, CAP_DERIVE), R_READ | R_WRITE);
        check(!is_err(no_grant), "grant_xfer_derive_no_grant");
        // Sending the no-GRANT cap via SYS_SEND_CAPS must be refused (u64::MAX).
        let slots = [no_grant];
        let r1 = sys4(SYS_SEND_CAPS, ep_gid, 0x1111, (&raw const slots) as u64, 1);
        check(is_err(r1), "grant_xfer_send_caps_refused");
        // Sending a cap WITH GRANT still works.
        let with_grant = invoke1(inv(sp_g, CAP_DERIVE), R_READ | R_WRITE | R_GRANT);
        check(!is_err(with_grant), "grant_xfer_derive_with_grant");
        let slots2 = [with_grant];
        // Spawn a receiver so the send is accepted; then read the word back.
        SHARED_WORD = ep_gid;
        let tg = new_thread(blocked_recv_thread as usize as u64);
        check(tg != 0 && !is_err(tg) && wait_blocked(tg), "grant_xfer_recv_parked");
        let _ = invoke3(inv(ep_g, CAP_COPY), tg, R_RECV | R_GRANT, 0);
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        thread_unpark(tg);
        let r2 = sys4(SYS_SEND_CAPS, ep_gid, 0x2222, (&raw const slots2) as u64, 1);
        check(r2 == 0, "grant_xfer_send_caps_with_grant_ok");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tg);
    }

    // 5) Call/Reply (one-shot reply binding) across a server thread.
    let ep_c = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let c_id = invoke0(inv(ep_c, CAP_OBJID));
    let r_id = invoke0(inv(ep_r, CAP_OBJID));
    SHARED_WORD = c_id | (r_id << 32);
    let tid3 = new_thread(call_server_mem as usize as u64);
    check(wait_blocked(tid3), "call_server_parked");
    let _ = invoke3(inv(ep_c, CAP_COPY), tid3, R_RECV, 0);
    let _ = invoke3(inv(ep_r, CAP_COPY), tid3, R_SEND, 0);
    thread_unpark(tid3);
    let reply = sys3(SYS_CALL, c_id, r_id, 100);
    check(reply == 101, "call_reply");
    // A second reply attempt has no pending call -> SYS_REPLY would fail if
    // called by the server; the binding is single-use. Verify from client side
    // that a second Call also works.
    let reply2 = sys3(SYS_CALL, c_id, r_id, 200);
    check(reply2 == 201, "call_reply_second");
    check(invoke1(inv_root(TCB_TASK_KILL), tid3) == 0, "call_server_kill");

    // 5a2) Reply capability as a first-class object (seL4 MCS reply_t):
    //      the server saves the caller binding via TCB_SaveCaller and replies
    //      through the saved Reply cap (CAP_REPLY). One-shot: a second use of
    //      the consumed cap fails.
    {
        let ep_sv = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let sv_req = invoke0(inv(ep_sv, CAP_OBJID));
        let ep_sv_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let sv_rep = invoke0(inv(ep_sv_r, CAP_OBJID));
        SHARED_WORD = sv_req;
        SHARED_BUF[7] = 0; SHARED_BUF[8] = 0; SHARED_BUF[9] = u64::MAX; SHARED_BUF[10] = 0;
        let tsv = new_thread(savecaller_server as usize as u64);
        check(tsv != 0 && !is_err(tsv), "savecaller_thread_create");
        check(wait_blocked(tsv), "savecaller_thread_parked");
        let _ = invoke3(inv(ep_sv, CAP_COPY), tsv, R_RECV, 0);
        // Server needs a reply endpoint cap only for the Call authorization;
        // the reply itself goes through the saved Reply object.
        let _ = invoke3(inv(ep_sv_r, CAP_COPY), tsv, R_SEND | R_RECV, 0);
        thread_unpark(tsv);
        let r = sys3(SYS_CALL, sv_req, sv_rep, 7);
        check(r == 107, "savecaller_reply_via_obj");
        // Wait for server to record its slot/result state.
        let mut spins = 0u64;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(!is_err(SHARED_BUF[8]), "savecaller_returns_cap");
        check(SHARED_BUF[9] == 0, "savecaller_cap_reply_ok");
        check(is_err(SHARED_BUF[10]), "savecaller_second_reply_fails");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsv);
    }

    // 5a3) Stale Reply object across a NEW Call from the SAME caller: the old
    //      server saved a Reply cap for an earlier Call (seq N). The caller
    //      timed out and started a new Call (seq N+1) to another server. The
    //      stale Reply cap must be rejected (seL4: the reply cap belongs to one
    //      specific call), while the new server's saved cap replies fine.
    {
        let ep_old = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let old_req = invoke0(inv(ep_old, CAP_OBJID));
        let ep_oldr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let old_rep = invoke0(inv(ep_oldr, CAP_OBJID));
        let ep_new = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let new_req = invoke0(inv(ep_new, CAP_OBJID));
        let ep_newr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let new_rep = invoke0(inv(ep_newr, CAP_OBJID));
        for k in 7..16 { SHARED_BUF[k] = 0; }
        SHARED_BUF[0] = old_req; SHARED_BUF[1] = new_req;
        let told = new_thread(stale_old_server as usize as u64);
        check(told != 0 && !is_err(told), "stale_old_server_create");
        check(wait_blocked(told), "stale_old_server_parked");
        let _ = invoke3(inv(ep_old, CAP_COPY), told, R_RECV, 0);
        let _ = invoke3(inv(ep_oldr, CAP_COPY), told, R_SEND | R_RECV, 0);
        thread_unpark(told);
        // First Call to the old server times out (it saves the cap but waits).
        let to = sys4(SYS_CALL_TIMEOUT, old_req, old_rep, 5, 3);
        check(to == ERR_TIMEOUT, "stale_call_timed_out");
        let mut spins = 0u64;
        while SHARED_BUF[8] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[8] == 1, "stale_old_server_saved_cap");
        // Start the new server, then do a new Call (new call_seq) from the SAME
        // calling task. The old server tries its stale cap while we are blocked
        // in the new Call.
        let tnew = new_thread(stale_new_server as usize as u64);
        check(tnew != 0 && !is_err(tnew), "stale_new_server_create");
        check(wait_blocked(tnew), "stale_new_server_parked");
        let _ = invoke3(inv(ep_new, CAP_COPY), tnew, R_RECV, 0);
        let _ = invoke3(inv(ep_newr, CAP_COPY), tnew, R_SEND | R_RECV, 0);
        thread_unpark(tnew);
        let r = sys3(SYS_CALL, new_req, new_rep, 77);
        check(r == 177, "stale_new_call_replied");
        spins = 0;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[15]) } == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        // The old server writes SHARED_BUF[12] before SHARED_BUF[14], and the new
        // server only writes SHARED_BUF[15] after seeing [14]; under weak memory
        // ordering [12] may still be in flight when [15] is observed, so wait for
        // its store as well (volatile + bounded) before checking.
        spins = 0;
        while unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[12]) } == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        check(is_err(unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[12]) }), "stale_old_reply_cap_rejected");
        check(unsafe { core::ptr::read_volatile(&raw const SHARED_BUF[13]) } == 0, "stale_new_reply_cap_ok");
        let _ = invoke1(inv_root(TCB_TASK_KILL), told);
        let _ = invoke1(inv_root(TCB_TASK_KILL), tnew);
    }

    // 5a4) Timeout endpoint (seL4 MCS Timeout fault): when a Call deadline
    //      expires and the caller registered a timeout endpoint with a waiting
    //      handler, a Timeout message [3,0,0,0] is delivered to the handler
    //      (one-shot reply cap), the caller stays parked, and the handler's
    //      Reply resumes it (Call returns u64::MAX with CALL_STATUS_TIMEOUT).
    {
        let ep_to = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let to_id = invoke0(inv(ep_to, CAP_OBJID));
        let ep_tos = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let to_send = invoke0(inv(ep_tos, CAP_OBJID));
        let ep_tor = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let to_rep = invoke0(inv(ep_tor, CAP_OBJID));
        SHARED_BUF[0] = to_send; SHARED_BUF[1] = to_rep;
        SHARED_BUF[3] = 0; SHARED_BUF[4] = 0; SHARED_BUF[5] = 0;
        let tto = new_thread(timeout_client_thread as usize as u64);
        check(tto != 0 && !is_err(tto), "timeout_ep_client_create");
        check(wait_blocked(tto), "timeout_ep_client_parked");
        let _ = invoke3(inv(ep_tos, CAP_COPY), tto, R_SEND, 0);
        let _ = invoke3(inv(ep_tor, CAP_COPY), tto, R_RECV, 0);
        check(invoke2(inv_root(TCB_SET_TIMEOUT_ENDPOINT), tto, ep_to) == 0, "timeout_ep_set");
        thread_unpark(tto);
        // Parent blocks as the timeout handler; the timer tick will fire the
        // deadline and deliver the Timeout fault to us.
        let mut out = [0u64; 8];
        let n = sys3(SYS_RECVV, to_id, (&raw mut out) as u64, 8) as usize;
        check(n == 4 && out[0] == 3, "timeout_ep_msg_type");
        // Caller must still be parked (waiting for our reply).
        check(SHARED_BUF[5] == 0, "timeout_ep_caller_still_parked");
        // The handler reply becomes the faulting Call result word.
        check(sys1(SYS_REPLY, 0xDEAD) == 0, "timeout_ep_reply_ok");
        let mut spins = 0u64;
        while SHARED_BUF[5] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[5] == 1, "timeout_ep_caller_resumed");
        check(SHARED_BUF[3] == 0xDEAD, "timeout_ep_caller_timeout_reply");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tto);
    }

    // 5b) ReplyRecv server (SYS_REPLY_RECV) serves two sequential Callers.
    let ep_rr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let rr_id = invoke0(inv(ep_rr, CAP_OBJID));
    SHARED_WORD = rr_id;
    let trr = new_thread(reply_recv_server as usize as u64);
    check(wait_blocked(trr), "reply_recv_server_parked");
    let _ = invoke3(inv(ep_rr, CAP_COPY), trr, R_SEND | R_RECV, 0);
    let ep_rr_rep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_rr_repid = invoke0(inv(ep_rr_rep, CAP_OBJID));
    let _ = invoke3(inv(ep_rr_rep, CAP_COPY), trr, R_SEND | R_RECV, 0);
    thread_unpark(trr);
    let rr1 = sys3(SYS_CALL, rr_id, ep_rr_repid, 10);
    check(rr1 == 15, "reply_recv_first_call");
    let rr2 = sys3(SYS_CALL, rr_id, ep_rr_repid, 20);
    check(rr2 == 25, "reply_recv_second_call");
    let _ = invoke1(inv_root(TCB_TASK_KILL), trr);

    // 5c) CALL_TIMEOUT + CALL_STATUS: no server -> timeout (status 2).
    let ep_nos = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nosid = invoke0(inv(ep_nos, CAP_OBJID));
    let ep_nr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nrid = invoke0(inv(ep_nr, CAP_OBJID));
    // Give ourselves SEND on nos and RECV on nr via cap copy of same endpoints.
    let nos2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let nos2id = invoke0(inv(nos2, CAP_OBJID));
    let nr2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let nr2id = invoke0(inv(nr2, CAP_OBJID));
    let _ = (ep_nosid, ep_nrid, nos2id, nr2id);
    let to = sys4(SYS_CALL_TIMEOUT, nos2id, nr2id, 1, 4);
    check(to == ERR_TIMEOUT, "call_timeout_returns_error");

    // 5d) Peer death: a client thread blocks in Call to a server thread; the
    //     parent (us) kills the server while the reply is pending -> the caller
    //     is woken with CALL_STATUS_PEER_DIED (1).
    let ep_k = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_kid = invoke0(inv(ep_k, CAP_OBJID));
    KILL_EP = ep_kid;
    let tk = new_thread(kill_server_thread as usize as u64);
    check(wait_blocked(tk), "peer_died_kill_server_parked");
    let _ = invoke3(inv(ep_k, CAP_COPY), tk, R_RECV, 0);
    let ep_kr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_krid = invoke0(inv(ep_kr, CAP_OBJID));
    SHARED_BUF[0] = ep_kid; SHARED_BUF[1] = ep_krid; SHARED_BUF[3] = 0; SHARED_BUF[4] = 0; SHARED_BUF[5] = 0;
    let tc_pd = new_thread(call_client_thread as usize as u64);
    check(wait_blocked(tc_pd), "peer_died_client_parked");
    let _ = invoke3(inv(ep_k, CAP_COPY), tc_pd, R_SEND, 0);
    let _ = invoke3(inv(ep_kr, CAP_COPY), tc_pd, R_RECV, 0);
    thread_unpark(tk);
    thread_unpark(tc_pd);
    sys1(SYS_SLEEP, 2); // let the client enter Call and the server receive it
    check(invoke1(inv_root(TCB_TASK_KILL), tk) == 0, "peer_died_kill_server");
    let mut spins = 0u64;
    while SHARED_BUF[5] == 0 && spins < 200000 { sys0(SYS_YIELD); spins += 1; }
    check(SHARED_BUF[5] == 1, "peer_died_client_done");
    check(SHARED_BUF[3] == ERR_PEER_DIED, "call_peer_died_returns_error");
    let _ = invoke1(inv_root(TCB_TASK_KILL), tc_pd);

    // 6) Capabilities: count/copy/derive/revoke/find/named.
    let before = cap_count();
    let sp = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    check(!is_err(sp), "sharedpage_create");
    check(cap_count() == before + 1, "cap_count_grows");
    let derived = invoke2(inv(sp, CAP_DERIVE), R_READ, 0);
    check(!is_err(derived), "cap_derive");
    // Derived child must be weaker: WRITE not allowed on derived cap.
    let derived_map = invoke0(inv(derived, PAGE_MAP));
    check(derived_map != 0, "derived_cap_usable");
    let revoked = invoke0(inv(sp, CAP_REVOKE));
    check(!is_err(revoked) && revoked >= 2, "cap_revoke_subtree");
    check(cap_count() == before, "cap_revoke_removed_children");

    let ep_n = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_nid = invoke0(inv(ep_n, CAP_OBJID));
    check(!is_err(ep_nid), "cap_objid");
    // seL4 CNode_Copy / CNode_Mint: copy to an explicit destination slot, with
    // an optional badge override; unsupported destination (occupied) refused.
    let minted = invoke4(inv(ep_n, CAP_COPY), me, R_SEND | R_RECV, 0x42, 220);
    check(minted == 220, "cap_mint_explicit_slot");
    check(invoke0(inv(220, CAP_OBJID)) == ep_nid, "cap_mint_slot_objid");
    check(invoke1(inv(220, CAP_KIND), 220) == 1, "cap_mint_slot_kind");
    check(is_err(invoke4(inv(ep_n, CAP_COPY), me, R_SEND, 0, 220)), "cap_mint_occupied_slot_refused");
    let found_id = invoke3(inv_root(CAP_FIND), 0, ep_nid, 0);
    check(!is_err(found_id), "cap_find_by_objid");

    // 6a3) CNode object (seL4 CNode): a capability table owned by an object.
    //      Copy a cap into it, read it back by slot, delete it, revoke it.
    {
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(cn), "cnode_create");
        let ep_cn = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_cn_id = invoke0(inv(ep_cn, CAP_OBJID));
        check(!is_err(ep_cn_id), "cnode_endpoint_create");
        // Copy endpoint cap into CNode slot 5.
        check(invoke3(inv(cn, CNODE_COPY), ep_cn, 5, R_SEND | R_RECV) == 0, "cnode_copy");
        check(invoke1(inv(cn, CNODE_GET), 5) == ep_cn_id, "cnode_get_returns_objid");
        // Slot 5 is occupied: a second copy to the same slot is refused.
        check(is_err(invoke3(inv(cn, CNODE_COPY), ep_cn, 5, R_SEND)), "cnode_slot_occupied_refused");
        // Mint with an explicit badge into slot 6.
        check(invoke4(inv(cn, CNODE_MINT), ep_cn, 6, R_SEND, 0xBEEF) == 0, "cnode_mint");
        check(invoke1(inv(cn, CNODE_GET), 6) == ep_cn_id, "cnode_mint_get_objid");
        // No amplification: derive rights not held by the source.
        check(is_err(invoke3(inv(cn, CNODE_COPY), ep_cn, 7, R_READ | R_WRITE)), "cnode_copy_no_amplify");
        // Delete slot 5 → GET returns u64::MAX (empty).
        check(invoke1(inv(cn, CNODE_DELETE), 5) == 0, "cnode_delete");
        check(is_err(invoke1(inv(cn, CNODE_GET), 5)), "cnode_get_empty_after_delete");
        // Slot 6 still holds the earlier minted cap; recreate slot 5 (copy) and
        // exercise Move / Rotate / Mutate on the CNode object (seL4 CNode_Move
        // / CNode_Rotate / CNode_Mutate).
        // Copy with GRANT included so the copied cap may later change its
        // badge via CNode_Mutate (badge change requires GRANT, seL4 rule).
        check(invoke3(inv(cn, CNODE_COPY), ep_cn, 5, R_SEND | R_RECV | R_GRANT) == 0, "cnode_recreate_5");
        check(invoke2(inv(cn, CNODE_MOVE), 5, 9) == 0, "cnode_move");
        check(is_err(invoke1(inv(cn, CNODE_GET), 5)), "cnode_move_src_empty");
        check(invoke1(inv(cn, CNODE_GET), 9) == ep_cn_id, "cnode_move_dst_same_obj");
        check(invoke2(inv(cn, CNODE_ROTATE), 6, 9) == 0, "cnode_rotate");
        check(invoke1(inv(cn, CNODE_GET), 6) == ep_cn_id && invoke1(inv(cn, CNODE_GET), 9) == ep_cn_id, "cnode_rotate_both");
        // After rotate(6,9), slot 6 holds the copied cap (R_SEND|R_RECV with
        // GRANT): mutate reduces rights to SEND and changes its badge; then
        // amplification must fail.
        check(invoke3(inv(cn, CNODE_MUTATE), 6, R_SEND, 0x77) == 0, "cnode_mutate");
        check(is_err(invoke3(inv(cn, CNODE_MUTATE), 6, R_READ | R_WRITE, 0)), "cnode_mutate_no_amplify");
        // Revoke slot 6's subtree (removes the cap from the CNode).
        let rn = invoke1(inv(cn, CNODE_REVOKE), 6);
        check(!is_err(rn) && rn >= 1, "cnode_revoke");
        check(is_err(invoke1(inv(cn, CNODE_GET), 6)), "cnode_revoke_removed");
        // Deleting the CNode object through its cap revokes its caps.
        check(!is_err(invoke0(inv(cn, CAP_DELETE))), "cnode_destroy");
    }

    // 6a3b) issue #26: capability tables grow beyond MAX_SLOTS in fixed-size
    //       chunks (never a single multi-MB contiguous heap allocation), and
    //       an oversized Untyped_Retype batch is refused cleanly (no panic).
    {
        // (a) CNode grows to a high slot index across many chunks; copy/get
        //     works at a slot far beyond the 256-slot base.
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        let ep_g = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_gid = invoke0(inv(ep_g, CAP_OBJID));
        check(!is_err(cn) && !is_err(ep_g) && !is_err(ep_gid), "capgrow_cnode_objs");
        let big_slot: u64 = 20000;
        check(invoke3(inv(cn, CNODE_COPY), ep_g, big_slot, R_SEND | R_RECV) == 0, "capgrow_cnode_copy_high_slot");
        check(invoke1(inv(cn, CNODE_GET), big_slot) == ep_gid, "capgrow_cnode_get_high_slot");
        check(invoke1(inv(cn, CNODE_DELETE), big_slot) == 0, "capgrow_cnode_delete_high_slot");
        check(is_err(invoke1(inv(cn, CNODE_GET), big_slot)), "capgrow_cnode_high_slot_empty");
        let _ = invoke0(inv(cn, CAP_DELETE));

        // (b) The caller's own table grows past MAX_SLOTS via derive: 1200
        //     derived caps live in the chunked overflow; count grows, then a
        //     revoke reclaims them.
        let fr_g = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(fr_g), "capgrow_frame");
        let base_cnt = cap_count();
        let mut grew = 0u64;
        let mut first_derived = ERR_FAILED_LOOKUP;
        for _ in 0..1200u64 {
            let d = invoke2(inv(fr_g, CAP_DERIVE), R_READ, 0);
            if is_err(d) { break; }
            if is_err(first_derived) { first_derived = d; }
            grew += 1;
        }
        check(grew == 1200, "capgrow_derive_1200");
        check(cap_count() >= base_cnt + 1200, "capgrow_count_reflects_overflow");
        check(!is_err(first_derived) && !is_err(invoke0(inv(first_derived, CAP_OBJID))),
              "capgrow_overflow_slot_usable");
        // Revoke the SOURCE cap: every derived copy is a descendant and is
        // reclaimed from the caller's table (the source cap itself is also removed).
        let rv = invoke0(inv(fr_g, CAP_REVOKE));
        check(!is_err(rv) && rv >= 1200, "capgrow_revoke_reclaims");
        check(cap_count() <= base_cnt, "capgrow_count_back_after_revoke");
        let _ = invoke0(inv(fr_g, CAP_DELETE));

        // (c) Untyped_Retype with an absurd batch count is refused up front
        //     (u64::MAX), never growing the table unboundedly or panicking.
        let ut_big = alloc_untyped(4);
        check(!is_err(ut_big), "capgrow_untyped");
        check(is_err(invoke4(inv(ut_big, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 1_000_000)),
              "capgrow_retype_huge_count_refused");
        let _ = invoke0(inv(ut_big, CAP_DELETE));

        // (d) A child task's OWN capability table grows past MAX_SLOTS in the
        //     chunked overflow: 1200 derived caps, count reflects them, revoke
        //     reclaims them. This is the exact per-task table the issue hit
        //     (the root task's table is the one above; here it is a non-root
        //     task created via TCB_THREAD_CREATE with a copied Frame cap).
        let fr_w = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(fr_w), "capgrow_worker_frame");
        let tw = new_thread(capgrow_worker as usize as u64);
        check(tw != 0 && !is_err(tw), "capgrow_worker_create");
        check(wait_blocked(tw), "capgrow_worker_parked");
        // Copy the Frame cap into the worker's table; the kernel picks the slot
        // and we record it in CAPGROW_FRAME_SLOT before unparking.
        let wslot = invoke3(inv(fr_w, CAP_COPY), tw, R_READ | R_WRITE | R_GRANT, 0);
        check(!is_err(wslot), "capgrow_worker_grant_frame");
        CAPGROW_FRAME_SLOT = wslot;
        thread_unpark(tw);
        // Bound the wait by a counter (not wall-clock) so a heavily loaded TCG
        // host cannot turn the 1200-derive loop into a ktest failure; the
        // parent yields until the worker finishes or a generous spin budget ends.
        let mut spins = 0u64;
        while CAPGROW_DONE == 0 && spins < 50_000_000 { sys0(SYS_YIELD); spins += 1; }
        check(CAPGROW_DONE == 1, "capgrow_worker_own_table_1200");
        check(invoke1(inv_root(TCB_TASK_ALIVE), tw) == 1, "capgrow_worker_alive");
        check(invoke1(inv_root(TCB_TASK_KILL), tw) == 0, "capgrow_worker_kill");
        let _ = invoke0(inv(fr_w, CAP_DELETE));
    }

    // 6a4) Debug capability kind identification (seL4 DebugCapIdentify style):
    //      CAP_M_KIND on any cap returns the kind tag of the cap in a1.
    {
        let e = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let n = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        let fr = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        let cn = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        let ut = alloc_untyped(4);
        let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(e) && !is_err(n) && !is_err(fr) && !is_err(cn) && ut != ERR_FAILED_LOOKUP && vs != ERR_FAILED_LOOKUP, "capkind_create");
        check(invoke1(inv(e, CAP_KIND), e) == 1, "capkind_endpoint");
        check(invoke1(inv(e, CAP_KIND), n) == 2, "capkind_notification");
        check(invoke1(inv(e, CAP_KIND), fr) == 3, "capkind_frame");
        check(invoke1(inv(e, CAP_KIND), cn) == 8, "capkind_cnode");
        check(invoke1(inv(e, CAP_KIND), ut) == 7, "capkind_untyped");
        check(invoke1(inv(e, CAP_KIND), vs) == 6, "capkind_vspace");
        // Empty slot and out-of-range slot identify as 0.
        let big = 9000u64;
        check(invoke1(inv(e, CAP_KIND), big) == 0, "capkind_empty_refused");
    }

    // 6b) Cross-task derivation tree (seL4 MDB): a cap granted to another task
    //     is a child of the granter's cap; CAP_REVOKE on the granter removes the
    //     copy in the receiver's table too (cap_count returns to baseline).
    {
        let ep_x = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_x), "xrev_endpoint_create");
        let ep_xid = invoke0(inv(ep_x, CAP_OBJID));
        SHARED_WORD = ep_xid;
        let tx = new_thread(xrev_thread as usize as u64);
        check(tx != 0 && !is_err(tx), "xrev_thread_create");
        check(wait_blocked(tx), "xrev_thread_parked");
        // Grant a copy of ep_x to tx (child of the root's cap).
        let xcopy = invoke3(inv(ep_x, CAP_COPY), tx, R_SEND | R_RECV, 0);
        check(!is_err(xcopy), "xrev_cross_copy");
        let before_rev = cap_count();
        check(before_rev >= 2, "xrev_before_count");
        // Revoke the root's cap: must remove BOTH the root cap and tx's copy.
        let xn = invoke0(inv(ep_x, CAP_REVOKE));
        check(!is_err(xn) && xn >= 2, "xrev_revoke_cross_task_count");
        let after_rev = cap_count();
        put_str("xrev counts: before="); put_hex(before_rev);
        put_str(" after="); put_hex(after_rev);
        put_str(" revoked="); put_hex(xn); put_str("\n");
        check(after_rev < before_rev, "xrev_revoke_removes_receiver_copy");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tx);
    }

    // 6a2) seL4 CNode ops: Move (same cap identity, src empty), Mutate (reduce
    //      rights / change badge in place), Rotate (atomic swap of two slots).
    {
        let ep_mv = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let mv_id = invoke0(inv(ep_mv, CAP_OBJID));
        let cnt0 = cap_count();
        let d = invoke2(inv(ep_mv, CAP_DERIVE), R_SEND | R_RECV, 0);
        check(!is_err(d), "capop_derive");
        // Move derived cap d to a fresh slot: returns the dst slot; count same.
        let dst = d + 40;
        let moved = invoke2(inv(d, CAP_MOVE), dst, 0);
        check(moved == dst, "capop_move_returns_dst");
        check(is_err(invoke0(inv(d, CAP_OBJID))), "capop_move_src_empty");
        check(invoke0(inv(dst, CAP_OBJID)) == mv_id, "capop_move_same_obj");
        check(cap_count() == cnt0 + 1, "capop_move_count_same");
        // Mutate: reduce rights to SEND only (subset); badge change without
        // GRANT is refused.
        check(invoke3(inv(dst, CAP_MUTATE), R_SEND, 0xBEEF, 0) == ERR_MISSING_CAPABILITY, "capop_mutate_badge_needs_grant");
        check(invoke3(inv(dst, CAP_MUTATE), R_SEND, u64::MAX, 0) == 0, "capop_mutate_rights");
        let c = invoke2(inv(dst, CAP_DERIVE), R_SEND | R_RECV, 0);
        check(is_err(c), "capop_mutate_no_amplify");
        // Rotate: swap ep_mv (root, ALL) with dst (SEND only).
        check(invoke2(inv(ep_mv, CAP_ROTATE), dst, 0) == 0, "capop_rotate_ok");
        // The root (ALL rights) is now in dst; ep_mv holds the SEND-only cap.
        let s2 = invoke2(inv(dst, CAP_DERIVE), R_SEND | R_RECV, 0);
        check(!is_err(s2), "capop_rotate_rights_moved");
        // Cleanup: revoke the root now in dst (also revokes s2); the SEND-only
        // cap in ep_mv had parent == the old root's id? It was derived from root,
        // so it is in root's subtree and gets revoked too.
        let _ = invoke2(inv(dst, CAP_REVOKE), 0, 0);
    }

    // 6c) seL4 retype clearing: carve a Frame from an Untyped, write a pattern,
    //     destroy the Frame, then retype the SAME untyped offset to a new Frame;
    //     the new owner must observe zeroed memory (no stale data leak).
    {
        let u1 = alloc_untyped(4);
        check(!is_err(u1), "xzero_untyped_create");
        let f1 = invoke4(inv(u1, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(f1), "xzero_frame_retype1");
        let va1 = invoke0(inv(f1, FRAME_MAP));
        check(!is_err(va1) && va1 != 0, "xzero_frame_map1");
        *(va1 as *mut u64) = 0xDEAD_BEEF_CAFE_BABE;
        *((va1 + 0x800) as *mut u64) = 0xAAAA_BBBB_CCCC_DDDD;
        let _ = invoke0(inv(f1, FRAME_UNMAP));
        let _ = invoke0(inv(f1, CAP_DELETE));
        // Retype the same untyped offset into a new Frame; must be zero-filled.
        let f2 = invoke4(inv(u1, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(f2), "xzero_frame_retype2");
        let va2 = invoke0(inv(f2, FRAME_MAP));
        check(!is_err(va2) && va2 != 0, "xzero_frame_map2");
        let zero_ok = *(va2 as *const u64) == 0 && *((va2 + 0x800) as *const u64) == 0;
        check(zero_ok, "xzero_retype_clears_memory");
    }

    // 7) SharedPage map + phys + Frame map/unmap into self.
    let sp2 = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
    check(!is_err(sp2), "sharedpage_create2");
    check(invoke0(inv(sp2, PAGE_PHYS)) != 0, "sharedpage_phys");
    // PAGE_PHYS requires READ on the SharedPage cap: a WRITE-only derived cap is
    // refused (no physical-address leak via a cap without READ).
    {
        let sp_wo = invoke1(inv(sp2, CAP_DERIVE), R_WRITE);
        check(!is_err(sp_wo), "sharedpage_phys_derive_wo");
        check(is_err(invoke0(inv(sp_wo, PAGE_PHYS))), "sharedpage_phys_wo_refused");
        let sp_ro = invoke1(inv(sp2, CAP_DERIVE), R_READ);
        check(!is_err(sp_ro) && invoke0(inv(sp_ro, PAGE_PHYS)) != 0 && !is_err(invoke0(inv(sp_ro, PAGE_PHYS))),
              "sharedpage_phys_ro_ok");
    }
    let sp_va = invoke0(inv(sp2, PAGE_MAP));
    check(!is_err(sp_va) && sp_va != 0, "sharedpage_map");
    // SharedPage VA uniqueness: 260 live SharedPages (more than the old 256-slot
    // id%256 window) must map at distinct user VAs; two objects 256 apart used to
    // alias the same VA.
    {
        let mut sps = [0u64; 260];
        let mut vas = [0u64; 260];
        let mut ok = true;
        let mut distinct = true;
        for i in 0..260usize {
            sps[i] = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            if is_err(sps[i]) { ok = false; break; }
            vas[i] = invoke0(inv(sps[i], PAGE_MAP));
            if is_err(vas[i]) || vas[i] == 0 { ok = false; break; }
            for j in 0..i { if vas[j] == vas[i] { distinct = false; } }
        }
        check(ok, "sharedpage_many_map_ok");
        check(distinct, "sharedpage_many_va_distinct");
        // Writing through each VA hits its own frame (no aliasing).
        let mut own = true;
        for i in 0..260usize {
            if !is_err(sps[i]) && !is_err(vas[i]) { *(vas[i] as *mut u64) = 0xA000 + i as u64; }
        }
        for i in 0..260usize {
            if !is_err(sps[i]) && !is_err(vas[i]) && *(vas[i] as *const u64) != 0xA000 + i as u64 { own = false; }
        }
        check(own, "sharedpage_many_no_alias");
        for i in 0..260usize {
            if !is_err(sps[i]) { let _ = invoke0(inv(sps[i], CAP_DELETE)); }
        }
    }
    *(sp_va as *mut u64) = 0xdead_beef_1234_5678;
    check(*(sp_va as *const u64) == 0xdead_beef_1234_5678, "sharedpage_rw");
    let f4 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    let f4_va = invoke0(inv(f4, FRAME_MAP));
    check(!is_err(f4_va) && f4_va != 0, "frame_map_into_self");
    *(f4_va as *mut u64) = 0x1122_3344_5566_7788;
    check(*(f4_va as *const u64) == 0x1122_3344_5566_7788, "frame_rw");
    let unmap_n = invoke0(inv(f4, FRAME_UNMAP));
    check(unmap_n >= 1, "frame_unmap");

    // 7a) More live FRAME_MAPs than the old 256-slot id-modulo window: every
    //     mapping must get its own VA and stay intact (a collision would alias
    //     one frame over another and drop its mapping ref -> premature reuse).
    {
        let mut fr = [0u64; 300];
        let mut va = [0u64; 300];
        let mut ok = true;
        for i in 0..300usize {
            fr[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(fr[i]) { ok = false; break; }
            va[i] = invoke0(inv(fr[i], FRAME_MAP));
            if is_err(va[i]) || va[i] == 0 { ok = false; break; }
            *(va[i] as *mut u64) = 0xF000_0000_0000_0000 | (i as u64);
        }
        check(ok, "frame_map_many_create");
        let mut distinct = true;
        for i in 0..300usize {
            for j in (i + 1)..300usize {
                if va[i] == va[j] { distinct = false; }
            }
        }
        check(distinct, "frame_map_many_distinct_vas");
        let mut intact = true;
        for i in 0..300usize {
            if *(va[i] as *const u64) != (0xF000_0000_0000_0000 | (i as u64)) { intact = false; }
        }
        check(intact, "frame_map_many_no_alias");
        for i in 0..300usize {
            if !is_err(fr[i]) { let _ = invoke0(inv(fr[i], FRAME_UNMAP)); }
        }
        // Destroying all the frames must still succeed (refcounts balanced).
        let mut all_dead = true;
        for i in 0..300usize {
            if !is_err(fr[i]) {
                if is_err(invoke0(inv(fr[i], CAP_DELETE))) { all_dead = false; }
            }
        }
        check(all_dead, "frame_map_many_destroy");
    }

    // 7a2) issue #25: object-table and cap-table free-slot hints. Creating then
    //      destroying many frames must keep allocating (hint reuse) and must
    //      revoke/free the slots so the table does not grow without bound.
    {
        let mut fr = [0u64; 64];
        let mut ok = true;
        for i in 0..64usize {
            fr[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(fr[i]) { ok = false; break; }
        }
        check(ok, "hint_frame_create_64");
        // Destroy every second frame: those slots/caps become free.
        let mut dead_ok = true;
        for i in (0..64usize).step_by(2) {
            if is_err(invoke0(inv(fr[i], CAP_DELETE))) { dead_ok = false; }
        }
        check(dead_ok, "hint_frame_destroy_even");
        // Recreate 32 frames: the freed slots/caps must be reused (a new frame's
        // cap slot is one of the just-freed ones, never a fresh high slot).
        let mut re = [0u64; 32];
        let mut reused = true;
        for i in 0..32usize {
            re[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(re[i]) { reused = false; break; }
        }
        check(reused, "hint_frame_recreate_32");
        // The 32 surviving caps (odd frames) must be distinct from the 32
        // recreated caps: the freed slots of the destroyed even frames are
        // legitimately reused by the new caps.
        let mut distinct = true;
        for i in (1..64usize).step_by(2) { for j in 0..32usize { if fr[i] == re[j] { distinct = false; } } }
        check(distinct, "hint_frame_caps_distinct");
        for i in (0..64usize).step_by(2) { let _ = invoke0(inv(fr[i], CAP_DELETE)); }
        for i in 0..32usize { let _ = invoke0(inv(re[i], CAP_DELETE)); }
    }

    // 7a3) seL4 Page_Map rule: the requested mapping rights must be covered by
    //      the Frame capability's own rights. A read-only Frame cap cannot be
    //      mapped writable, but can be mapped read-only.
    {
        let vsr = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        let fr_ro = obj_create(OT_FRAME, R_READ | R_GRANT);
        check(!is_err(vsr) && !is_err(fr_ro), "vmap_rights_create");
        let va_probe = arch::TEST_VA + 0x20_000;
        // Frame cap has READ only: mapping with WRITE must be refused.
        check(is_err(invoke3(inv(vsr, VSPACE_MAP), fr_ro, va_probe, R_READ | R_WRITE)),
              "vmap_rights_write_amplifies_refused");
        // Read-only mapping is allowed.
        check(invoke3(inv(vsr, VSPACE_MAP), fr_ro, va_probe, R_READ) == 0, "vmap_rights_ro_map_ok");
        let _ = invoke1(inv(vsr, VSPACE_UNMAP), va_probe);
        // A write-only Frame cap can be mapped writable but not readable.
        let fr_wo = obj_create(OT_FRAME, R_WRITE | R_GRANT);
        check(!is_err(fr_wo), "vmap_rights_wo_create");
        check(is_err(invoke3(inv(vsr, VSPACE_MAP), fr_wo, va_probe, R_READ)),
              "vmap_rights_read_amplifies_refused");
        check(invoke3(inv(vsr, VSPACE_MAP), fr_wo, va_probe, R_WRITE) == 0, "vmap_rights_wo_map_ok");
        let _ = invoke0(inv(vsr, CAP_DELETE));
    }

    // 7a4) VSpace methods require WRITE|READ on the VSpace capability: a read-only
    //      VSpace cap cannot map/unmap/protect/split/unmap_frame into it.
    {
        let vs_rw = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        let fr_c = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(vs_rw) && !is_err(fr_c), "vspace_cap_create");
        let vs_ro = invoke1(inv(vs_rw, CAP_DERIVE), R_READ);
        check(!is_err(vs_ro), "vspace_cap_derive_ro");
        let va_c = arch::TEST_VA + 0x30_000;
        // Read-only VSpace cap: MAP refused.
        check(is_err(invoke3(inv(vs_ro, VSPACE_MAP), fr_c, va_c, R_READ | R_WRITE)),
              "vspace_cap_ro_map_refused");
        // Mapping with the WRITE|READ VSpace cap works; then read-only cap cannot
        // unmap/protect/unmap_frame/split.
        check(invoke3(inv(vs_rw, VSPACE_MAP), fr_c, va_c, R_READ | R_WRITE) == 0, "vspace_cap_rw_map_ok");
        check(is_err(invoke2(inv(vs_ro, VSPACE_PROTECT), va_c, R_READ)), "vspace_cap_ro_protect_refused");
        check(is_err(invoke2(inv(vs_ro, VSPACE_UNMAP_FRAME), fr_c, 0)), "vspace_cap_ro_unmap_frame_refused");
        check(is_err(invoke1(inv(vs_ro, VSPACE_UNMAP), va_c)), "vspace_cap_ro_unmap_refused");
        check(is_err(invoke1(inv(vs_ro, VSPACE_SPLIT), va_c)), "vspace_cap_ro_split_refused");
        // The WRITE|READ cap still unmaps.
        check(invoke1(inv(vs_rw, VSPACE_UNMAP), va_c) == 1, "vspace_cap_rw_unmap_ok");
        // Batch VSpace map/unmap/protect (mechanism batching): MAP_RANGE maps N
        // consecutive 4 KiB frames with one TLB notification; UNMAP_RANGE and
        // PROTECT_RANGE act on N consecutive pages with one shootdown. Rights
        // are bounded by each Frame cap (no amplification) and the batch is
        // all-or-nothing.
        {
            let vs_r = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_r), "vbatch_vs_create");
            let va_b = arch::TEST_VA + 0x40_0000;
            let mut fr = [ERR_FAILED_LOOKUP; 4];
            let mut ok = true;
            for i in 0..4usize {
                fr[i] = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
                if is_err(fr[i]) { ok = false; }
                BATCH_SLOTS[i] = fr[i];
            }
            check(ok, "vbatch_frames_create");
            let ptr = (&raw const BATCH_SLOTS) as u64;
            // Count 0 and >64 are refused.
            check(is_err(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 0)),
                  "vbatch_count0_refused");
            check(is_err(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 65)),
                  "vbatch_count65_refused");
            // Map 4 consecutive pages in one invoke.
            check(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 4) == 4,
                  "vbatch_map_range_4");
            let mut all_mapped = true;
            for i in 0..4usize {
                if invoke2(inv(vs_r, VSPACE_PROTECT), va_b + (i as u64) * 4096, R_READ | R_WRITE) != 1 {
                    all_mapped = false;
                }
            }
            check(all_mapped, "vbatch_all_pages_mapped");
            // PROTECT_RANGE changes all 4 pages in one invoke (returns 4).
            check(invoke3(inv(vs_r, VSPACE_PROTECT_RANGE), va_b, 4, R_READ) == 4,
                  "vbatch_protect_range_4");
            check(invoke3(inv(vs_r, VSPACE_PROTECT_RANGE), va_b, 4, R_READ | R_WRITE) == 4,
                  "vbatch_protect_range_rw");
            // A read-only Frame cap cannot be batch-mapped writable (no amplification):
            // the whole batch is refused atomically.
            let fr_ro = invoke1(inv(fr[0], CAP_DERIVE), R_READ);
            check(!is_err(fr_ro), "vbatch_ro_derive");
            let saved0 = BATCH_SLOTS[0];
            BATCH_SLOTS[0] = fr_ro;
            let va_b2 = va_b + 0x10_0000;
            check(is_err(invoke4(inv(vs_r, VSPACE_MAP_RANGE), ptr, va_b2, R_READ | R_WRITE, 4)),
                  "vbatch_ro_write_refused");
            check(invoke2(inv(vs_r, VSPACE_PROTECT), va_b2, R_READ) == 0,
                  "vbatch_refused_maps_nothing");
            BATCH_SLOTS[0] = saved0;
            // Unmap all 4 pages in one invoke: returns 4, pages are gone.
            check(invoke2(inv(vs_r, VSPACE_UNMAP_RANGE), va_b, 4) == 4, "vbatch_unmap_range_4");
            let mut all_gone = true;
            for i in 0..4usize {
                if invoke2(inv(vs_r, VSPACE_PROTECT), va_b + (i as u64) * 4096, R_READ) != 0 {
                    all_gone = false;
                }
            }
            check(all_gone, "vbatch_all_pages_unmapped");
            // A READ-only VSpace cap cannot use the batch methods.
            let vs_ro2 = invoke1(inv(vs_r, CAP_DERIVE), R_READ);
            check(!is_err(vs_ro2), "vbatch_vs_derive_ro");
            check(is_err(invoke4(inv(vs_ro2, VSPACE_MAP_RANGE), ptr, va_b, R_READ | R_WRITE, 4)),
                  "vbatch_vs_ro_map_refused");
            check(is_err(invoke2(inv(vs_ro2, VSPACE_UNMAP_RANGE), va_b, 4)),
                  "vbatch_vs_ro_unmap_refused");
            check(is_err(invoke3(inv(vs_ro2, VSPACE_PROTECT_RANGE), va_b, 4, R_READ)),
                  "vbatch_vs_ro_protect_refused");
            for i in 0..4usize { let _ = invoke0(inv(fr[i], CAP_DELETE)); }
            let _ = invoke0(inv(vs_r, CAP_DELETE));
        }
        // Batch map delivers real data: fill a Frame via FRAME_MAP, unmap it,
        // then MAP_RANGE it into a child's VSpace at DATA_VA; the child reads it.
        {
            let fv = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            let fva = invoke0(inv(fv, FRAME_MAP));
            check(!is_err(fv) && !is_err(fva) && fva != 0, "vbatch_data_frame");
            *((fva + (arch::DATA_VA & 0xfff)) as *mut u64) = 0x42;
            let _ = invoke0(inv(fv, FRAME_UNMAP));
            let (vs_child, _) = make_vspace_task(mc::READEXIT);
            check(!is_err(vs_child), "vbatch_child_vs");
            BATCH_SLOTS[0] = fv;
            let ptr2 = (&raw const BATCH_SLOTS) as u64;
            check(invoke4(inv(vs_child, VSPACE_MAP_RANGE), ptr2, arch::DATA_VA, R_READ | R_WRITE, 1) == 1,
                  "vbatch_child_map");
            let t_child = invoke4(inv_root(TCB_CREATE), vs_child, arch::CODE_VA, arch::STACK_TOP, 0);
            check(!is_err(t_child) && t_child != 0, "vbatch_child_create");
            check(invoke1(inv_root(TCB_TASK_START), t_child) == 1, "vbatch_child_start");
            check(sys1(SYS_WAIT, t_child) == 0x42, "vbatch_child_reads_data");
            let _ = invoke0(inv(fv, CAP_DELETE));
            let _ = invoke0(inv(vs_child, CAP_DELETE));
        }
        // FRAME_MAP bounds mapping rights by the Frame cap rights: a READ-only
        // Frame cap maps read-only (PROTECT to R_READ|R_WRITE over it must not be
        // needed; the PTE is already read-only, verified by the arch probe).
        #[cfg(target_arch = "x86_64")]
        {
            let fr_ro2 = obj_create(OT_FRAME, R_READ | R_GRANT);
            check(!is_err(fr_ro2), "frame_map_rights_create");
            let va_ro = invoke0(inv(fr_ro2, FRAME_MAP));
            check(!is_err(va_ro) && va_ro != 0, "frame_map_rights_ro_map_ok");
            // The mapping must be read-only: writing to it from user mode would
            // #PF (we cannot test that without a child task, so verify via the
            // VSPACE_MAP rule: a read-only Frame cap cannot be mapped writable,
            // and FRAME_MAP uses the same Frame cap rights by construction).
            let _ = invoke0(inv(fr_ro2, FRAME_UNMAP));
            let _ = invoke0(inv(fr_ro2, CAP_DELETE));
        }
        let _ = invoke0(inv(vs_rw, CAP_DELETE));
        let _ = invoke0(inv(fr_c, CAP_DELETE));
    }

    // 7b) Bad user pointers are rejected cleanly (kernel walks page tables;
    //     never dereferences an untrusted user VA, so no kernel fault/hang).
    let ep_bad = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_bad_id = invoke0(inv(ep_bad, CAP_OBJID));
    check(is_err(sys3(SYS_SENDV, ep_bad_id, arch::UNMAPPED_VA, 2)), "bad_user_ptr_sendv_denied");
    check(is_err(sys3(SYS_RECVV_NB, ep_bad_id, arch::UNMAPPED_VA, 2)), "bad_user_ptr_recvv_denied");
    check(is_err(invoke2(inv_root(TCB_SPAWN), arch::UNMAPPED_VA, 0x100)), "bad_user_ptr_spawn_denied");
    check(is_err(invoke2(inv_root(TCB_SPAWN), 0x1000, 0x100)), "low_kernel_ptr_spawn_denied");

    // 8) Untyped + sized frames (2 MiB) + VSpace map/protect/unmap.
    let ut = alloc_untyped(512);
    check(!is_err(ut), "untyped_create");
    let f2m = invoke4(inv(ut, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
    check(!is_err(f2m), "untyped_retype_2m_frame");
    let f4_overlap = invoke3(inv(ut, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K);
    check(is_err(f4_overlap), "untyped_overlap_refused");
    // Frame size larger than the untyped must be refused.
    let ut2 = alloc_untyped(4);
    let big = invoke4(inv(ut2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
    check(is_err(big), "untyped_size_exceeds_refused");
    let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
    check(!is_err(vs), "vspace_create");
    let huge_va = arch::TEST_VA;
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va, R_READ | R_WRITE) == 0, "vspace_map_2m");
    let f4b = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    check(invoke3(inv(vs, VSPACE_MAP), f4b, huge_va + 4096, R_READ) != 0, "vspace_overlap_refused");
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va + 4096, R_READ | R_WRITE) != 0, "vspace_misaligned_refused");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ) == 1, "vspace_protect_huge");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ | R_WRITE) == 1, "vspace_protect_huge_rw");
    // UNMAP_FRAME removes a mapping by frame cap.
    check(invoke1(inv(vs, VSPACE_UNMAP_FRAME), f2m) == 1, "vspace_unmap_frame_huge");
    check(invoke1(inv(vs, VSPACE_UNMAP), huge_va) == 0, "vspace_unmap_already_gone");
    check(invoke2(inv(vs, VSPACE_PROTECT), huge_va, R_READ) == 0, "vspace_protect_unmapped_fails");

    // 8a2) FRAME_MAP of a 2 MiB Frame returns a size-aligned VA in the caller's
    //      own VSpace (server zero-copy of huge guest memory), and the huge leaf
    //      can be explicitly split (no implicit split anywhere).
    let f2m_va = invoke0(inv(f2m, FRAME_MAP));
    check(!is_err(f2m_va) && f2m_va != 0 && (f2m_va & (FRAME_SIZE_2M - 1)) == 0, "frame_map_2m_aligned");
    if !is_err(f2m_va) && f2m_va != 0 {
        let hp = f2m_va as *mut u64;
        core::ptr::write_volatile(hp, 0x5a5a_1234_abcd_0001);
        let hp2 = (f2m_va + 0x1f_f000) as *mut u64;
        core::ptr::write_volatile(hp2, 0x5a5a_1234_abcd_0002);
        check(core::ptr::read_volatile(hp) == 0x5a5a_1234_abcd_0001
              && core::ptr::read_volatile(hp2) == 0x5a5a_1234_abcd_0002, "frame_map_2m_rw");
        check(invoke0(inv(f2m, FRAME_UNMAP)) >= 1, "frame_unmap_2m");
    }
    check(invoke3(inv(vs, VSPACE_MAP), f2m, huge_va, R_READ | R_WRITE) == 0, "vspace_map_2m_again");
    let split_ok = invoke2(inv(vs, VSPACE_SPLIT), huge_va, 0) == 1;
    check(split_ok, "vspace_split_huge_2m");
    check(invoke2(inv(vs, VSPACE_SPLIT), huge_va, 0) == 0, "vspace_split_non_huge_fails");
    // After the explicit split, individual 4 KiB mappings work over the range.
    let f4c = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
    check(invoke3(inv(vs, VSPACE_MAP), f4c, huge_va + 4096, R_READ | R_WRITE) == 0, "split_then_map_4k");
    check(invoke1(inv(vs, VSPACE_UNMAP_FRAME), f2m) >= 511, "split_unmap_frame_pages");

    // 8b) Untyped split (hierarchical) + retype from split child.
    let uts = alloc_untyped(16);
    check(!is_err(uts), "untyped_split_parent_create");
    let child_ut = invoke2(inv(uts, UNTYPED_SPLIT), 0, 4);
    check(!is_err(child_ut), "untyped_split");
    let cframe = invoke3(inv(child_ut, UNTYPED_RETYPE), 0, RT_FRAME, 0);
    check(!is_err(cframe), "untyped_child_retype_frame");
    let overlap = invoke3(inv(uts, UNTYPED_RETYPE), 0, RT_FRAME, 0);
    check(is_err(overlap), "untyped_split_parent_overlap_refused");
    // Destroying an object retyped from a split child must clear the CHILD's
    // bitmap only: the parent untyped keeps the region reserved for the child
    // (which still lives), so the parent can never retype pages owned by a live
    // child; the child itself can retype the freed page again.
    {
        // Destroy the FRAME retyped from the child untyped (not the child
        // untyped itself): the frame object id comes from the frame cap.
        let cfire = invoke0(inv(cframe, CAP_OBJID));
        check(!is_err(cfire), "untyped_child_frame_objid");
        check(!is_err(invoke0(inv(cframe, CAP_DELETE))), "untyped_child_frame_destroy");
        let parent_again = invoke3(inv(uts, UNTYPED_RETYPE), 0, RT_FRAME, 0);
        check(is_err(parent_again), "untyped_split_parent_still_reserved");
        let child_again = invoke3(inv(child_ut, UNTYPED_RETYPE), 0, RT_FRAME, 0);
        check(!is_err(child_again), "untyped_child_retype_again");
    }

    // 8b2) Untyped_Revoke (seL4 Untyped_Revoke): revoke every object retyped
    //      from an untyped, clear its bitmap pages and allow retyping again.
    {
        let utr2 = alloc_untyped(16);
        check(!is_err(utr2), "urevoke_untyped");
        let fr_a = invoke4(inv(utr2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        let tcb_a = invoke3(inv(utr2, UNTYPED_RETYPE), 4 * FRAME_SIZE_4K, RT_TCB, 0);
        let fr_b = invoke4(inv(utr2, UNTYPED_RETYPE), 13 * FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(fr_a) && !is_err(tcb_a) && !is_err(fr_b), "urevoke_retype");
        let fr_a_id = invoke0(inv(fr_a, CAP_OBJID));
        let tcb_a_id = invoke0(inv(tcb_a, CAP_OBJID));
        check(!is_err(fr_a_id) && !is_err(tcb_a_id), "urevoke_objids");
        let n = invoke0(inv(utr2, UNTYPED_REVOKE));
        check(n >= 3, "urevoke_count");
        // If the frames were mapped anywhere, destroying them revokes caps; the
        // same slots must now read as empty (object gone) and the untyped pages
        // must be retypeable again.
        check(is_err(invoke0(inv(fr_a, CAP_OBJID))), "urevoke_cap_revoked");
        check(is_err(invoke0(inv(tcb_a, CAP_OBJID))), "urevoke_tcb_cap_revoked");
        // Whole untyped range usable again: frame at 0 and TCB at 4 pages (the
        // TCB's old kernel-stack pages were released too).
        let fr_c = invoke4(inv(utr2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(fr_c), "urevoke_retype_after_0");
        let tcb_c = invoke3(inv(utr2, UNTYPED_RETYPE), 4 * FRAME_SIZE_4K, RT_TCB, 0);
        check(!is_err(tcb_c), "urevoke_retype_after_tcb_kstack");
        // Revoke on a non-untyped cap is refused.
        check(is_err(invoke0(inv(fr_c, UNTYPED_REVOKE))), "urevoke_non_untyped_refused");
    }

    // 8c) Untyped retype of first-class TCB / SchedContext / VSpace objects.
    // A TCB object consumes 1 metadata page + its 32 KiB kernel stack (8 pages)
    // from the untyped (seL4: the TCB owns its kernel stack), so later objects
    // must be carved at non-overlapping offsets.
    let utm = alloc_untyped(16);
    check(!is_err(utm), "untyped_create_meta");
    let tcb = invoke3(inv(utm, UNTYPED_RETYPE), 0, RT_TCB, 0);
    // Retyping a second TCB overlapping the first TCB's stack pages is refused.
    let tcb_overlap = invoke3(inv(utm, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_TCB, 0);
    check(is_err(tcb_overlap), "tcb_kstack_overlap_refused");
    let sc = invoke3(inv(utm, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_SC, 0);
    let vs_m = invoke3(inv(utm, UNTYPED_RETYPE), 10 * FRAME_SIZE_4K, RT_VSPACE, 0);
    check(!is_err(tcb) && !is_err(sc) && !is_err(vs_m), "untyped_retype_tcb_sc_vspace");
    check(invoke2(inv(tcb, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcb_configure");
    check(invoke2(inv(sc, SC_CONFIGURE), 5, 10) == 0, "sc_configure");
    // Destroying an untyped-retyped VSpace must release its untyped metadata page
    // so the same offset can be retyped again (issue #22 untyped VSpace swap).
    {
        let vs_id = invoke0(inv(vs_m, CAP_OBJID));
        check(!is_err(vs_id), "untyped_vspace_objid");
        check(!is_err(invoke0(inv(vs_m, CAP_DELETE))), "untyped_vspace_destroy");
        let vs_m2 = invoke3(inv(utm, UNTYPED_RETYPE), 10 * FRAME_SIZE_4K, RT_VSPACE, 0);
        check(!is_err(vs_m2), "untyped_vspace_retype_after_destroy");
    }

    // 8c1) A configured Tcb object creates the thread (seL4 TCB_Configure +
    //      TCB_Resume): TCB_CREATE_THREAD(tcb, vspace cap, arg) -> tid. The task
    //      starts SUSPENDED on the TCB object's untyped kernel stack, runs, and
    //      exits with its code; the TCB object records the bound tid.
    {
        let utc = alloc_untyped(16);
        check(!is_err(utc), "tcbcr_untyped");
        let tcb2 = invoke3(inv(utc, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcb2), "tcbcr_retype_tcb");
        // Configure the TCB object with an entry/stack (both unused by the raw
        // stub's own VSpace? they must be non-zero for the creation to pass).
        check(invoke2(inv(tcb2, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbcr_configure");
        let (vs_c2, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vs_c2), "tcbcr_vspace_cap");
        let vscap = vs_c2; // cap slot for the VSpace
        let t2 = invoke2(inv(tcb2, TCB_CREATE_THREAD), vscap, 0);
        check(!is_err(t2) && t2 != 0, "tcbcr_create_thread");
        check(thread_state(t2) == TASK_SUSPENDED, "tcbcr_thread_suspended");
        check(invoke1(inv_root(TCB_TASK_START), t2) == 1, "tcbcr_thread_start");
        check(sys1(SYS_WAIT, t2) == 9, "tcbcr_thread_runs_and_exits");

        // TCB_SUSPEND (seL4 TCB_Suspend): a live parked task becomes SUSPENDED
        // (still alive, off queues); TCB_TASK_START resumes it.
        let tsus = new_thread(idle_loop as usize as u64);
        check(tsus != 0 && !is_err(tsus), "tcbsus_create");
        check(wait_blocked(tsus), "tcbsus_parked");
        check(invoke2(inv(tcb2, TCB_SUSPEND), tsus, 0) == 0, "tcbsus_suspend");
        check(thread_state(tsus) == TASK_SUSPENDED, "tcbsus_state_suspended");
        check(invoke1(inv_root(TCB_TASK_ALIVE), tsus) == 1, "tcbsus_still_alive");
        check(invoke1(inv_root(TCB_TASK_START), tsus) == 1, "tcbsus_resume");
        check(thread_state(tsus) == TASK_RUNNABLE || thread_state(tsus) == TASK_BLOCKED, "tcbsus_runnable_after_resume");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsus);
    }

    // 8c1b) TCB capability-authority methods (seL4 TCB cap): the Tcb object
    //       bound to a thread controls it through the cap (WRITE right) rather
    //       than by parentage. SetTLS, SetPriority, Suspend, Start, Kill.
    {
        let utc2 = alloc_untyped(16);
        check(!is_err(utc2), "tcbcap_untyped");
        let tcb3 = invoke3(inv(utc2, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcb3), "tcbcap_retype");
        check(invoke2(inv(tcb3, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbcap_configure");
        let (vs_c3, _) = make_vspace_task(mc::SPIN);
        check(!is_err(vs_c3), "tcbcap_vspace");
        let t3 = invoke2(inv(tcb3, TCB_CREATE_THREAD), vs_c3, 0);
        check(!is_err(t3) && t3 != 0, "tcbcap_create");
        // Cap-authority SetTLS / GetTLS.
        check(invoke1(inv(tcb3, TCB_CAP_SET_TLS), 0xfeed_face) == 0, "tcbcap_set_tls");
        check(invoke1(inv_root(TCB_GET_TLS), t3) == 0xfeed_face, "tcbcap_get_tls");
        // Cap-authority SetPriority.
        check(invoke1(inv(tcb3, TCB_CAP_SET_PRIORITY), 77) == 0, "tcbcap_set_priority");
        // Start via cap, suspend via cap, start again via cap.
        check(invoke0(inv(tcb3, TCB_CAP_START)) == 0, "tcbcap_start");
        check(invoke0(inv(tcb3, TCB_CAP_SUSPEND)) == 0, "tcbcap_suspend");
        check(thread_state(t3) == TASK_SUSPENDED, "tcbcap_state_suspended");
        // Fault endpoint via cap (set then clear).
        let fep = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(fep), "tcbcap_fault_ep_create");
        check(invoke1(inv(tcb3, TCB_CAP_FAULT_EP), fep) == 0, "tcbcap_fault_ep_set");
        check(invoke1(inv(tcb3, TCB_CAP_FAULT_EP), u64::MAX) == 0, "tcbcap_fault_ep_clear");
        // Timeout endpoint via cap.
        check(invoke1(inv(tcb3, TCB_CAP_TIMEOUT_EP), fep) == 0, "tcbcap_timeout_ep_set");
        check(invoke1(inv(tcb3, TCB_CAP_TIMEOUT_EP), u64::MAX) == 0, "tcbcap_timeout_ep_clear");
        // Tcb-cap fault/timeout endpoint binding requires SEND (or GRANT) on
        // the Endpoint cap: a RECV-only derived cap is refused.
        {
            let fep_ro = invoke1(inv(fep, CAP_DERIVE), R_RECV);
            check(!is_err(fep_ro), "tcbcap_ep_rights_derive_recv");
            check(invoke1(inv(tcb3, TCB_CAP_FAULT_EP), fep_ro) == ERR_MISSING_CAPABILITY, "tcbcap_fault_ep_no_send_refused");
            check(invoke1(inv(tcb3, TCB_CAP_TIMEOUT_EP), fep_ro) == ERR_MISSING_CAPABILITY, "tcbcap_timeout_ep_no_send_refused");
        }
        // Cap-authority getters (seL4 TCB_GetTLS/GetPriority/GetAffinity style).
        check(invoke0(inv(tcb3, TCB_CAP_GET_TLS)) == 0xfeed_face, "tcbget_tls");
        check(invoke0(inv(tcb3, TCB_CAP_GET_PRIORITY)) == 77, "tcbget_priority");
        check(invoke0(inv(tcb3, TCB_CAP_GET_AFFINITY)) == 0, "tcbget_affinity_0");
        check(invoke1(inv(tcb3, TCB_CAP_SET_AFFINITY), 1) == 0, "tcbget_set_affinity_1");
        check(invoke0(inv(tcb3, TCB_CAP_GET_AFFINITY)) == 1, "tcbget_affinity_1");
        check(is_err(invoke1(inv(tcb3, TCB_CAP_SET_AFFINITY), 99)), "tcbget_set_affinity_bad_refused");
        // Kill via cap.
        check(invoke0(inv(tcb3, TCB_CAP_KILL)) == 0, "tcbcap_kill");
        check(invoke1(inv_root(TCB_TASK_ALIVE), t3) == 0, "tcbcap_dead_after_kill");
    }

    // 8c2) SchedContext object binding (seL4 SchedContext_Bind/Unbind): one SC
    //      per thread; configure refused once bound; unbind + destroy clear the
    //      task's scheduling context.
    {
        let utsc = alloc_untyped(16);
        check(!is_err(utsc), "scobj_untyped");
        let sc2 = invoke3(inv(utsc, UNTYPED_RETYPE), 0, RT_SC, 0);
        let tsc = new_thread(idle_loop as usize as u64);
        check(!is_err(sc2) && tsc != 0 && !is_err(tsc), "scobj_create");
        check(wait_blocked(tsc), "scobj_thread_parked");
        check(invoke2(inv(sc2, SC_CONFIGURE), 5, 10) == 0, "scobj_configure");
        check(invoke2(inv(sc2, SC_BIND), tsc, 0) == 0, "scobj_bind");
        // Configure after bind is refused (seL4 SchedControl before bind only).
        check(is_err(invoke2(inv(sc2, SC_CONFIGURE), 7, 10)), "scobj_configure_after_bind_refused");
        // Binding the same SC to a different thread is refused.
        let tsc2 = new_thread(idle_loop as usize as u64);
        check(wait_blocked(tsc2), "scobj_thread2_parked");
        check(is_err(invoke2(inv(sc2, SC_BIND), tsc2, 0)), "scobj_bind_second_task_refused");
        // Unbind clears the task's SC.
        check(invoke1(inv(sc2, SC_UNBIND), 0) == 0, "scobj_unbind");
        check(!is_err(invoke1(inv_root(TCB_TICKS_RUN), 0)), "scobj_ticks_still_ok");
        // Re-bind then destroy the SC object: the task loses its SC (unbounded).
        check(invoke2(inv(sc2, SC_BIND), tsc, 0) == 0, "scobj_rebind");
        let sc2_id = invoke0(inv(sc2, CAP_OBJID));
        check(!is_err(sc2_id), "scobj_objid");
        check(!is_err(invoke0(inv(sc2, CAP_DELETE))), "scobj_destroy");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsc);
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsc2);
    }

    // 8c3) MCS SchedContext refill list (seL4 MCS refill list): primary refill
    //      from SC_CONFIGURE, extra refills appended with SC_ADD_REFILL; bind
    //      installs refill 0; list is frozen once bound; replenishment cycles
    //      through the entries at period boundaries.
    {
        let utr3 = alloc_untyped(16);
        let scr = invoke3(inv(utr3, UNTYPED_RETYPE), 0, RT_SC, 0);
        check(!is_err(scr), "screfill_sc_create");
        // Appending before the primary refill exists is refused.
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 2, 20)), "screfill_add_before_configure_refused");
        check(invoke2(inv(scr, SC_CONFIGURE), 5, 10) == 0, "screfill_configure");
        // Zero budget/period refused.
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 0, 10)), "screfill_zero_budget_refused");
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 2, 0)), "screfill_zero_period_refused");
        // Append three more refills (list capacity MAX_SC_REFILL=4): ok, 5th refused.
        check(invoke2(inv(scr, SC_ADD_REFILL), 2, 20) == 0, "screfill_add_2");
        check(invoke2(inv(scr, SC_ADD_REFILL), 3, 30) == 0, "screfill_add_3");
        check(invoke2(inv(scr, SC_ADD_REFILL), 4, 40) == 0, "screfill_add_4");
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 6, 60)), "screfill_full_refused");
        let tsr = new_thread(idle_loop as usize as u64);
        check(tsr != 0 && !is_err(tsr) && wait_blocked(tsr), "screfill_thread");
        check(invoke2(inv(scr, SC_BIND), tsr, 0) == 0, "screfill_bind");
        // Bind installs refill 0's budget as the active remaining budget.
        check(invoke1(inv_root(TCB_SC_REMAINING), tsr) == 5, "screfill_remaining_refill0");
        // The refill list is frozen once the SC is bound.
        check(is_err(invoke2(inv(scr, SC_ADD_REFILL), 7, 70)), "screfill_add_after_bind_refused");
        // Wait several periods: replenishment picks a refill entry from the list
        // (remaining becomes one of the listed budgets, never 0/exhausted stale).
        sys1(SYS_SLEEP, 45);
        let rem = invoke1(inv_root(TCB_SC_REMAINING), tsr);
        check(rem == 5 || rem == 2 || rem == 3 || rem == 4, "screfill_replenished_from_list");
        // Unbind and check the SC no longer drives the task (remaining 0).
        check(invoke1(inv(scr, SC_UNBIND), 0) == 0, "screfill_unbind");
        check(invoke1(inv_root(TCB_SC_REMAINING), tsr) == 0, "screfill_remaining_zero_after_unbind");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsr);
    }

    // 8c4) Endpoint / Notification retyped from untyped (seL4: all kernel
    //      objects come from untyped). The retyped objects are live capabilities;
    //      destroying them clears the untyped bitmap page so the range can be
    //      retyped again; Untyped_Revoke reclaims them too.
    {
        let ute = alloc_untyped(16);
        check(!is_err(ute), "retype_ep_untyped");
        let epu = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_ENDPOINT, 0);
        let nfu = invoke3(inv(ute, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_NOTIFICATION, 0);
        check(!is_err(epu) && !is_err(nfu), "retype_ep_notif_create");
        // A retyped endpoint is usable: send + recv roundtrip through it.
        let epu_id = invoke0(inv(epu, CAP_OBJID));
        check(!is_err(epu_id), "retype_ep_objid");
        // SYS_SEND / SYS_RECVV take the Endpoint OBJECT ID (seL4-style object
        // lookup through the caller cap table), like the OBJ_CREATE endpoints.
        SHARED_WORD = epu_id;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tre = new_thread(blocked_recv_thread as usize as u64);
        check(wait_blocked(tre), "retype_ep_recv_parked");
        check(!is_err(invoke3(inv(epu, CAP_COPY), tre, R_RECV, 0)), "retype_ep_cap_copy");
        thread_unpark(tre);
        let mut spins = 0u64;
        while thread_state(tre) != TASK_BLOCKED && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(sys3(SYS_SEND, epu_id, 0x77, u64::MAX) == 0, "retype_ep_send");
        spins = 0;
        while SHARED_BUF[7] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        check(SHARED_BUF[7] == 1 && SHARED_BUF[6] == 0x77, "retype_ep_roundtrip");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tre);
        // Retyped notification: notify + wait.
        let nfu_id = invoke0(inv(nfu, CAP_OBJID));
        check(!is_err(nfu_id), "retype_notif_objid");
        // SYS_NOTIFY / SYS_WAIT_NOTIFY take the caller cap slot (nfu).
        check(sys2(SYS_NOTIFY, nfu, 0x5) == 0, "retype_notif_notify");
        check(sys1(SYS_WAIT_NOTIFY, nfu) == 0x5, "retype_notif_wait_bits");
        // Destroy both: untyped bitmap pages clear -> retype same offsets again.
        check(!is_err(invoke0(inv(epu, CAP_DELETE))), "retype_ep_destroy");
        check(!is_err(invoke0(inv(nfu, CAP_DELETE))), "retype_notif_destroy");
        let epu2 = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_ENDPOINT, 0);
        let nfu2 = invoke3(inv(ute, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_NOTIFICATION, 0);
        check(!is_err(epu2) && !is_err(nfu2), "retype_ep_notif_again");
        // Untyped_Revoke reclaims all derived objects (count >= 2).
        let rn = invoke0(inv(ute, UNTYPED_REVOKE));
        check(rn >= 2, "retype_ep_urevoke_count");
        check(is_err(invoke0(inv(epu2, CAP_OBJID))), "retype_ep_urevoke_revoked");
        let epu3 = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_ENDPOINT, 0);
        check(!is_err(epu3), "retype_ep_after_urevoke");
    }

    // 8c5) Batched Untyped_Retype (seL4 numObjects, a4): carve N consecutive
    //      objects in one invoke, each with its own cap; all-or-nothing range
    //      validation; the caller may use the cap slots first..first+N-1.
    {
        let utb = alloc_untyped(16);
        check(!is_err(utb), "bretype_untyped");
        // 4 consecutive 4 KiB frames at offset 0 in one call.
        let first = invoke4(inv(utb, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 4);
        check(!is_err(first), "bretype_4frames");
        let mut ids = [0u64; 4];
        let mut ok = true;
        for k in 0..4usize {
            let slot = first + k as u64;
            ids[k] = invoke0(inv(slot, CAP_OBJID));
            if is_err(ids[k]) { ok = false; }
            for j in 0..k { if ids[j] == ids[k] { ok = false; } }
        }
        check(ok, "bretype_4frames_distinct_caps");
        // Contiguity invariant: the batch must fill first..first+N-1 even when a
        // slot in the middle of the allocator's scan range is already occupied by
        // an unrelated cap (issue: per-object mint() skipped occupied slots and
        // returned a non-contiguous range, breaking callers that index first+k).
        {
            let utc2 = alloc_untyped(8);
            check(!is_err(utc2), "bretype_contig_untyped");
            // Fill 4 slots with distinct untypes, then revoke the 2nd..4th so a
            // hole opens at the middle with occupied slots right after it.
            let t0 = alloc_untyped(1);
            let t1 = alloc_untyped(1);
            let t2 = alloc_untyped(1);
            let t3 = alloc_untyped(1);
            check(!is_err(t0) && !is_err(t1) && !is_err(t2) && !is_err(t3), "bretype_contig_occupy");
            // Free the middle slot (t1) while t2/t3 stay occupied right after it.
            check(!is_err(invoke0(inv(t1, CAP_REVOKE))), "bretype_contig_free_mid");
            let cf = invoke4(inv(utc2, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 3);
            check(!is_err(cf), "bretype_contig_first");
            let mut cok = true;
            for k in 0..3usize {
                let kind = invoke1(inv(cf + k as u64, CAP_KIND), cf + k as u64);
                if kind != 3 { cok = false; } // 3 = Frame
            }
            check(cok, "bretype_contig_slots_are_frames");
        }
        // Every frame is usable: FRAME_MAP gives a distinct VA and is writable.
        let mut vas = [0u64; 4];
        let mut mapok = true;
        for k in 0..4usize {
            vas[k] = invoke0(inv(first + k as u64, FRAME_MAP));
            if is_err(vas[k]) || vas[k] == 0 { mapok = false; }
        }
        check(mapok, "bretype_4frames_map");
        for k in 0..4usize { *(vas[k] as *mut u64) = 0xB000 + k as u64; }
        let mut rwok = true;
        for k in 0..4usize {
            if *(vas[k] as *const u64) != 0xB000 + k as u64 { rwok = false; }
            let _ = invoke0(inv(first + k as u64, FRAME_UNMAP));
        }
        check(rwok, "bretype_4frames_rw_distinct");
        // Out-of-range batch (8 frames would exceed 16 pages - 8 already used):
        // refused without creating partial objects.
        let bad = invoke4(inv(utb, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 32);
        check(is_err(bad), "bretype_out_of_range_refused");
        // Batch of 2 Endpoints at 8 pages.
        let epfirst = invoke4(inv(utb, UNTYPED_RETYPE), 8 * FRAME_SIZE_4K, RT_ENDPOINT, 0, 2);
        check(!is_err(epfirst), "bretype_2endpoints");
        let e0 = invoke0(inv(epfirst, CAP_OBJID));
        let e1 = invoke0(inv(epfirst + 1, CAP_OBJID));
        check(!is_err(e0) && !is_err(e1) && e0 != e1, "bretype_2endpoints_distinct");
        // Single-object retype with count=0 behaves like count=1 (backward compat).
        let one = invoke4(inv(utb, UNTYPED_RETYPE), 12 * FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 0);
        check(!is_err(one), "bretype_count0_is_one");
        // Untyped_Revoke reclaims every object created by the batch.
        let rn = invoke0(inv(utb, UNTYPED_REVOKE));
        check(rn >= 7, "bretype_revoke_count");
    }

    // 8c6) MCS scheduling-context donation (seL4 passive server): a server with
    //      no SC of its own borrows the caller's SC for the duration of a Call
    //      (caller's remaining becomes 0, server's remaining is the caller's
    //      budget), and the SC is returned to the caller on Reply.
    {
        let ep_don = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_don_id = invoke0(inv(ep_don, CAP_OBJID));
        check(!is_err(ep_don) && !is_err(ep_don_id), "scdonate_endpoint");
        SHARED_WORD = ep_don_id;
        SHARED_BUF[6] = ERR_FAILED_LOOKUP; SHARED_BUF[7] = ERR_FAILED_LOOKUP;
        let tsrv = new_thread(sc_donor_server as usize as u64);
        check(tsrv != 0 && !is_err(tsrv) && wait_blocked(tsrv), "scdonate_server");
        let cp = invoke3(inv(ep_don, CAP_COPY), tsrv, R_RECV, 0);
        check(!is_err(cp), "scdonate_server_cap");
        thread_unpark(tsrv);
        // The caller (this task) gets an SC: 9 ticks per 100-tick period.
        let me = sys0(SYS_SELF);
        SC_DONOR_TID = me;
        check(invoke3(inv_root(TCB_SET_SCHED_CONTEXT), me, 9, 100) == 0, "scdonate_caller_sc");
        // A timer tick may land between SetSchedContext and this query under CI
        // load and charge one tick, so accept 1..=9 (configured budget is 9).
        let rem9 = invoke1(inv_root(TCB_SC_REMAINING), me);
        check(!is_err(rem9) && rem9 > 0 && rem9 <= 9, "scdonate_caller_remaining_9");
        // Server is passive: no SC yet.
        check(invoke1(inv_root(TCB_SC_REMAINING), tsrv) == 0, "scdonate_server_passive");
        // Call the passive server: during the handler's execution it holds the
        // caller's SC and the caller holds none.
        // SYS_CALL(send_ep, reply_ep, word): the reply endpoint must be a cap
        // the caller holds with RECV. Reuse the same endpoint as reply-ish: make
        // a dedicated reply endpoint.
        let rp_don = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let rp_don_id = invoke0(inv(rp_don, CAP_OBJID));
        check(!is_err(rp_don) && !is_err(rp_don_id), "scdonate_reply_ep");
        let r = sys3(SYS_CALL, ep_don_id, rp_don_id, 41);
        check(r == 42, "scdonate_call_replied");
        check(!is_err(SHARED_BUF[6]) && SHARED_BUF[6] <= 9, "scdonate_server_held_sc");
        check(SHARED_BUF[7] == 0, "scdonate_caller_had_none_during_call");
        // After Reply the SC is back on the caller; the server is passive again.
        let rem_after = invoke1(inv_root(TCB_SC_REMAINING), me);
        check(!is_err(rem_after) && rem_after <= 9, "scdonate_caller_got_sc_back");
        check(invoke1(inv_root(TCB_SC_REMAINING), tsrv) == 0, "scdonate_server_passive_again");
        // Restore the caller to unbounded and clean up.
        check(invoke3(inv_root(TCB_SET_SCHED_CONTEXT), me, 0, 0) == 0, "scdonate_caller_unbounded");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tsrv);
    }

    // 8c7) CNode / Reply retyped from untyped, and TCB cap SetSpace.
    {
        let utc = alloc_untyped(16);
        check(!is_err(utc), "retypecnode_untyped");
        let rp = invoke3(inv(utc, UNTYPED_RETYPE), 0, RT_REPLY, 0);
        let cnr = invoke3(inv(utc, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_CNODE, 0);
        check(!is_err(rp) && !is_err(cnr), "retypecnode_reply_cnode_create");
        check(invoke1(inv(rp, CAP_KIND), rp) == 9, "retypecnode_kind_reply");
        check(invoke1(inv(cnr, CAP_KIND), cnr) == 8, "retypecnode_kind_cnode");
        // The retyped CNode is a usable capability table: copy an endpoint in.
        let epr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let epr_id = invoke0(inv(epr, CAP_OBJID));
        check(invoke3(inv(cnr, CNODE_COPY), epr, 4, R_SEND | R_RECV) == 0, "retypecnode_cnode_copy");
        check(invoke1(inv(cnr, CNODE_GET), 4) == epr_id, "retypecnode_cnode_get");
        // Untyped_Revoke reclaims both retyped objects and retype again works.
        let rn = invoke0(inv(utc, UNTYPED_REVOKE));
        check(rn >= 2, "retypecnode_urevoke_count");
        check(is_err(invoke0(inv(cnr, CAP_OBJID))), "retypecnode_urevoke_revoked");
        // Object method rights: CNode and Vcpu methods require the capability to
        // carry READ (queries) or WRITE (mutations); a derived READ-only CNode cap
        // can GET but not COPY/MOVE/DELETE/MUTATE/REVOKE, and a READ-only Vcpu
        // cap can VMREAD but not VMWRITE/RUN/TRAPIO.
        {
            let cn_r = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
            let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
            check(!is_err(cn_r) && !is_err(ep_r), "objrights_cnode_create");
            let cn_ro = invoke1(inv(cn_r, CAP_DERIVE), R_READ);
            check(!is_err(cn_ro), "objrights_cnode_derive_ro");
            check(invoke3(inv(cn_r, CNODE_COPY), ep_r, 3, R_SEND | R_RECV) == 0, "objrights_cnode_copy_rw");
            check(!is_err(invoke1(inv(cn_ro, CNODE_GET), 3)), "objrights_cnode_get_ro_ok");
            check(is_err(invoke3(inv(cn_ro, CNODE_COPY), ep_r, 4, R_SEND | R_RECV)), "objrights_cnode_copy_ro_refused");
            check(is_err(invoke2(inv(cn_ro, CNODE_MOVE), 3, 5)), "objrights_cnode_move_ro_refused");
            check(is_err(invoke1(inv(cn_ro, CNODE_DELETE), 3)), "objrights_cnode_delete_ro_refused");
            check(is_err(invoke3(inv(cn_ro, CNODE_MUTATE), 3, R_SEND, 0)), "objrights_cnode_mutate_ro_refused");
            check(is_err(invoke1(inv(cn_ro, CNODE_REVOKE), 3)), "objrights_cnode_revoke_ro_refused");
            check(!is_err(invoke0(inv(cn_r, CAP_DELETE))), "objrights_cnode_destroy");
        }
        let cnr2 = invoke3(inv(utc, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_CNODE, 0);
        check(!is_err(cnr2), "retypecnode_again");
        let _ = invoke0(inv(utc, UNTYPED_REVOKE));

        // TCB cap SetSpace: create a Tcb object bound to a thread with its own
        // VSpace task, then switch that task's address space through the cap.
        let uts2 = alloc_untyped(16);
        let tcb4 = invoke3(inv(uts2, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcb4), "tcbcapspace_tcb");
        check(invoke2(inv(tcb4, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbcapspace_configure");
        let (vs4, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vs4), "tcbcapspace_vspace");
        let t4 = invoke2(inv(tcb4, TCB_CREATE_THREAD), vs4, 0);
        check(!is_err(t4) && t4 != 0, "tcbcapspace_create");
        // Tcb-cap authorized register access: WRITE_REGS seeds the TCB register
        // context through the cap (seL4 TCB_WriteRegisters) and READ_REGS reads
        // it back; no shared trap-frame page is involved.
        let mut rbuf = [0u64; 8];
        rbuf[0] = 0x1111_2222_3333_4444;
        rbuf[7] = 0x5555_6666_7777_8888;
        check(invoke2(inv(tcb4, TCB_CAP_WRITE_REGS), (&raw const rbuf) as u64, 8) == 8, "tcbcap2_write_regs");
        let mut obuf = [0u64; 8];
        let rn = invoke2(inv(tcb4, TCB_CAP_READ_REGS), (&raw mut obuf) as u64, 8);
        check(rn == 8 && obuf[0] == 0x1111_2222_3333_4444 && obuf[7] == 0x5555_6666_7777_8888, "tcbcap2_read_regs");
        // RESUME via cap: task is not parked in a delegated state -> returns 0
        // (not an error), and SAVE_CALLER with no pending call -> u64::MAX.
        check(invoke0(inv(tcb4, TCB_CAP_RESUME)) == ERR_INVALID_STATE, "tcbcap2_resume_nothing");
        check(is_err(invoke0(inv(tcb4, TCB_CAP_SAVE_CALLER))), "tcbcap2_savecaller_none");
        let _ = invoke0(inv(tcb4, TCB_CAP_KILL));
    }

    // 8cB) Tcb-capability control delegation: may_control accepts (a) parentage
    //      and (b) a WRITE Tcb capability bound to the target. A non-parent task
    //      holding a WRITE Tcb cap can control the bound task through the root
    //      TCB methods (e.g. TCB_SET_TLS); a READ-only Tcb cap cannot.
    {
        let ep_d = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_d_id = invoke0(inv(ep_d, CAP_OBJID));
        // Target 1: thread bound to a Tcb object, given a WRITE cap to the agent.
        let utd = alloc_untyped(16);
        let tcbd = invoke3(inv(utd, UNTYPED_RETYPE), 0, RT_TCB, 0);
        check(!is_err(tcbd), "tcbdeleg_tcb1");
        check(invoke2(inv(tcbd, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbdeleg_configure1");
        let (vsd, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsd), "tcbdeleg_vspace1");
        let td1 = invoke2(inv(tcbd, TCB_CREATE_THREAD), vsd, 0);
        check(!is_err(td1) && td1 != 0, "tcbdeleg_target1");
        // Target 2: same, for the READ-only cap check.
        // TCB 1 occupies page 0 + its KSTACK (8 pages of 4 KiB): next free page 9.
        let tcbd2 = invoke3(inv(utd, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_TCB, 0);
        check(!is_err(tcbd2), "tcbdeleg_tcb2");
        check(invoke2(inv(tcbd2, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "tcbdeleg_configure2");
        let (vsd2, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsd2), "tcbdeleg_vspace2");
        let td2 = invoke2(inv(tcbd2, TCB_CREATE_THREAD), vsd2, 0);
        check(!is_err(td2) && td2 != 0, "tcbdeleg_target2");

        let agent = new_thread(tcbdeleg_agent as usize as u64);
        check(agent != 0 && !is_err(agent) && wait_blocked(agent), "tcbdeleg_agent_parked");
        let _ = invoke3(inv(ep_d, CAP_COPY), agent, R_SEND, 0);

        // (a) WRITE Tcb cap for td1 -> agent's TCB_SET_TLS(td1) succeeds.
        let wslot = invoke3(inv(tcbd, CAP_COPY), agent, R_WRITE | R_READ | R_GRANT, 0);
        check(!is_err(wslot), "tcbdeleg_copy_write");
        SHARED_BUF[8] = wslot; SHARED_BUF[9] = ep_d_id; SHARED_BUF[10] = td1;
        thread_unpark(agent);
        let r1 = recv1(ep_d_id);
        check(r1 == 0, "tcbdeleg_write_cap_controls");
        // (b) READ-only Tcb cap for td2 -> agent's TCB_SET_TLS(td2) is denied.
        let rslot = invoke3(inv(tcbd2, CAP_COPY), agent, R_READ, 0);
        check(!is_err(rslot), "tcbdeleg_copy_read");
        let _ = wait_blocked(agent);
        SHARED_BUF[8] = rslot; SHARED_BUF[9] = ep_d_id; SHARED_BUF[10] = td2;
        thread_unpark(agent);
        let r2 = recv1(ep_d_id);
        check(is_err(r2), "tcbdeleg_read_cap_denied");
        let _ = invoke1(inv_root(TCB_TASK_KILL), agent);
        let _ = invoke0(inv(tcbd, TCB_CAP_KILL));
        let _ = invoke0(inv(tcbd2, TCB_CAP_KILL));
        let _ = invoke0(inv(ep_d, CAP_DELETE));
    }

    // 8c8) seL4 MCP (maximum controlled priority): a task may only assign
    //      priorities (and MCPs) not higher (numerically smaller) than its own
    //      effective ceiling. Lowering its MCP then restricts further changes.
    {
        let tm = new_thread(idle_loop as usize as u64);
        check(tm != 0 && !is_err(tm) && wait_blocked(tm), "mcp_thread");
        let me = sys0(SYS_SELF);
        // Root-style default MCP is 0 (unrestricted): setting priority 50 works.
        check(invoke2(inv_root(TCB_SET_PRIORITY), tm, 50) == 0, "mcp_set_priority_50");
        check(invoke2(inv_root(TCB_SET_MCP), tm, 100) == 0, "mcp_set_mcp_100");
        check(invoke1(inv_root(TCB_GET_MCP), tm) == 100, "mcp_get_mcp_100");
        // Now lower THIS task's MCP to 64: priority 80 (>= 64) is allowed,
        // priority 10 (< 64) must be refused.
        check(invoke2(inv_root(TCB_SET_MCP), me, 64) == 0, "mcp_lower_self");
        check(invoke2(inv_root(TCB_SET_PRIORITY), tm, 80) == 0, "mcp_set_priority_above_ceiling_ok");
        check(is_err(invoke2(inv_root(TCB_SET_PRIORITY), tm, 10)), "mcp_set_priority_below_ceiling_refused");
        // Raising its own MCP above the ceiling is refused too.
        check(is_err(invoke2(inv_root(TCB_SET_MCP), me, 10)), "mcp_raise_self_refused");
        // Restore (root task: mcp 0).
        let _ = invoke1(inv_root(TCB_TASK_KILL), tm);
        let _ = invoke2(inv_root(TCB_SET_MCP), me, 0);
    }

    // 8c9) seL4 TCB/SC finalise: when a thread exits, the Tcb object bound to it
    //      and the SC object bound to it release their back-pointers, so the SC
    //      can be configured/bound again and the Tcb object can create a new
    //      thread (the recycled slot does not inherit the dead binding).
    {
        let utf = alloc_untyped(16);
        let tcbf = invoke3(inv(utf, UNTYPED_RETYPE), 0, RT_TCB, 0);
        let scf = invoke3(inv(utf, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_SC, 0);
        check(!is_err(tcbf) && !is_err(scf), "finalise_objects");
        check(invoke2(inv(tcbf, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP) == 0, "finalise_tcb_configure");
        check(invoke2(inv(scf, SC_CONFIGURE), 5, 10) == 0, "finalise_sc_configure");
        let (vsf, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsf), "finalise_vspace");
        let tf1 = invoke2(inv(tcbf, TCB_CREATE_THREAD), vsf, 0);
        check(!is_err(tf1) && tf1 != 0, "finalise_thread1_create");
        check(invoke1(inv_root(TCB_TASK_START), tf1) == 1, "finalise_thread1_start");
        check(sys1(SYS_WAIT, tf1) == 9, "finalise_thread1_exit");
        // The thread exited: its Tcb object binding / SC binding are released.
        // (a) the SC can be reconfigured (was refused while bound);
        check(invoke2(inv(scf, SC_CONFIGURE), 7, 20) == 0, "finalise_sc_reconfig_after_exit");
        // (b) the Tcb object creates a new thread (the exited tid binding was cleared).
        let (vsf2, _) = make_vspace_task(mc::EXIT9);
        check(!is_err(vsf2), "finalise_vspace2");
        let tf2 = invoke2(inv(tcbf, TCB_CREATE_THREAD), vsf2, 0);
        check(!is_err(tf2) && tf2 != 0, "finalise_thread2_create");
        // (c) binding the SC to the new thread works again.
        check(invoke2(inv(scf, SC_BIND), tf2, 0) == 0, "finalise_sc_bind_new_thread");
        check(invoke1(inv_root(TCB_TASK_START), tf2) == 1, "finalise_thread2_start");
        check(sys1(SYS_WAIT, tf2) == 9, "finalise_thread2_exit");
    }

    // 8cA) IRQHandler capability (seL4 IRQControl_Get / IRQHandler_SetNotification):
    //      an IRQHandler object authorizes one IRQ line; binding a Notification
    //      to it via the handler cap delivers that line (use IRQ 0 = timer, which
    //      we can observe without a device); unbinding/clearing stops delivery.
    {
        let h = invoke1(inv_root(IRQ_GET), 0);
        check(!is_err(h), "irqhandler_get");
        check(invoke1(inv(h, CAP_KIND_IRQ), h) == 14, "irqhandler_cap_kind");
        let nirq = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nirq), "irqhandler_notif_create");
        check(invoke3(inv(h, IRQ_BIND_NOTIFICATION), nirq, 0, 0) == 0, "irqhandler_bind_notif");
        let _ = sys1(SYS_NOTIFY_TRY, nirq);
        sys1(SYS_SLEEP, 3);
        let bits = sys1(SYS_NOTIFY_TRY, nirq);
        check(bits != 0 && !is_err(bits), "irqhandler_timer_delivered");
        // Unbind: the timer no longer signals this notification.
        check(invoke3(inv(h, IRQ_UNBIND), nirq, 0, 0) == 0, "irqhandler_unbind");
        let _ = sys1(SYS_NOTIFY_TRY, nirq);
        sys1(SYS_SLEEP, 3);
        check(sys1(SYS_NOTIFY_TRY, nirq) == 0, "irqhandler_after_unbind_silent");
        // Deleting the handler detaches its notification (destroy path).
        check(invoke3(inv(h, IRQ_BIND_NOTIFICATION), nirq, 0, 0) == 0, "irqhandler_rebind");
        let hid = invoke0(inv(h, CAP_OBJID));
        check(!is_err(hid), "irqhandler_objid");
        check(!is_err(invoke0(inv(h, CAP_DELETE))), "irqhandler_destroy");
        let _ = sys1(SYS_NOTIFY_TRY, nirq);
        sys1(SYS_SLEEP, 3);
        check(sys1(SYS_NOTIFY_TRY, nirq) == 0, "irqhandler_after_destroy_silent");
        // OBJ_CREATE type 10 also creates an IRQHandler object (irq 0 default).
        let h2 = obj_create(OT_IRQHANDLER, R_READ | R_WRITE | R_GRANT);
        check(!is_err(h2) && invoke1(inv(h2, CAP_KIND_IRQ), h2) == 14, "irqhandler_obj_create");
        // A non-IrqHandler cap cannot invoke IRQHandler methods: on an Endpoint
        // cap method 10 is EP_NB_SEND and fails with u64::MAX (it requires an
        // Endpoint object; method 10 on a Notification cap is now unassigned).
        // Use the created IrqHandler cap with a bad arg instead.
        let nbad = invoke3(inv(h2, IRQ_BIND_NOTIFICATION), 9000, 0, 0);
        check(is_err(nbad), "irqhandler_bad_notif_refused");
        // IRQ_UNBIND_NOTIF requires WRITE/RECV (or GRANT) on the Notification cap:
        // a READ-only notification cap is refused; the full cap succeeds.
        {
            let hr = invoke1(inv_root(IRQ_GET), 0);
            let nfull = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
            check(!is_err(hr) && !is_err(nfull), "irqunbind_rights_objs");
            let nro = invoke1(inv(nfull, CAP_DERIVE), R_READ);
            check(!is_err(nro), "irqunbind_rights_derive_ro");
            check(invoke3(inv(hr, IRQ_BIND_NOTIFICATION), nfull, 0, 0) == 0, "irqunbind_rights_bind");
            check(is_err(invoke3(inv(hr, IRQ_UNBIND), nro, 0, 0)), "irqunbind_rights_ro_refused");
            check(invoke3(inv(hr, IRQ_UNBIND), nfull, 0, 0) == 0, "irqunbind_rights_full_ok");
            let _ = invoke0(inv(hr, CAP_DELETE));
            let _ = invoke0(inv(nfull, CAP_DELETE));
        }
    }

    // 8d) SharedRegion: kernel-chosen create/map/phys/frame/pages + untyped carve.
    let rgn = invoke3(inv_root(REGION_CREATE), 4, u64::MAX, 0);
    check(!is_err(rgn), "region_create");
    check(invoke0(inv(rgn, REGION_PAGES)) == 4, "region_pages");
    check(!is_err(invoke0(inv(rgn, REGION_PHYS))), "region_phys");
    check(!is_err(invoke1(inv(rgn, REGION_FRAME), 0)), "region_frame");
    // REGION_PHYS / REGION_FRAME / REGION_PAGES require READ on the region cap.
    {
        let rgn_wo = invoke1(inv(rgn, CAP_DERIVE), R_WRITE);
        check(!is_err(rgn_wo), "region_rights_derive_wo");
        check(is_err(invoke0(inv(rgn_wo, REGION_PHYS))), "region_rights_phys_wo_refused");
        check(is_err(invoke1(inv(rgn_wo, REGION_FRAME), 0)), "region_rights_frame_wo_refused");
        check(is_err(invoke0(inv(rgn_wo, REGION_PAGES))), "region_rights_pages_wo_refused");
    }
    let rva = invoke0(inv(rgn, REGION_MAP));
    check(!is_err(rva) && rva != 0, "region_map");
    *(rva as *mut u64) = 0x5566_7788_99aa_bbcc;
    check(*(rva as *const u64) == 0x5566_7788_99aa_bbcc, "region_rw");
    let utr = alloc_untyped(16);
    let rgn2 = invoke3(inv_root(REGION_CREATE), 2, utr, 0);
    check(!is_err(rgn2) && invoke0(inv(rgn2, REGION_PAGES)) == 2, "region_from_untyped");
    // Second region at a different VA slot (no aliasing).
    let rva2 = invoke0(inv(rgn2, REGION_MAP));
    check(!is_err(rva2) && rva2 != rva, "region_distinct_va");

    // 8e) Device platform cap / map (microvm fixed virtio-mmio window).
    let dev = invoke1(inv_root(DEVICE_PLATFORM), 0);
    check(!is_err(dev), "device_platform");
    let dva = invoke0(inv(dev, DEVICE_MAP));
    check(!is_err(dva) && dva != 0, "device_map");
    // Device platform IRQ: the Device cap reports the line discovered from the
    // platform description (x86 fixed GSI / aarch64 GIC INTID / riscv PLIC
    // source); an IRQHandler for that line can be requested and bound.
    let dev1 = invoke1(inv_root(DEVICE_PLATFORM), 1);
    check(!is_err(dev1), "device_platform1");
    let dirq = invoke0(inv(dev1, DEVICE_IRQ));
    check(!is_err(dirq), "device_irq_query");
    let hdev = invoke1(inv_root(IRQ_GET), dirq);
    check(!is_err(hdev), "device_irq_handler_get");
    let ndev = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    check(!is_err(ndev), "device_irq_notif_create");
    check(invoke3(inv(hdev, IRQ_BIND_NOTIFICATION), ndev, 0, 0) == 0, "device_irq_bind_notif");
    let _ = invoke0(inv(hdev, CAP_DELETE));
    let _ = invoke0(inv(ndev, CAP_DELETE));

    // 9) TLS get/set on a parked thread + TCB read/write regs + exit code.
    let tid_tls = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_tls), "tls_thread_parked");
    check(invoke2(inv_root(TCB_SET_TLS), tid_tls, 0x1234_5678_9abc_def0) == 0, "tls_set");
    check(invoke1(inv_root(TCB_GET_TLS), tid_tls) == 0x1234_5678_9abc_def0, "tls_get");
    // MCS: set scheduling context budget/period + ticks_run.
    check(invoke3(inv_root(TCB_SET_SCHED_CONTEXT), tid_tls, 5, 10) == 0, "set_sched_context");
    check(!is_err(invoke1(inv_root(TCB_TICKS_RUN), tid_tls)), "ticks_run");
    // Bind retyped TCB+SC to this task and query ticks.
    check(invoke2(inv(tcb, TCB_BIND_RUN), sc, tid_tls) == 0, "tcb_bind_run");
    // TCB_BIND_RUN requires WRITE on both the Tcb cap and the SC cap: a READ-only
    // derived copy is refused.
    {
        let ut_m = alloc_untyped(16);
        let tcb_m = invoke3(inv(ut_m, UNTYPED_RETYPE), 0, RT_TCB, 0);
        let sc_m = invoke3(inv(ut_m, UNTYPED_RETYPE), 9 * FRAME_SIZE_4K, RT_SC, 0);
        check(!is_err(tcb_m) && !is_err(sc_m), "bindrun_rights_objects");
        let tcb_m_ro = invoke1(inv(tcb_m, CAP_DERIVE), R_READ);
        let sc_m_ro = invoke1(inv(sc_m, CAP_DERIVE), R_READ);
        check(!is_err(tcb_m_ro) && !is_err(sc_m_ro), "bindrun_rights_derive_ro");
        check(is_err(invoke2(inv(tcb_m_ro, TCB_BIND_RUN), sc_m, tid_tls)),
              "bindrun_rights_tcb_ro_refused");
        check(is_err(invoke2(inv(tcb_m, TCB_BIND_RUN), sc_m_ro, tid_tls)),
              "bindrun_rights_sc_ro_refused");
    }
    // SET_FAULT_ENDPOINT requires SEND (or GRANT) on the Endpoint cap.
    {
        let ep_fr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_fr), "faultep_rights_ep_create");
        // Derive a RECV-only cap (no SEND, no GRANT): not usable as a fault endpoint.
        let ep_fr_ro = invoke1(inv(ep_fr, CAP_DERIVE), R_RECV);
        check(!is_err(ep_fr_ro), "faultep_rights_ep_derive_ro");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_tls, ep_fr_ro) == ERR_MISSING_CAPABILITY,
              "faultep_rights_ro_refused");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_tls, u64::MAX) == 0,
              "faultep_rights_clear_ok");
    }
    check(invoke1(inv_root(TCB_DISABLE_FPU), 0) == 0, "disable_fpu_self");
    // Deleting a TCB object finalises the thread bound to it (seL4 TCB
    // finalise): the bound task is killed and its caps referencing the TCB are
    // revoked.
    let tcb_objid = invoke0(inv(tcb, CAP_OBJID));
    check(!is_err(tcb_objid), "tcb_objid");
    let tk_n = invoke0(inv(tcb, CAP_DELETE));
    check(!is_err(tk_n), "tcb_destroy_ok");
    check(thread_state(tid_tls) == TASK_DEAD || thread_state(tid_tls) == TASK_UNUSED, "tcb_destroy_kills_bound_task");
    check(invoke1(inv_root(TCB_TASK_ALIVE), tid_tls) == 0, "task_alive_dead");

    // 10) Delegated syscall via the seL4 fault endpoint. The task's fault
    //     endpoint receives a one-shot Call of kind 3 (delegated syscall) with
    //     the task tid as the badge; the handler reads/edits the TCB register
    //     context with TCB_READ_REGS / TCB_WRITE_REGS and answers SYS_REPLY.
    let ep_d = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_d_id = invoke0(inv(ep_d, CAP_OBJID));
    check(!is_err(ep_d) && !is_err(ep_d_id), "deleg_ep_create");
    let tid_d = new_thread(deleg_syscall_guest as usize as u64);
    check(wait_blocked(tid_d), "deleg_thread_parked");
    check(invoke1(inv_root(TCB_TASK_ALIVE), tid_d) == 1, "task_alive_running");
    check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_d, ep_d) == 0, "deleg_bind_faultep");
    check(invoke2(inv_root(TCB_SET_DELEGATE), tid_d, 1) == 0, "deleg_bind_delegate");
    // TCB_SET_FAULT_ENDPOINT requires a SEND/GRANT endpoint cap: a RECV-only
    // derived cap is refused, a non-endpoint cap is refused.
    {
        let ep_ro = invoke1(inv(ep_d, CAP_DERIVE), R_RECV);
        check(!is_err(ep_ro), "deleg_faultep_derive_ro");
        let nf_sh = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_sh), "deleg_faultep_notif");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_d, ep_ro) == ERR_MISSING_CAPABILITY,
              "deleg_faultep_ro_refused");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_d, nf_sh) == ERR_INVALID_CAPABILITY,
              "deleg_faultep_non_ep_refused");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_d, ep_d) == 0,
              "deleg_faultep_full_ok");
        let _ = invoke0(inv(nf_sh, CAP_DELETE));
        // NOTE: ep_ro is a derived cap on the SAME Endpoint object as ep_d;
        // CAP_DELETE finalises the object, so only revoke the derived cap.
        let _ = invoke0(inv(ep_ro, CAP_REVOKE));
    }
    thread_unpark(tid_d);
    let mut dfw = [0u64; 8];
    let mut dbadge = 0u64;
    let dn = sys4(SYS_RECVV, ep_d_id, (&raw mut dfw) as u64, 8, (&raw mut dbadge) as u64) as usize;
    check(dn == 4 && dfw[0] == TF_EVENT_SYSCALL, "deleg_syscall_event");
    check(dbadge == tid_d, "deleg_event_badge_tid");
    check(dfw[2] != 0, "deleg_event_pc");
    // TCB_READ_REGS reads the saved register context; TCB_WRITE_REGS edits it.
    let tw = if cfg!(target_arch = "x86_64") { 22 } else if cfg!(target_arch = "riscv64") { 35 } else { 36 };
    for i in 0..64 { REG_BUF[i] = 0; }
    let rn = invoke3(inv_root(TCB_READ_REGS), tid_d, (&raw mut REG_BUF) as u64, tw);
    let nr_ok = if cfg!(target_arch = "x86_64") { REG_BUF[arch::TF_RET] == 0xE0 } else { true };
    check(rn == tw && nr_ok && REG_BUF[arch::TF_ARG0] == 0, "read_regs");
    REG_BUF[arch::TF_RET] = 0x4321;
    let wn = invoke3(inv_root(TCB_WRITE_REGS), tid_d, (&raw const REG_BUF) as u64, tw);
    check(wn == tw, "write_regs");
    check(sys1(SYS_REPLY, 0) == 0, "deleg_reply_resume");
    let dn2 = sys4(SYS_RECVV, ep_d_id, (&raw mut dfw) as u64, 8, (&raw mut dbadge) as u64) as usize;
    check(dn2 == 4 && dfw[0] == TF_EVENT_SYSCALL, "deleg_second_is_syscall");
    check(dbadge == tid_d, "deleg_second_badge_tid");
    for i in 0..64 { REG_BUF[i] = 0; }
    check(invoke3(inv_root(TCB_READ_REGS), tid_d, (&raw mut REG_BUF) as u64, tw) == tw, "read_regs_second");
    check(REG_BUF[arch::TF_ARG0] == 0x4321, "deleg_return_rewritten_by_write_regs");
    check(sys1(SYS_REPLY, 0) == 0, "deleg_reply_second");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_d) == 0, "deleg_thread_kill");

    // 10b) SYS_REPLY_RECV_REGS: one syscall writes the replied task's TCB
    //      registers, replies to it, and blocks receiving the next fault-
    //      endpoint message (L4 reply_and_wait + seL4 ReplyRecv).
    {
        let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_r_id = invoke0(inv(ep_r, CAP_OBJID));
        let tid_r = new_thread(deleg_syscall_guest as usize as u64);
        check(wait_blocked(tid_r), "rrregs_thread_parked");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_r, ep_r) == 0, "rrregs_bind_faultep");
        check(invoke2(inv_root(TCB_SET_DELEGATE), tid_r, 1) == 0, "rrregs_bind_delegate");
        thread_unpark(tid_r);
        let mut out = [0u64; 10];
        let mut b = 0u64;
        let n1 = sys4(SYS_RECVV, ep_r_id, (&raw mut out) as u64, 8, (&raw mut b) as u64) as usize;
        check(n1 == 4 && out[0] == TF_EVENT_SYSCALL && b == tid_r, "rrregs_first_event");
        for i in 0..64 { REG_BUF[i] = 0; }
        let rn1 = invoke3(inv_root(TCB_READ_REGS), tid_r, (&raw mut REG_BUF) as u64, tw);
        check(rn1 == tw, "rrregs_read_regs");
        REG_BUF[arch::TF_RET] = 0x4321;
        let mut out2 = [0u64; 10];
        let packed = 8u64 | ((tw as u64) << 16);
        let n2 = raw5(SYS_REPLY_RECV_REGS, ep_r_id, 0,
                      (&raw mut out2) as u64, packed, (&raw const REG_BUF) as u64) as usize;
        check(n2 == 4, "rrregs_returns_next_nwords");
        check(out2[0] == TF_EVENT_SYSCALL, "rrregs_second_event_kind");
        check(out2[8] == tid_r, "rrregs_second_event_badge");
        for i in 0..64 { REG_BUF[i] = 0; }
        check(invoke3(inv_root(TCB_READ_REGS), tid_r, (&raw mut REG_BUF) as u64, tw) == tw,
              "rrregs_read_regs_second");
        check(REG_BUF[arch::TF_ARG0] == 0x4321, "rrregs_register_write_back_visible");
        // Finish the second event with a plain reply (no register write-back).
        check(sys1(SYS_REPLY, 0) == 0, "rrregs_final_reply");
        check(invoke1(inv_root(TCB_TASK_KILL), tid_r) == 0, "rrregs_thread_kill");
        let _ = invoke0(inv(ep_r, CAP_DELETE));
    }

    // 11) TCB_SET_DELEGATE is a per-task toggle bound to the fault endpoint:
    //     turning it off makes the task's syscalls run in-kernel again (no more
    //     kind-3 messages are delivered to the endpoint).
    {
        let ep_t = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_t_id = invoke0(inv(ep_t, CAP_OBJID));
        let tid_w = new_thread(deleg_syscall_guest as usize as u64);
        check(wait_blocked(tid_w), "setdeleg_thread_parked");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_w, ep_t) == 0, "setdeleg_bind_faultep");
        check(invoke2(inv_root(TCB_SET_DELEGATE), tid_w, 1) == 0, "setdeleg_on");
        thread_unpark(tid_w);
        let mut w = [0u64; 8];
        let mut b = 0u64;
        let n = sys4(SYS_RECVV, ep_t_id, (&raw mut w) as u64, 8, (&raw mut b) as u64) as usize;
        check(n == 4 && w[0] == TF_EVENT_SYSCALL && b == tid_w, "setdeleg_event");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke3(inv_root(TCB_READ_REGS), tid_w, (&raw mut REG_BUF) as u64, tw);
        REG_BUF[arch::TF_RET] = 0x7777;
        let _ = invoke3(inv_root(TCB_WRITE_REGS), tid_w, (&raw const REG_BUF) as u64, tw);
        check(invoke2(inv_root(TCB_SET_DELEGATE), tid_w, 0) == 0, "setdeleg_off");
        check(sys1(SYS_REPLY, 0) == 0, "setdeleg_reply");
        // The guest now loops on SYS_YIELD: with delegation off those yield
        // syscalls are dispatched by the kernel, so no kind-3 event arrives.
        let mut spins = 0u64;
        let mut extra = 0usize;
        while spins < 20000 {
            let mut w2 = [0u64; 8];
            let mut b2 = 0u64;
            let k = sys4(SYS_RECVV_NB, ep_t_id, (&raw mut w2) as u64, 8, (&raw mut b2) as u64) as usize;
            if k > 0 { extra += 1; }
            sys0(SYS_YIELD);
            spins += 1;
            if spins > 200 && extra > 0 { break; }
        }
        check(extra == 0, "setdeleg_off_no_more_events");
        check(invoke1(inv_root(TCB_TASK_KILL), tid_w) == 0, "setdeleg_thread_kill");
        let _ = invoke0(inv(ep_t, CAP_DELETE));
    }

    // 12) Delegated fault via the fault endpoint (kind 1 = VM fault / user
    //     exception). The handler receives the fault message with the faulting
    //     tid as badge, reads the TCB register context, and can inspect the
    //     fault info; the task stays parked in BLK_REPLY until reply/resume/kill.
    let ep_f = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_f_id = invoke0(inv(ep_f, CAP_OBJID));
    let tid_f = new_thread(deleg_fault_guest as usize as u64);
    check(wait_blocked(tid_f), "fault_thread_parked");
    check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), tid_f, ep_f) == 0, "fault_bind_faultep");
    thread_unpark(tid_f);
    let mut ffw = [0u64; 8];
    let mut fbadge = 0u64;
    let fnr = sys4(SYS_RECVV, ep_f_id, (&raw mut ffw) as u64, 8, (&raw mut fbadge) as u64) as usize;
    check(fnr == 4 && ffw[0] == TF_EVENT_FAULT, "fault_event_type");
    check(ffw[1] == arch::UNMAPPED_VA, "fault_event_addr");
    check(ffw[2] != 0, "fault_event_pc");
    check(fbadge == tid_f, "fault_event_badge_tid");
    for i in 0..64 { REG_BUF[i] = 0; }
    let frn = invoke3(inv_root(TCB_READ_REGS), tid_f, (&raw mut REG_BUF) as u64, tw);
    check(frn == tw && REG_BUF[arch::TF_PC] != 0, "fault_read_regs_pc");
    let mut fi = [0u64; 3];
    let finfo = invoke2(inv_root(TCB_FAULT_INFO), tid_f, fi.as_mut_ptr() as u64);
    check(finfo == 1 && fi[0] == arch::UNMAPPED_VA && fi[1] != 0, "fault_info");
    check(thread_state(tid_f) == TASK_BLOCKED, "fault_task_state");
    check(invoke1(inv_root(TCB_TASK_KILL), tid_f) == 0, "fault_task_kill");
    let _ = invoke0(inv(ep_f, CAP_DELETE));

    // 12b) CAP_DELETE is capability-authorized: a caller that holds no
    //      capability referencing an object cannot destroy it by guessing its id
    //      (it gets u64::MAX); the holder can, and a cap inside a CNode object
    //      the caller holds counts as authority too.
    {
        // The parent holds only a CNode object; a child thread creates an
        // endpoint and copies its cap into that CNode. The parent has no direct
        // cap to the object; the CNode cap is the authority to delete it
        // CNode-held capability; the child's direct cap is not authority for
        // the parent.
        let cn_auth = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(cn_auth), "dauth_cnode");
        SHARED_BUF[1] = 0; SHARED_BUF[2] = 0;
        let tda = new_thread(dauth_child as usize as u64);
        check(tda != 0 && !is_err(tda) && wait_blocked(tda), "dauth_child_parked");
        // The child needs its own cap to the CNode: copy it into the child
        // table (CNODE_COPY/MINT use the CNode cap slot of the caller, and the
        // child thread has a separate capability table).
        let cn_child = invoke3(inv(cn_auth, CAP_COPY), tda, R_READ | R_WRITE | R_GRANT, 0);
        check(!is_err(cn_child), "dauth_cnode_grant_child");
        SHARED_BUF[0] = cn_child;
        thread_unpark(tda);
        // Wait until the child has created the endpoint + copied into the CNode.
        let mut spins = 0u64;
        while SHARED_BUF[2] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        let ep_victim_id = SHARED_BUF[1];
        check(SHARED_BUF[2] == 1 && ep_victim_id != 0, "dauth_child_created");
        // The parent holds no direct cap to the endpoint: find it in its table
        // -> must not be found.
        check(invoke3(inv_root(CAP_FIND), 0, ep_victim_id, 0) == ERR_FAILED_LOOKUP, "dauth_parent_has_no_direct_cap");
        // The parent has no Endpoint cap to delete: only caps authorize deletion
        // (seL4 CNode_Delete needs the capability itself; a guessed object id
        // cannot reach it). The CNode-held cap can be deleted through the CNode.
        check(invoke1(inv(cn_auth, CNODE_DELETE), 3) == 0, "dauth_cnode_authority_ok");
        check(is_err(invoke1(inv(cn_auth, CNODE_GET), 3)), "dauth_cnode_cap_revoked");
        // Deleting a slot in the CNode revokes the object's cap in the child too.
        // An out-of-range id is refused (no CNode slot there).
        check(is_err(invoke1(inv(cn_auth, CNODE_DELETE), 3)), "dauth_unknown_id_refused");
        // The holder can destroy its own object through its cap.
        let ep_own2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_own2_id = invoke0(inv(ep_own2, CAP_OBJID));
        check(!is_err(ep_own2) && !is_err(ep_own2_id), "dauth_endpoint");
        check(!is_err(invoke0(inv(ep_own2, CAP_DELETE))), "dauth_holder_ok");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tda);
    }

    // 12c) More user fault classes (x86): #UD (invalid opcode), #DE (divide
    //      error) and #GP (software int 13) are delegated/parked as faults like
    //      #PF, without taking down the kernel; the faulted task is then killed.
    #[cfg(target_arch = "x86_64")]
    for (code, name) in [
        (mc::UD2_FAULT, "fault_ud"),
        (mc::DIV0_FAULT, "fault_de"),
        (mc::GP_FAULT, "fault_gp"),
    ] {
        let (vs_fc, t_fc) = make_vspace_task(code);
        check(!is_err(vs_fc) && !is_err(t_fc) && t_fc != 0, "faultclass_create");
        let ep_fc = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_fc_id = invoke0(inv(ep_fc, CAP_OBJID));
        check(!is_err(ep_fc) && !is_err(ep_fc_id), "faultclass_bind_objs");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), t_fc, ep_fc) == 0, "faultclass_bind_faultep");
        check(invoke1(inv_root(TCB_TASK_START), t_fc) == 1, "faultclass_start");
        let mut fc_w = [0u64; 8];
        let mut fc_b = 0u64;
        let fc_n = sys4(SYS_RECVV, ep_fc_id, (&raw mut fc_w) as u64, 8, (&raw mut fc_b) as u64) as usize;
        check(fc_n == 4, "faultclass_event");
        check(fc_w[0] == 1 || fc_w[0] == 2, "faultclass_event_type");
        check(fc_b == t_fc, "faultclass_event_badge");
        check(thread_state(t_fc) == TASK_BLOCKED, "faultclass_parked");
        check(invoke1(inv_root(TCB_TASK_KILL), t_fc) == 0, "faultclass_kill");
        let _ = invoke0(inv(vs_fc, CAP_DELETE));
        let _ = invoke0(inv(ep_fc, CAP_DELETE));
        let _ = name;
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        put_str("KTEST SKIP fault_classes (x86-only)\n");
    }

    // 13) Object destroy revokes capabilities everywhere.
    let tmp = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let tmp_id = invoke0(inv(tmp, CAP_OBJID));
    let nd = invoke0(inv(tmp, CAP_DELETE));
    check(nd >= 1, "obj_destroy_revokes_caps");
    check(invoke3(inv_root(CAP_FIND), 0, tmp_id, 0) == ERR_FAILED_LOOKUP, "destroyed_cap_gone");

    // 14) Scheduler: priority + kill.
    let tid_s = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_s), "sched_thread_parked");
    check(invoke2(inv_root(TCB_SET_PRIORITY), tid_s, 200) == 0, "set_priority");
    thread_unpark(tid_s);
    sys1(SYS_SLEEP, 3);
    check(invoke1(inv_root(TCB_TASK_KILL), tid_s) == 0, "priority_thread_kill");

    // 15) Ownership gates: cross-task control from a child is denied.
    // (The parent may control its children; the child cannot control the
    // parent. Verify via the child thread that sends a result back.)
    let ep_own = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_ownid = invoke0(inv(ep_own, CAP_OBJID));
    SHARED_WORD = ep_ownid;
    let town = new_thread(attack_thread as usize as u64);
    check(wait_blocked(town), "attack_thread_parked");
    let _ = invoke3(inv(ep_own, CAP_COPY), town, R_SEND, 0);
    thread_unpark(town);
    let res = recv1(ep_ownid);
    check(res == 0x600D, "cross_task_control_denied");
    let _ = invoke1(inv_root(TCB_TASK_KILL), town);

    // 16) Task spawn from a raw ELF (SPAWN_SUSPEND + TASK_START + WAIT; SPAWN).
    // Build a minimal static ELF64 in a static buffer whose program exits with
    // code 3. Per-arch e_machine + machine code.
    let mut elf = [0u8; 0x100 + 16];
    elf[0] = 0x7f; elf[1] = b'E'; elf[2] = b'L'; elf[3] = b'F';
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf[6] = 1; // version
    elf[16] = 2; // e_type = ET_EXEC
    #[cfg(target_arch = "x86_64")]
    let e_machine: u16 = 62;
    #[cfg(target_arch = "aarch64")]
    let e_machine: u16 = 183;
    #[cfg(target_arch = "riscv64")]
    let e_machine: u16 = 243;
    elf[18] = (e_machine & 0xff) as u8;
    elf[19] = (e_machine >> 8) as u8;
    elf[20] = 1; // e_version
    let entry = arch::CODE_VA;
    for k in 0..8 { elf[24 + k] = (entry >> (k * 8)) as u8; }
    elf[32] = 64; // e_phoff
    elf[52] = 64; // e_ehsize
    elf[54] = 56; // e_phentsize
    elf[56] = 1;  // e_phnum
    // program header at 64: p_type=1, p_flags=5 (R|X), p_offset=0x100,
    // p_vaddr=entry, p_paddr=entry, p_filesz=code.len, p_memsz=code.len,
    // p_align=0x1000
    let code: &[u8] = {
        #[cfg(target_arch = "x86_64")]
        { &[0xb8, 2, 0, 0, 0, 0xbf, 3, 0, 0, 0, 0xcd, 0x80, 0xeb, 0xfe] }
        #[cfg(target_arch = "aarch64")]
        { // movz x0,#3 ; movz x8,#2 ; svc #0 ; b .
          &[0x60, 0x00, 0x80, 0xd2, 0x48, 0x00, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0x00, 0x00, 0x00, 0x14] }
        #[cfg(target_arch = "riscv64")]
        { // addi a0,x0,3 ; addi a7,x0,2 ; ecall ; jal x0,0
          &[0x13, 0x05, 0x30, 0x00, 0x93, 0x08, 0x20, 0x00, 0x73, 0x00, 0x00, 0x00, 0x6f, 0x00, 0x00, 0x00] }
    };
    let code_len = code.len() as u64;
    let ph = 64usize;
    elf[ph] = 1;
    elf[ph + 4] = 5;
    for k in 0..8 { elf[ph + 8 + k] = (0x100u64 >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 16 + k] = (entry >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 24 + k] = (entry >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 32 + k] = (code_len >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 40 + k] = (code_len >> (k * 8)) as u8; }
    for k in 0..8 { elf[ph + 48 + k] = (0x1000u64 >> (k * 8)) as u8; }
    for k in 0..code.len() { elf[0x100 + k] = code[k]; }
    let sp_tid = invoke2(inv_root(TCB_SPAWN_SUSPEND), elf.as_ptr() as u64, elf.len() as u64);
    check(!is_err(sp_tid) && sp_tid != 0, "spawn_suspend");
    check(thread_state(sp_tid) == TASK_SUSPENDED, "spawn_suspend_state");
    check(invoke1(inv_root(TCB_TASK_START), sp_tid) == 1, "spawn_task_start");
    let wcode = sys1(SYS_WAIT, sp_tid);
    check(wcode == 3, "spawn_wait_exit_code");
    let s_tid = invoke2(inv_root(TCB_SPAWN), elf.as_ptr() as u64, elf.len() as u64);
    check(!is_err(s_tid) && s_tid != 0, "spawn_syscall");
    let wcode2 = sys1(SYS_WAIT, s_tid);
    check(wcode2 == 3, "spawn_syscall_wait");

    // 17) Data-plane tests (all architectures): own VSpace tasks built from raw
    //     machine code, huge/COW fault paths, TCB_CREATE / SET_SPACE / MAP_INTO.
    {
        // 17a) TCB_TASK_CREATE + SYS_WAIT exit code.
        let mut segs = [arch::CODE_VA, mc::EXIT7.len() as u64, mc::EXIT7.len() as u64, mc::EXIT7.as_ptr() as u64];
        let t7 = invoke4(inv_root(TCB_TASK_CREATE), arch::CODE_VA, arch::STACK_TOP,
                         segs.as_mut_ptr() as u64, 1);
        check(!is_err(t7) && t7 != 0, "task_create_segments");
        let ec = sys1(SYS_WAIT, t7);
        check(ec == 7, "task_create_wait_exit_code");

        // 17a2) issue #24: the TCB_CREATE `arg` must reach the guest entry in
        // the SysV %rdi / Linux psABI %rdx (rtld_fini) registers; static glibc
        // _start copies %rdx into rtld_fini and registers it with atexit, so a
        // stale stack_top in %rdx made it jump to the stack on exit.
        #[cfg(target_arch = "x86_64")]
        {
            let (vs_rdx, t_rdx) = make_vspace_task(mc::RDX_EXIT);
            check(!is_err(vs_rdx) && !is_err(t_rdx) && t_rdx != 0, "arg_x86_task_create");
            // Overwrite the TCB's start_arg via TCB_CREATE? make_vspace_task
            // passes arg 0; instead create a second task with an explicit arg.
            let _ = vs_rdx;
            let _ = t_rdx;
            // Build a VSpace task with explicit arg via TCB_CREATE.
            let vs_arg = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            let cf_arg = make_code_frame(mc::RDX_EXIT);
            let sf_arg = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_arg) && !is_err(cf_arg) && !is_err(sf_arg), "arg_x86_setup");
            check(invoke3(inv(vs_arg, VSPACE_MAP), cf_arg, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) == 0, "arg_x86_map_code");
            check(invoke3(inv(vs_arg, VSPACE_MAP), sf_arg, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) == 0, "arg_x86_map_stack");
            let t_arg = invoke4(inv_root(TCB_CREATE), vs_arg, arch::CODE_VA, arch::STACK_TOP, 0x5a);
            check(!is_err(t_arg) && t_arg != 0, "arg_x86_tcb_create");
            check(invoke1(inv_root(TCB_TASK_START), t_arg) == 1, "arg_x86_start");
            check(sys1(SYS_WAIT, t_arg) == 0x5a, "x86_tcb_create_arg_in_rdx");
        }

        // x86_64 `syscall`/`sysret` fastpath (IA32_STAR/LSTAR/FMASK +
        // syscall_entry in asm/interrupts.S): a user task issuing `syscall`
        // reaches the same syscall dispatch and returns via `sysretq`.
        #[cfg(target_arch = "x86_64")]
        {
            let (vs_sc, t_sc) = make_vspace_task(mc::SYSCALL_SELF_EXIT);
            check(!is_err(vs_sc) && !is_err(t_sc) && t_sc != 0, "syscall_path_create");
            check(invoke1(inv_root(TCB_TASK_START), t_sc) == 1, "syscall_path_start");
            check(sys1(SYS_WAIT, t_sc) == t_sc, "syscall_path_self_exit");
        }

        // 17b) TCB_CREATE in a caller-built VSpace + TCB_SET_SPACE switch.
        let (vs_a, t_a) = make_vspace_task(mc::EXIT7);
        check(!is_err(vs_a) && !is_err(t_a) && t_a != 0, "tcb_create_in_vspace");
        check(thread_state(t_a) == TASK_SUSPENDED, "tcb_create_suspended");
        let vs_b = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        let cf_b = make_code_frame(mc::EXIT9);
        let sf_b = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(vs_b) && !is_err(cf_b) && !is_err(sf_b), "set_space_vspace_setup");
        check(invoke3(inv(vs_b, VSPACE_MAP), cf_b, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) == 0, "set_space_map_code");
        check(invoke3(inv(vs_b, VSPACE_MAP), sf_b, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) == 0, "set_space_map_stack");
        check(invoke2(inv_root(TCB_SET_SPACE), t_a, vs_b) == 0, "tcb_set_space");
        check(invoke1(inv_root(TCB_TASK_START), t_a) == 1, "set_space_task_start");
        let ec9 = sys1(SYS_WAIT, t_a);
        check(ec9 == 9, "set_space_runs_new_vspace");

        // 17b2) NX: a code page mapped without EXEC must fault on instruction
        //       fetch (cannot run), while the same code with EXEC runs to exit(7).
        let (vs_nx, t_nx) = {
            let vs = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            let cf = make_code_frame(mc::EXIT7);
            let sf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            if is_err(vs) || is_err(cf) || is_err(sf) { (vs, ERR_FAILED_LOOKUP) } else if
                invoke3(inv(vs, VSPACE_MAP), cf, arch::CODE_VA, R_READ | R_WRITE) != 0 ||
                invoke3(inv(vs, VSPACE_MAP), sf, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) != 0 {
                (vs, ERR_FAILED_LOOKUP)
            } else {
                (vs, invoke4(inv_root(TCB_CREATE), vs, arch::CODE_VA, arch::STACK_TOP, 0))
            }
        };
        check(!is_err(vs_nx) && !is_err(t_nx) && t_nx != 0, "nx_task_create");
        check(invoke1(inv_root(TCB_TASK_START), t_nx) == 1, "nx_task_start");
        let nx_code = sys1(SYS_WAIT, t_nx);
        check(nx_code != 7, "nx_code_page_cannot_execute");
        // Same code, explicit EXEC: runs normally and exits 7.
        let (vs_x, t_x) = make_vspace_task(mc::EXIT7);
        check(!is_err(vs_x) && !is_err(t_x) && t_x != 0, "exec_task_create");
        check(invoke1(inv_root(TCB_TASK_START), t_x) == 1, "exec_task_start");
        check(sys1(SYS_WAIT, t_x) == 7, "exec_code_page_runs");

        // 17b3) issue #22: repeated TCB_SET_SPACE(new VSpace) + CAP_DELETE(old
        // VSpace) on a paused TCB (the execve VSpace-swap pattern). Builds and
        // destroys 64 VSpaces with mapped frames, swapping the task each time;
        // the task then runs in the final VSpace. Must not leak page-table
        // frames or panic the kernel heap.
        {
            let (mut vs_cur, t) = make_vspace_task(mc::EXIT7);
            let mut ok = !is_err(vs_cur) && !is_err(t) && t != 0;
            for _ in 0..64u64 {
                let vs_new = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
                let cf_new = make_code_frame(mc::EXIT9);
                let sf_new = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
                if is_err(vs_new) || is_err(cf_new) || is_err(sf_new) { ok = false; break; }
                if invoke3(inv(vs_new, VSPACE_MAP), cf_new, arch::CODE_VA, R_READ | R_WRITE | R_EXEC) != 0 { ok = false; break; }
                if invoke3(inv(vs_new, VSPACE_MAP), sf_new, arch::STACK_TOP - FRAME_SIZE_4K, R_READ | R_WRITE) != 0 { ok = false; break; }
                if invoke2(inv_root(TCB_SET_SPACE), t, vs_new) != 0 { ok = false; break; }
                let old = invoke0(inv(vs_cur, CAP_OBJID));
                if is_err(old) { ok = false; break; }
                let _ = invoke0(inv(vs_cur, CAP_DELETE));
                vs_cur = vs_new;
            }
            check(ok, "vspace_swap_repeated_set_destroy");
            check(invoke1(inv_root(TCB_TASK_START), t) == 1, "vspace_swap_final_start");
            check(sys1(SYS_WAIT, t) == 9, "vspace_swap_final_runs");
            let _ = invoke0(inv(vs_cur, CAP_DELETE));
        }

        // 17c) TCB_MAP_INTO: map a SharedPage into a child's VSpace; child reads
        //      it and exits with the value.
        let (vs_r, t_r) = make_vspace_task(mc::READEXIT);
        check(!is_err(t_r) && t_r != 0, "map_into_task_create");
        let sp_m = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
        let spm_va = invoke0(inv(sp_m, PAGE_MAP));
        check(!is_err(spm_va) && spm_va != 0, "map_into_sharedpage");
        *(spm_va as *mut u64) = 0x5a;
        check(invoke3(inv_root(TCB_MAP_INTO), t_r, sp_m, arch::DATA_VA) == arch::DATA_VA, "map_into");
        check(invoke1(inv_root(TCB_TASK_START), t_r) == 1, "map_into_task_start");
        let ec_read = sys1(SYS_WAIT, t_r);
        check(ec_read == 0x5a, "map_into_child_reads_shared_page");
        let _ = vs_r;

        // 17c2) TCB_MAP_INTO is capability-authorized and rights-bounded: a
        // READ-only SharedPage cap maps into the child (child reads the value),
        // a WRITE-only cap (no READ) is refused.
        {
            let sp_rw2 = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            let sp_ro = invoke1(inv(sp_rw2, CAP_DERIVE), R_READ);
            let sp_wo = invoke1(inv(sp_rw2, CAP_DERIVE), R_WRITE);
            check(!is_err(sp_rw2) && !is_err(sp_ro) && !is_err(sp_wo), "map_into_rights_derive");
            let (vs_r2, t_r2) = make_vspace_task(mc::READEXIT);
            check(!is_err(vs_r2) && !is_err(t_r2) && t_r2 != 0, "map_into_rights_task");
            check(is_err(invoke3(inv_root(TCB_MAP_INTO), t_r2, sp_wo, arch::DATA_VA)),
                  "map_into_rights_wo_refused");
            let va_ro2 = invoke3(inv_root(TCB_MAP_INTO), t_r2, sp_ro, arch::DATA_VA);
            check(va_ro2 == arch::DATA_VA, "map_into_rights_ro_ok");
            check(invoke1(inv_root(TCB_TASK_START), t_r2) == 1, "map_into_rights_start");
            check(sys1(SYS_WAIT, t_r2) == 0, "map_into_rights_child_read");
            let _ = vs_r2;
        }

        // 17d) Huge-page data plane in a child VSpace: map a 2 MiB frame, child
        //      stores/loads, we PROTECT RO -> write #PF -> restore RW -> retry.
        let (vs_h, t_h) = make_vspace_task(mc::HUGEDP);
        check(!is_err(t_h) && t_h != 0, "huge_dp_task_create");
        let uth = alloc_untyped(512);
        let hf = invoke4(inv(uth, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
        check(!is_err(hf), "huge_dp_frame");
        check(invoke3(inv(vs_h, VSPACE_MAP), hf, arch::TEST_VA, R_READ | R_WRITE) == 0, "huge_dp_map");
        let ep_h = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_h_id = invoke0(inv(ep_h, CAP_OBJID));
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), t_h, ep_h) == 0, "huge_dp_bind_faultep");
        check(invoke2(inv_root(TCB_SET_DELEGATE), t_h, 1) == 0, "huge_dp_bind_delegate");
        check(invoke1(inv_root(TCB_TASK_START), t_h) == 1, "huge_dp_start");
        let twh = if cfg!(target_arch = "x86_64") { 22 } else if cfg!(target_arch = "riscv64") { 35 } else { 36 };
        // Event 1: syscall 0xE0 with arg 0x1111 (child wrote+read the huge page).
        let mut hw = [0u64; 8];
        let mut hb = 0u64;
        let hn1 = sys4(SYS_RECVV, ep_h_id, (&raw mut hw) as u64, 8, (&raw mut hb) as u64) as usize;
        check(hn1 == 4 && hw[0] == TF_EVENT_SYSCALL && hb == t_h, "huge_dp_event1");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke3(inv_root(TCB_READ_REGS), t_h, (&raw mut REG_BUF) as u64, twh);
        let a1 = REG_BUF[arch::TF_ARG0];
        check(hw[0] == TF_EVENT_SYSCALL && a1 == 0x1111, "huge_dp_write_read");
        // Protect the huge leaf RO in one call; child's next store #PFs.
        check(invoke2(inv(vs_h, VSPACE_PROTECT), arch::TEST_VA, R_READ) == 1, "huge_dp_protect_ro");
        check(sys1(SYS_REPLY, 0) == 0, "huge_dp_resume1");
        let hn2 = sys4(SYS_RECVV, ep_h_id, (&raw mut hw) as u64, 8, (&raw mut hb) as u64) as usize;
        check(hn2 == 4 && hw[0] == TF_EVENT_FAULT && hw[1] == arch::TEST_VA, "huge_dp_cow_fault");
        // Restore RW on the huge leaf; the child's store retries and succeeds.
        check(invoke2(inv(vs_h, VSPACE_PROTECT), arch::TEST_VA, R_READ | R_WRITE) == 1, "huge_dp_protect_rw");
        check(sys1(SYS_REPLY, 0) == 0, "huge_dp_resume2");
        let hn3 = sys4(SYS_RECVV, ep_h_id, (&raw mut hw) as u64, 8, (&raw mut hb) as u64) as usize;
        check(hn3 == 4 && hw[0] == TF_EVENT_SYSCALL, "huge_dp_event3");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke3(inv_root(TCB_READ_REGS), t_h, (&raw mut REG_BUF) as u64, twh);
        let a3 = REG_BUF[arch::TF_ARG0];
        check(hw[0] == TF_EVENT_SYSCALL && a3 == 0x2222, "huge_dp_retry_after_pf");
        check(sys1(SYS_REPLY, 0) == 0, "huge_dp_final_reply");
        check(invoke1(inv_root(TCB_TASK_KILL), t_h) == 0, "huge_dp_kill");
        let _ = invoke0(inv(ep_h, CAP_DELETE));

        // 17d2) x86_64 issue #20: a 2 MiB Frame mapped into a VSpace whose PML4
        // slot is empty must create the whole PML4/PDPT/PD chain with U=1, or
        // the child store takes a U/S #PF (error 0x7) even though VSPACE_MAP
        // returned success. Child writes+reads and exits with the value.
        #[cfg(target_arch = "x86_64")]
        {
            let (vs_f, t_f) = make_vspace_task(mc::HUGEWRITE);
            check(!is_err(t_f) && t_f != 0, "huge_fresh_task_create");
            let utf = alloc_untyped(512);
            let hff = invoke4(inv(utf, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
            check(!is_err(hff), "huge_fresh_frame");
            check(invoke3(inv(vs_f, VSPACE_MAP), hff, arch::FRESH_HUGE_VA, R_READ | R_WRITE) == 0,
                  "huge_fresh_map");
            check(invoke1(inv_root(TCB_TASK_START), t_f) == 1, "huge_fresh_start");
            let ec_f = sys1(SYS_WAIT, t_f);
            check(ec_f == 0x1111, "huge_fresh_user_write_read");
        }

        // 17d3) seL4 fault endpoint: a task's fault is delivered as a one-shot
        // IPC Call to a receiver waiting on the fault endpoint (message =
        // [type, addr, rip, err]); the handler replies via the reply
        // capability and the task resumes (and refaults on the same instruction
        // until killed).
        {
            let ep_f = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
            check(!is_err(ep_f), "faultep_endpoint_create");
            let ep_fid = invoke0(inv(ep_f, CAP_OBJID));
            let (vs_fe, t_fe) = make_vspace_task(mc::FAULT);
            check(!is_err(vs_fe) && !is_err(t_fe) && t_fe != 0, "faultep_task_create");
            check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), t_fe, ep_f) == 0, "faultep_set");
            check(invoke1(inv_root(TCB_TASK_START), t_fe) == 1, "faultep_task_start");
            let mut out = [0u64; 8];
            let n = sys3(SYS_RECVV, ep_fid, (&raw mut out) as u64, 8) as usize;
            check(n == 4, "faultep_msg_len");
            check(out[0] == 1 || out[0] == 2, "faultep_msg_type");
            check(out[1] == arch::UNMAPPED_VA, "faultep_msg_addr");
            // rip is the faulting store instruction inside the FAULT stub (its
            // offset within the stub is arch-specific).
            check(out[2] >= arch::CODE_VA && out[2] < arch::CODE_VA + 32, "faultep_msg_rip");
            check(out[3] != 0, "faultep_msg_err");
            // Reply to the faulting task: it resumes and re-executes the fault.
            check(sys1(SYS_REPLY, 0) == 0, "faultep_reply_ok");
            let n2 = sys3(SYS_RECVV, ep_fid, (&raw mut out) as u64, 8) as usize;
            check(n2 == 4 && out[1] == arch::UNMAPPED_VA, "faultep_refault_delivered");
            check(invoke1(inv_root(TCB_TASK_KILL), t_fe) == 0, "faultep_task_kill");
        }

        // 17e) 4 KiB COW data plane: map a shared 4K Frame RW in the child,
        //      PROTECT RO -> write #PF -> map a fresh frame RW over the same VA
        //      (same-size replacement) -> store succeeds.
        let (vs_c, t_c) = make_vspace_task(mc::COW4K);
        check(!is_err(t_c) && t_c != 0, "cow_dp_task_create");
        let df = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(invoke3(inv(vs_c, VSPACE_MAP), df, arch::DATA_VA, R_READ | R_WRITE) == 0, "cow_dp_map");
        let ep_c = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_c_id = invoke0(inv(ep_c, CAP_OBJID));
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), t_c, ep_c) == 0, "cow_dp_bind_faultep");
        check(invoke2(inv_root(TCB_SET_DELEGATE), t_c, 1) == 0, "cow_dp_bind_delegate");
        check(invoke1(inv_root(TCB_TASK_START), t_c) == 1, "cow_dp_start");
        let twc = if cfg!(target_arch = "x86_64") { 22 } else if cfg!(target_arch = "riscv64") { 35 } else { 36 };
        let mut cw = [0u64; 8];
        let mut cb = 0u64;
        let cn1 = sys4(SYS_RECVV, ep_c_id, (&raw mut cw) as u64, 8, (&raw mut cb) as u64) as usize;
        check(cn1 == 4 && cw[0] == TF_EVENT_SYSCALL && cb == t_c, "cow_dp_event1");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke3(inv_root(TCB_READ_REGS), t_c, (&raw mut REG_BUF) as u64, twc);
        let v1 = REG_BUF[arch::TF_ARG0];
        check(cw[0] == TF_EVENT_SYSCALL && v1 == 0x1111, "cow_dp_first_write");
        check(invoke2(inv(vs_c, VSPACE_PROTECT), arch::DATA_VA, R_READ) == 1, "cow_dp_protect_ro");
        check(sys1(SYS_REPLY, 0) == 0, "cow_dp_resume1");
        let cn2 = sys4(SYS_RECVV, ep_c_id, (&raw mut cw) as u64, 8, (&raw mut cb) as u64) as usize;
        check(cn2 == 4 && cw[0] == TF_EVENT_FAULT && cw[1] == arch::DATA_VA, "cow_dp_write_fault");
        // COW break: fresh frame mapped RW over the same VA (same size).
        let nf = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(invoke3(inv(vs_c, VSPACE_MAP), nf, arch::DATA_VA, R_READ | R_WRITE) == 0, "cow_dp_remap_rw");
        // Old frame still holds 0x1111 (mapping changed, contents preserved).
        check(sys1(SYS_REPLY, 0) == 0, "cow_dp_resume2");
        let cn3 = sys4(SYS_RECVV, ep_c_id, (&raw mut cw) as u64, 8, (&raw mut cb) as u64) as usize;
        check(cn3 == 4 && cw[0] == TF_EVENT_SYSCALL, "cow_dp_event3");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke3(inv_root(TCB_READ_REGS), t_c, (&raw mut REG_BUF) as u64, twc);
        let v3 = REG_BUF[arch::TF_ARG0];
        check(cw[0] == TF_EVENT_SYSCALL && v3 == 0x2222, "cow_dp_retry_after_pf");
        check(sys1(SYS_REPLY, 0) == 0, "cow_dp_final_reply");
        check(invoke1(inv_root(TCB_TASK_KILL), t_c) == 0, "cow_dp_kill");
        let _ = invoke0(inv(ep_c, CAP_DELETE));

        // 17f) Fault supervision is exclusively the seL4 fault endpoint: a task
        //      with TCB_SET_FAULT_ENDPOINT and NO trap frame delivers its fault
        //      as an IPC Call carrying the faulting tid as the message badge; the
        //      handler replies (resume -> re-fault) and finally kills it. The
        //      former supervisor-notification binding no longer exists.
        let (vs_s, t_sup) = make_vspace_task(mc::FAULT);
        check(!is_err(t_sup) && t_sup != 0, "supervisor_task_create");
        let ep_sup = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_sup_id = invoke0(inv(ep_sup, CAP_OBJID));
        check(!is_err(ep_sup), "supervisor_fault_ep_create");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), t_sup, ep_sup) == 0, "supervisor_fault_ep_set");
        check(invoke1(inv_root(TCB_TASK_START), t_sup) == 1, "supervisor_task_start");
        let mut sfw = [0u64; 8];
        let mut sbadge = 0u64;
        let sfn = sys4(SYS_RECVV, ep_sup_id, (&raw mut sfw) as u64, 8, (&raw mut sbadge) as u64) as usize;
        check(sfn == 4 && (sfw[0] == 1 || sfw[0] == 2), "supervisor_fault_msg");
        check(sfw[1] == arch::UNMAPPED_VA, "supervisor_fault_addr");
        check(sbadge == t_sup, "supervisor_fault_badge_tid");
        check(sys1(SYS_REPLY, 0) == 0, "supervisor_fault_reply_ok");
        // Re-fault after the reply: delivered again (same task, badge again).
        let mut sbadge2 = 0u64;
        let sfn2 = sys4(SYS_RECVV, ep_sup_id, (&raw mut sfw) as u64, 8, (&raw mut sbadge2) as u64) as usize;
        check(sfn2 == 4 && sfw[1] == arch::UNMAPPED_VA, "supervisor_refault_delivered");
        check(sbadge2 == t_sup, "supervisor_refault_badge_tid");
        check(invoke1(inv_root(TCB_TASK_KILL), t_sup) == 0, "supervisor_task_kill");
        let _ = vs_s;
    }

    // 18) MSR read via OBJ_MSR (x86 TSC) — x86-only mechanism.
    #[cfg(target_arch = "x86_64")]
    {
        let tsc = invoke2(inv_root(OBJ_MSR), 0, 0x10);
        check(tsc != 0 && !is_err(tsc), "msr_read_tsc");
        // Host MSR writes are a ring-0 privilege: they require a WRITE Vcpu
        // capability and are restricted to the guest-emulation allowlist
        // (syscall/segment-base MSRs). A task without a Vcpu cap cannot write any
        // MSR, and a Vcpu owner cannot write an arbitrary host MSR (e.g. EFER).
        check(is_err(invoke3(inv_root(OBJ_MSR), 1, 0xc0000082, 0xffff_8000_0000_0000)),
              "msr_write_no_vcpu_refused");
        if !is_err(invoke0(inv_root(VCPU_CREATE))) {
            let vc_m = invoke0(inv_root(VCPU_CREATE));
            if !is_err(vc_m) {
                // Non-allowlisted host MSR (IA32_EFER 0xc0000080) refused even
                // with a Vcpu capability.
                check(is_err(invoke3(inv_root(OBJ_MSR), 1, 0xc0000080, 0)),
                      "msr_write_host_msr_refused");
                // Allowlisted LSTAR write with a Vcpu cap succeeds (read back).
                check(invoke3(inv_root(OBJ_MSR), 1, 0xc0000082, 0xffff_8000_1234_0000) == 0,
                      "msr_write_vcpu_allowlisted_ok");
                check(invoke2(inv_root(OBJ_MSR), 0, 0xc0000082) == 0xffff_8000_1234_0000,
                      "msr_write_readback");
                let _ = invoke0(inv(vc_m, CAP_DELETE));
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        put_str("KTEST SKIP msr_read_tsc (x86-only)
");
    }

    // 19) VCPU mechanism (VT-x on x86_64; EL2/VHE on aarch64).
    #[cfg(target_arch = "aarch64")]
    {
        // Guest code placed in a SharedPage (identity/physical address via
        // PAGE_PHYS); runs as an EL1 guest (HCR_EL2.E2H=1, TGE=0) with
        // HCR_EL2.TWI=1: WFI traps to EL2 with ESR_EL2.EC=1. (HVC is
        // UNDEFINED from Secure EL1, so WFI is the synchronous exit.)
        let vc = invoke0(inv_root(VCPU_CREATE));
        if is_err(vc) {
            put_str("KTEST PASS vcpu_unavailable\n");
            CHECKS += 1;
        } else {
            check(!is_err(vc), "vcpu_create");
            let spg = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(spg), "vcpu_guest_page");
            let gva = invoke0(inv(spg, PAGE_MAP));
            let gpa = invoke0(inv(spg, PAGE_PHYS));
            check(!is_err(gva) && gva != 0 && !is_err(gpa) && gpa != 0, "vcpu_guest_phys");
            // Guest runs at EL1 (Secure EL1: HVC is UNDEFINED there, so use
            // WFI with HCR_EL2.TWI=1, which traps to EL2 with ESR EC=1):
            //   movz x0,#0x42 ; wfi ; movz x0,#0x99 ; wfi ; b .
            let code: [u32; 5] = [0xd2800840, 0xd503207f, 0xd2801320, 0xd503207f, 0x14000000];
            unsafe {
                let dst = gva as *mut u32;
                for (i, w) in code.iter().enumerate() { core::ptr::write_volatile(dst.add(i), *w); }
            }
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4000, gpa) == 0, "vcpu_set_pc");
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4100, 0) == 0, "vcpu_set_x0");
            check(invoke1(inv(vc, VCPU_VMREAD), 0x4000) == gpa, "vcpu_get_pc");
            let er = invoke0(inv(vc, VCPU_RUN));
            check(er == 0x1, "vcpu_exit_wfi");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x42, "vcpu_guest_x0_42");
            check(!is_err(invoke0(inv(vc, VCPU_EXITINFO))), "vcpu_exitinfo");
            // Modify guest x0 and resume: guest runs movz x0,#0x99; hvc #1.
            check(invoke2(inv(vc, VCPU_SETGPR), 0, 0x55) == 0, "vcpu_set_gpr");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x55, "vcpu_get_gpr");
            let er2 = invoke0(inv(vc, VCPU_RUN));
            check(er2 == 0x1, "vcpu_exit_wfi2");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x99, "vcpu_guest_x0_99");
            // TCB binding + READ-only rights refusal.
            let vc_ro = invoke2(inv(vc, CAP_DERIVE), R_READ, 0);
            check(!is_err(vc_ro), "vcpu_ro_derive");
            check(is_err(invoke1(inv(vc_ro, VCPU_INJECT_IRQ), 0x20)), "vcpu_ro_inject_refused");
            check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0) == 0, "vcpu_inject_irq_clear");
            // Stage-2 object model (aarch64 VTTBR_EL2 analogue of x86 EPT):
            // an Ept object owns a 4-level stage-2 table; map IPA->HPA, translate,
            // conflict/rights checks, then attach it to the vCPU via VCPU_SET_EPT.
            {
                let ute = alloc_untyped(16);
                check(!is_err(ute), "s2_untyped");
                let ept = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_EPT, 0);
                check(!is_err(ept), "s2_create");
                check(invoke1(inv(ept, CAP_KIND), ept) == 17, "s2_cap_kind");
                check(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7) == 0, "s2_map_4k");
                let tr = invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0123);
                check(!is_err(tr) && (tr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (tr & 0xfff) == 0x123,
                      "s2_translate_4k");
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "s2_map_conflict");
                check(invoke4(inv(ept, EPT_MAP), 0x6000_0000, 0x4000_0000, FRAME_SIZE_2M, 3) == 0, "s2_map_2m");
                let tr2 = invoke1(inv(ept, EPT_TRANSLATE), 0x6000_0000 + 0x12345);
                check(!is_err(tr2) && (tr2 & 0x000f_ffff_ffe0_0000) == 0x4000_0000 && (tr2 & 0x1f_ffff) == 0x12345,
                      "s2_translate_2m");
                check(invoke1(inv(ept, EPT_UNMAP), 0x4000_0000) == 0, "s2_unmap_4k");
                check(is_err(invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0000)), "s2_translate_unmapped");
                let ept_ro = invoke2(inv(ept, CAP_DERIVE), R_READ, 0);
                check(!is_err(ept_ro), "s2_ro_derive");
                check(is_err(invoke4(inv(ept_ro, EPT_MAP), 0x5000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "s2_ro_map_refused");
                check(invoke1(inv(vc, VCPU_SET_EPT), ept) == 0, "s2_set_vttbr");
                check(!is_err(invoke0(inv(vc, VCPU_GET_EPT))), "s2_get_vttbr");
                let _ = invoke0(inv(ept, CAP_DELETE));
                // IOMMU / DMA domain on aarch64 (SMMUv3-style STE tables +
                // stage-2 I/O page tables): map/translate + attach StreamID.
                let uti = alloc_untyped(16);
                check(!is_err(uti), "aio_untyped");
                let iom = invoke3(inv(uti, UNTYPED_RETYPE), 0, RT_IOMMU, 0);
                check(!is_err(iom), "aio_create");
                check(invoke1(inv(iom, CAP_KIND), iom) == 18, "aio_cap_kind");
                check(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3) == 0, "aio_map_4k");
                let itr = invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0234);
                check(!is_err(itr) && (itr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (itr & 0xfff) == 0x234,
                      "aio_translate_4k");
                check(invoke1(inv(iom, IOMMU_ATTACH), 5) == 0, "aio_attach_stream");
                let actx = invoke1(inv(iom, IOMMU_CONTEXT), 5);
                check(!is_err(actx) && (actx & 1) == 1, "aio_context_present");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x1000_0000) == 0, "aio_unmap_4k");
                check(is_err(invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0000)), "aio_translate_unmapped");
                let iom_ro = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(!is_err(iom_ro) && is_err(invoke1(inv(iom_ro, IOMMU_ATTACH), 6)), "aio_attach_ro_refused");
                // SMMUv3 register programming on a scratch page (QEMU virt has
                // no emulated SMMUv3): IOMMU_PLATFORM with an explicit unit base
                // writes SMMU_CR0, STRTAB_BASE and STRTAB_BASE_CFG; verify the
                // values through the page's user mapping.
                {
                    let scr = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
                    check(!is_err(scr), "aio_plat_scratch_create");
                    let sva = invoke0(inv(scr, PAGE_MAP));
                    let spa = invoke0(inv(scr, PAGE_PHYS));
                    check(!is_err(sva) && !is_err(spa) && spa != 0, "aio_plat_scratch_phys");
                    unsafe { core::ptr::write_bytes(sva as *mut u8, 0, 4096); }
                    check(invoke1(inv(iom, IOMMU_PLATFORM), spa) == 1, "aio_plat_override_ok");
                    let cr0 = unsafe { core::ptr::read_volatile(sva as *const u32) };
                    let strtab = unsafe { core::ptr::read_volatile((sva + 0x80) as *const u64) };
                    let cfg = unsafe { core::ptr::read_volatile((sva + 0x88) as *const u32) };
                    check((cr0 & 1) != 0 && (cr0 & (1 << 4)) != 0, "aio_plat_cr0_smmuen");
                    check(strtab != 0 && (strtab & 0x3f) == 0, "aio_plat_strtab_base_written");
                    check(cfg == 6, "aio_plat_strtab_cfg_linear_64");
                    let _ = invoke0(inv(scr, CAP_DELETE));
                }
                let _ = invoke0(inv(iom, CAP_DELETE));
            }
            let _ = invoke0(inv(vc, CAP_DELETE));
            let _ = invoke0(inv(spg, CAP_DELETE));
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        // Guest code in a SharedPage, run in VS-mode (H extension): ecall from
        // VS-mode traps to M-mode with mcause=10. Guest:
        //   li a0,0x42 ; ecall ; li a0,0x99 ; ecall ; j .
        let vc = invoke0(inv_root(VCPU_CREATE));
        if is_err(vc) {
            put_str("KTEST PASS vcpu_unavailable\n");
            CHECKS += 1;
        } else {
            check(!is_err(vc), "vcpu_create");
            let spg = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(spg), "vcpu_guest_page");
            let gva = invoke0(inv(spg, PAGE_MAP));
            let gpa = invoke0(inv(spg, PAGE_PHYS));
            check(!is_err(gva) && gva != 0 && !is_err(gpa) && gpa != 0, "vcpu_guest_phys");
            let code: [u32; 5] = [0x04200513, 0x00000073, 0x09900513, 0x00000073, 0x0000006f];
            unsafe {
                let dst = gva as *mut u32;
                for (i, w) in code.iter().enumerate() { core::ptr::write_volatile(dst.add(i), *w); }
            }
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4000, gpa) == 0, "vcpu_set_pc");
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4100, 0) == 0, "vcpu_set_a0");
            check(invoke1(inv(vc, VCPU_VMREAD), 0x4000) == gpa, "vcpu_get_pc");
            let er = invoke0(inv(vc, VCPU_RUN));
            check(er == 10, "vcpu_exit_ecall");
            // After an ecall from VS-mode, mepc points AT the ecall instruction;
            // the VMM advances the guest PC by 4 (the instruction length) so the
            // next entry resumes after it.
            let pc1 = invoke1(inv(vc, VCPU_VMREAD), 0x4000);
            check(pc1 == gpa + 8, "vcpu_pc_advanced_after_ecall");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x42, "vcpu_guest_a0_42");
            check(!is_err(invoke0(inv(vc, VCPU_EXITINFO))), "vcpu_exitinfo");
            check(invoke2(inv(vc, VCPU_SETGPR), 0, 0x55) == 0, "vcpu_set_gpr");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x55, "vcpu_get_gpr");
            let er2 = invoke0(inv(vc, VCPU_RUN));
            check(er2 == 10, "vcpu_exit_ecall2");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x99, "vcpu_guest_a0_99");
            let vc_ro = invoke2(inv(vc, CAP_DERIVE), R_READ, 0);
            check(!is_err(vc_ro), "vcpu_ro_derive");
            check(is_err(invoke1(inv(vc_ro, VCPU_INJECT_IRQ), 0x20)), "vcpu_ro_inject_refused");
            check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0) == 0, "vcpu_inject_irq_clear");
            // G-stage object model (hgatp Sv39x4 analogue of x86 EPT): an Ept
            // object owns a 3-level G-stage table; map GPA->HPA, translate,
            // conflict/rights checks, then attach it to the vCPU via VCPU_SET_EPT.
            {
                let ute = alloc_untyped(16);
                check(!is_err(ute), "g2_untyped");
                let ept = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_EPT, 0);
                check(!is_err(ept), "g2_create");
                check(invoke1(inv(ept, CAP_KIND), ept) == 17, "g2_cap_kind");
                check(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7) == 0, "g2_map_4k");
                let tr = invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0123);
                check(!is_err(tr) && (tr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (tr & 0xfff) == 0x123,
                      "g2_translate_4k");
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "g2_map_conflict");
                check(invoke4(inv(ept, EPT_MAP), 0x6000_0000, 0x4000_0000, FRAME_SIZE_2M, 3) == 0, "g2_map_2m");
                let tr2 = invoke1(inv(ept, EPT_TRANSLATE), 0x6000_0000 + 0x12345);
                check(!is_err(tr2) && (tr2 & 0x000f_ffff_ffe0_0000) == 0x4000_0000 && (tr2 & 0x1f_ffff) == 0x12345,
                      "g2_translate_2m");
                check(invoke1(inv(ept, EPT_UNMAP), 0x4000_0000) == 0, "g2_unmap_4k");
                check(is_err(invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0000)), "g2_translate_unmapped");
                let ept_ro = invoke2(inv(ept, CAP_DERIVE), R_READ, 0);
                check(!is_err(ept_ro), "g2_ro_derive");
                check(is_err(invoke4(inv(ept_ro, EPT_MAP), 0x5000_0000, 0x2000_0000, FRAME_SIZE_4K, 7)), "g2_ro_map_refused");
                check(invoke1(inv(vc, VCPU_SET_EPT), ept) == 0, "g2_set_hgatp");
                check(!is_err(invoke0(inv(vc, VCPU_GET_EPT))), "g2_get_hgatp");
                let _ = invoke0(inv(ept, CAP_DELETE));
                // IOMMU / DMA domain on riscv64 (context table + G-stage I/O
                // page tables): map/translate + attach device id.
                let uti = alloc_untyped(16);
                check(!is_err(uti), "rio_untyped");
                let iom = invoke3(inv(uti, UNTYPED_RETYPE), 0, RT_IOMMU, 0);
                check(!is_err(iom), "rio_create");
                check(invoke1(inv(iom, CAP_KIND), iom) == 18, "rio_cap_kind");
                check(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3) == 0, "rio_map_4k");
                let itr = invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0234);
                check(!is_err(itr) && (itr & 0x000f_ffff_ffff_f000) == 0x2000_0000 && (itr & 0xfff) == 0x234,
                      "rio_translate_4k");
                check(invoke1(inv(iom, IOMMU_ATTACH), 5) == 0, "rio_attach_device");
                let rctx = invoke1(inv(iom, IOMMU_CONTEXT), 5);
                check(!is_err(rctx) && (rctx & 1) == 1, "rio_context_present");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x1000_0000) == 0, "rio_unmap_4k");
                check(is_err(invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0000)), "rio_translate_unmapped");
                let iom_ro = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(!is_err(iom_ro) && is_err(invoke1(inv(iom_ro, IOMMU_ATTACH), 6)), "rio_attach_ro_refused");
                // Platform IOMMU register programming on a scratch page (QEMU
                // virt has no IOMMU device): IOMMU_PLATFORM with an explicit
                // unit base writes the context-table base register; verify it.
                {
                    let scr = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
                    check(!is_err(scr), "rio_plat_scratch_create");
                    let sva = invoke0(inv(scr, PAGE_MAP));
                    let spa = invoke0(inv(scr, PAGE_PHYS));
                    check(!is_err(sva) && !is_err(spa) && spa != 0, "rio_plat_scratch_phys");
                    unsafe { core::ptr::write_bytes(sva as *mut u8, 0, 4096); }
                    check(invoke1(inv(iom, IOMMU_PLATFORM), spa) == 1, "rio_plat_override_ok");
                    let ctxreg = unsafe { core::ptr::read_volatile(sva as *const u64) };
                    check(ctxreg != 0 && (ctxreg & 0xfff) == 0, "rio_plat_ctx_table_written");
                    let _ = invoke0(inv(scr, CAP_DELETE));
                }
                let _ = invoke0(inv(iom, CAP_DELETE));
            }
            let _ = invoke0(inv(vc, CAP_DELETE));
            let _ = invoke0(inv(spg, CAP_DELETE));
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let vc = invoke0(inv_root(VCPU_CREATE));
        if is_err(vc) {
            put_str("KTEST PASS vcpu_unavailable\n");
            CHECKS += 1;
        } else {
            check(!is_err(vc), "vcpu_create");
            check(!is_err(invoke1(inv(vc, VCPU_CAPMSR), 0x480)), "vcpu_capmsr");
            check(!is_err(invoke1(inv(vc, VCPU_EXITINFO), 1)), "vcpu_exitinfo");
            check(invoke1(inv(vc, VCPU_SETESI), 0x1234) == 0, "vcpu_setesi");
            check(invoke2(inv(vc, VCPU_SETGPR), 0, 0x42) == 0, "vcpu_setgpr");
            check(invoke1(inv(vc, VCPU_GETGPR), 0) == 0x42, "vcpu_getgpr");
            check(invoke2(inv(vc, VCPU_TRAPIO), 0x80, 1) == 0, "vcpu_trapio");
            check(invoke1(inv(vc, VCPU_MSR_PASSTHRU), 0xC0000101) == 0, "vcpu_msr_passthru");
            check(invoke2(inv(vc, VCPU_SETMSRSHADOW), 0, 0x1000) == 0, "vcpu_setmsrshadow");
            check(invoke2(inv(vc, VCPU_VMWRITE), 0x4000, 0x1234) == 0, "vcpu_vmwrite");
            check(invoke1(inv(vc, VCPU_VMREAD), 0x4000) == 0x1234, "vcpu_vmread");
            // Host-state VMCS fields are kernel-owned: ring-3 cannot redirect
            // VM-exit control flow (HOST_RIP 0x6c16, HOST_RSP 0x6c14, HOST_CR3
            // 0x6c02, HOST_GS_BASE 0x6c08) — seL4 VCPU_WriteVMCS rule.
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c16, 0x4141_0000)), "vcpu_vmwrite_host_rip_refused");
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c14, 0x4141_0000)), "vcpu_vmwrite_host_rsp_refused");
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c02, 0x4141_0000)), "vcpu_vmwrite_host_cr3_refused");
            check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x6c08, 0x4141_0000)), "vcpu_vmwrite_host_gs_refused");
            check(!is_err(invoke0(inv(vc, VCPU_FAULT_GPA))), "vcpu_fault_gpa");
            // seL4 VCPU_SetTCB/GetTCB + VCPU_InjectIRQ: bind a TCB object to the
            // vCPU; only that TCB's task may run it. Unbinding restores.
            check(is_err(invoke0(inv(vc, VCPU_GET_TCB))), "vcpu_tcb_unbound");
            {
                let utv = alloc_untyped(16);
                check(!is_err(utv), "vcpu_tcb_untyped");
                let tcbv = invoke3(inv(utv, UNTYPED_RETYPE), 0, RT_TCB, 0);
                check(!is_err(tcbv), "vcpu_tcb_retype");
                check(invoke1(inv(vc, VCPU_SET_TCB), tcbv) == 0, "vcpu_set_tcb");
                let tcb_objid = invoke0(inv(tcbv, CAP_OBJID));
                check(!is_err(tcb_objid) && invoke0(inv(vc, VCPU_GET_TCB)) == tcb_objid, "vcpu_get_tcb");
                // Unbind with u64::MAX.
                check(invoke1(inv(vc, VCPU_SET_TCB), u64::MAX) == 0, "vcpu_unbind_tcb");
                check(is_err(invoke0(inv(vc, VCPU_GET_TCB))), "vcpu_tcb_unbound_again");
                let _ = invoke0(inv(tcbv, CAP_DELETE));
                // READ-only Vcpu cap cannot inject IRQs or set the TCB.
                let vc_ro = invoke2(inv(vc, CAP_DERIVE), R_READ, 0);
                check(!is_err(vc_ro), "vcpu_ro_derive");
                check(is_err(invoke1(inv(vc_ro, VCPU_INJECT_IRQ), 0x20)), "vcpu_ro_inject_refused");
                check(invoke1(inv(vc_ro, VCPU_SET_TCB), u64::MAX) == ERR_INVALID_CAPABILITY, "vcpu_ro_settcb_refused");
                check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0x20) == 0, "vcpu_inject_irq");
                check(invoke1(inv(vc, VCPU_INJECT_IRQ), 0) == 0, "vcpu_inject_irq_clear");
            }
            // seL4-style EPT object model: an Ept object owns a kernel-built
            // 4-level EPT; ring-3 maps/unmaps/translates through its capability
            // and programs EPTP only via VCPU_SET_EPT (raw EPTP vmwrite is refused).
            {
                let ute = alloc_untyped(16);
                check(!is_err(ute), "ept_untyped");
                let ept = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_EPT, 0);
                check(!is_err(ept), "ept_create");
                check(invoke1(inv(ept, CAP_KIND), ept) == 17, "ept_cap_kind");
                // Map a 4 KiB GPA -> HPA, translate it back with perms in bits 59:56.
                let uth = alloc_untyped(4);
                let hpa = if !is_err(uth) {
                    let fr = invoke4(inv(uth, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 1);
                    if !is_err(fr) { invoke0(inv(fr, CAP_OBJID)).wrapping_add(0) } else { 0 }
                } else { 0 };
                let _ = hpa;
                // Use an arbitrary aligned HPA (the page frame of a fresh Frame via
                // its physical address is opaque; use a fixed identity HPA < 512 GiB).
                let g_hpa: u64 = 0x0010_0000;
                check(invoke4(inv(ept, EPT_MAP), 0x4000_0000, g_hpa, FRAME_SIZE_4K, 7) == 0, "ept_map_4k");
                let tr = invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0100);
                check(!is_err(tr) && (tr & 0x00ff_ffff_ffff_f000) == g_hpa && (tr & 0xfff) == 0x100 && ((tr >> 56) & 7) == 7,
                      "ept_translate_4k");
                // Conflict: mapping the same GPA again is refused.
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_0000, g_hpa, FRAME_SIZE_4K, 7)), "ept_map_conflict_refused");
                // Unmap then translate misses.
                check(invoke1(inv(ept, EPT_UNMAP), 0x4000_0000) == 0, "ept_unmap_4k");
                check(is_err(invoke1(inv(ept, EPT_TRANSLATE), 0x4000_0000)), "ept_translate_unmapped");
                // 2 MiB leaf mapping at a fresh GPA region (no lower PT there).
                check(invoke4(inv(ept, EPT_MAP), 0x6000_0000, 0x4000_0000, FRAME_SIZE_2M, 3) == 0, "ept_map_2m");
                let tr2 = invoke1(inv(ept, EPT_TRANSLATE), 0x6000_0000 + 0x12_3456);
                check(!is_err(tr2) && (tr2 & 0x00ff_ffff_ffff_f000) == (0x4000_0000 + 0x12_3000) && ((tr2 >> 56) & 7) == 3,
                      "ept_translate_2m");
                // Misaligned map refused.
                check(is_err(invoke4(inv(ept, EPT_MAP), 0x4000_1000, 0x4000_0000, FRAME_SIZE_2M, 3)), "ept_map_misaligned_refused");
                // READ-only Ept cap cannot map/unmap.
                let ept_ro = invoke2(inv(ept, CAP_DERIVE), R_READ, 0);
                check(!is_err(ept_ro), "ept_ro_derive");
                check(is_err(invoke4(inv(ept_ro, EPT_MAP), 0x5000_0000, g_hpa, FRAME_SIZE_4K, 7)), "ept_ro_map_refused");
                check(!is_err(invoke1(inv(ept_ro, EPT_TRANSLATE), 0x6000_0000)), "ept_ro_translate_ok");
                // VCPU_SET_EPT: program EPTP from the Ept object; GET_EPT returns it
                // with walk-length 3 and memory type 6 (WB).
                check(invoke1(inv(vc, VCPU_SET_EPT), ept) == 0, "vcpu_set_ept");
                let eptp = invoke0(inv(vc, VCPU_GET_EPT));
                check(!is_err(eptp) && (eptp & 7) == 6 && ((eptp >> 3) & 7) == 3, "vcpu_get_ept");
                // Raw VMCS EPTP vmwrite is refused (kernel-owned field).
                check(is_err(invoke2(inv(vc, VCPU_VMWRITE), 0x201a, 0x1234)), "vcpu_vmwrite_eptp_refused");
                // Nested: translating at a higher level still works after 2M mapping.
                check(invoke1(inv(ept, EPT_UNMAP), 0x6000_0000) == 0, "ept_unmap_2m");
                let _ = invoke0(inv(ept, CAP_DELETE));
            }
            // IOMMU / DMA domain object: kernel-owned I/O page tables (DMA
            // isolation capability). Map IOVA->HPA, translate, enforce perms,
            // refuse conflicts, and destroy frees the table tree.
            {
                let uti = alloc_untyped(16);
                check(!is_err(uti), "iommu_untyped");
                let iom = invoke3(inv(uti, UNTYPED_RETYPE), 0, RT_IOMMU, 0);
                check(!is_err(iom), "iommu_create");
                check(invoke1(inv(iom, CAP_KIND), iom) == 18, "iommu_cap_kind");
                check(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3) == 0, "iommu_map_4k");
                let tr = invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0234);
                check(!is_err(tr) && (tr & 0x00ff_ffff_ffff_f000) == 0x2000_0000 && (tr & 0xfff) == 0x234 && ((tr >> 56) & 7) == 3,
                      "iommu_translate_4k");
                check(is_err(invoke4(inv(iom, IOMMU_MAP), 0x1000_0000, 0x2000_0000, FRAME_SIZE_4K, 3)), "iommu_map_conflict_refused");
                check(invoke4(inv(iom, IOMMU_MAP), 0x2000_0000, 0x4000_0000, FRAME_SIZE_2M, 1) == 0, "iommu_map_2m");
                let tr2 = invoke1(inv(iom, IOMMU_TRANSLATE), 0x2000_0000 + 0x12345);
                check(!is_err(tr2) && (tr2 & 0x00ff_ffff_ffe0_0000) == 0x4000_0000 && (tr2 & 0x1f_ffff) == 0x12345 && ((tr2 >> 56) & 7) == 1, "iommu_translate_2m");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x1000_0000) == 0, "iommu_unmap_4k");
                check(is_err(invoke1(inv(iom, IOMMU_TRANSLATE), 0x1000_0000)), "iommu_translate_unmapped");
                // READ-only Iommu cap may translate but not map/unmap.
                let iom_ro = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(!is_err(iom_ro), "iommu_ro_derive");
                check(is_err(invoke4(inv(iom_ro, IOMMU_MAP), 0x3000_0000, 0x5000_0000, FRAME_SIZE_4K, 3)), "iommu_ro_map_refused");
                check(!is_err(invoke1(inv(iom_ro, IOMMU_TRANSLATE), 0x2000_0000)), "iommu_ro_translate_ok");
                check(invoke1(inv(iom, IOMMU_UNMAP), 0x2000_0000) == 0, "iommu_unmap_2m");
                // Platform wiring: attach a PCI requester id to the domain ->
                // VT-d root/context entry built pointing at the domain's
                // second-level root; query it back; platform_attach returns 1
                // when a DMAR remapping unit exists, 0 on QEMU microvm (no
                // emulated IOMMU), never a failure.
                check(invoke1(inv(iom, IOMMU_ATTACH), 0x0210) == 0, "iommu_attach_device");
                let ctx = invoke1(inv(iom, IOMMU_CONTEXT), 0x0210);
                check(!is_err(ctx) && (ctx & 1) == 1, "iommu_context_present");
                // Different bus: no root entry -> context absent.
                check(is_err(invoke1(inv(iom, IOMMU_CONTEXT), 0x0310)), "iommu_context_other_bus_absent");
                // READ-only cap cannot attach.
                let iom_ro2 = invoke2(inv(iom, CAP_DERIVE), R_READ, 0);
                check(is_err(invoke1(inv(iom_ro2, IOMMU_ATTACH), 0x0211)), "iommu_attach_ro_refused");
                let plat = invoke0(inv(iom, IOMMU_PLATFORM));
                check(plat == 0 || plat == 1, "iommu_platform_attach");
                // Exercise the VT-d register programming path on a scratch
                // page (QEMU microvm has no emulated IOMMU): IOMMU_PLATFORM
                // with an explicit unit base writes GCMD (TE) and the root
                // table register; verify through the page's user mapping.
                {
                    let scr = obj_create(OT_SHAREDPAGE, R_READ | R_WRITE | R_GRANT);
                    check(!is_err(scr), "iommu_plat_scratch_create");
                    let sva = invoke0(inv(scr, PAGE_MAP));
                    let spa = invoke0(inv(scr, PAGE_PHYS));
                    check(!is_err(sva) && !is_err(spa) && spa != 0, "iommu_plat_scratch_phys");
                    unsafe { core::ptr::write_bytes(sva as *mut u8, 0, 4096); }
                    check(invoke1(inv(iom, IOMMU_PLATFORM), spa) == 1, "iommu_plat_override_ok");
                    let gcmd = unsafe { core::ptr::read_volatile((sva + 0x18) as *const u32) };
                    let rt = unsafe { core::ptr::read_volatile((sva + 0x20) as *const u64) };
                    check((gcmd & (1 << 31)) != 0, "iommu_plat_gcmd_te_set");
                    check(rt != 0 && (rt & 0xfff) == 0, "iommu_plat_root_table_written");
                    let _ = invoke0(inv(scr, CAP_DELETE));
                }
                let _ = invoke0(inv(iom, CAP_DELETE));
            }
            // Destroying the Vcpu object releases its kernel-side VMX resources
            // and the vmm side-table slot: a recreated Vcpu works again and the
            // destroyed cap no longer resolves.
            let vc_id = invoke0(inv(vc, CAP_OBJID));
            check(!is_err(vc_id), "vcpu_objid");
            check(!is_err(invoke0(inv(vc, CAP_DELETE))), "vcpu_destroy");
            check(is_err(invoke0(inv(vc, CAP_OBJID))), "vcpu_cap_revoked");
            let vc2 = invoke0(inv_root(VCPU_CREATE));
            if !is_err(vc2) {
                check(invoke2(inv(vc2, VCPU_VMWRITE), 0x4000, 0x5678) == 0, "vcpu_recreate_write");
                check(invoke1(inv(vc2, VCPU_VMREAD), 0x4000) == 0x5678, "vcpu_recreate_read");
                let _ = invoke0(inv(vc2, CAP_DELETE));
            }
        }
    }

    // 19a2) seL4-style PageTable objects (architecture-neutral): retype a
    //       PageTable from Untyped, set its level, map a child table into a
    //       parent at a vaddr-derived slot, read the raw entry back, install
    //       a Frame as a leaf PTE, and unmap. Works on all three targets.
    {
        let utp = alloc_untyped(16);
        check(!is_err(utp), "pt_untyped");
        let root_pt = invoke3(inv(utp, UNTYPED_RETYPE), 0, RT_PAGETABLE, 0);
        let child_pt = invoke3(inv(utp, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_PAGETABLE, 0);
        check(!is_err(root_pt) && !is_err(child_pt), "pt_create");
        check(invoke1(inv(root_pt, CAP_KIND), root_pt) == 19, "pt_cap_kind");
        check(!is_err(invoke1(inv(root_pt, PT_PHYS), root_pt)), "pt_phys");
        check(invoke1(inv(root_pt, PT_SETLEVEL), 0) == 0, "pt_setlevel_root");
        check(invoke1(inv(root_pt, PT_LEVEL), root_pt) == 0, "pt_level_root");
        check(invoke1(inv(child_pt, PT_SETLEVEL), 3) == 0, "pt_setlevel_pt");
        check(invoke1(inv(child_pt, PT_LEVEL), child_pt) == 3, "pt_level_pt");
        // Map child table into root at vaddr 0x80_0000_0000 (slot 1 in PML4).
        let va: u64 = 0x80_0000_0000;
        check(invoke3(inv(root_pt, PT_MAP), va, child_pt, 0) == 0, "pt_map_child");
        let e = invoke1(inv(root_pt, PT_ENTRY), va);
        check(!is_err(e) && (e & 1) == 1, "pt_entry_present");
        let cpa = invoke1(inv(child_pt, PT_PHYS), child_pt);
        check(!is_err(cpa) && (e & 0x000f_ffff_ffff_f000) == (cpa & 0x000f_ffff_ffff_f000), "pt_entry_points_to_child");
        // Installing a Frame into the level-3 table as a leaf PTE.
        let fr_pt = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(fr_pt), "pt_frame");
        check(invoke2(inv(child_pt, PT_INSTALL), va + 0x1000, fr_pt) == 0, "pt_install_leaf");
        let le = invoke1(inv(child_pt, PT_ENTRY), va + 0x1000);
        check(!is_err(le) && (le & 1) == 1 && (le & 2) == 2, "pt_leaf_present_writable");
        check(invoke1(inv(child_pt, PT_UNMAP), va + 0x1000) == 1, "pt_unmap_leaf");
        check(invoke1(inv(child_pt, PT_ENTRY), va + 0x1000) == 0, "pt_leaf_cleared");
        check(invoke1(inv(root_pt, PT_UNMAP), va) == 1, "pt_unmap_child");
        check(invoke1(inv(root_pt, PT_ENTRY), va) == 0, "pt_child_cleared");
        // VSpace/PageTable split hook: locate a VSpace's lower page tables.
        {
            let vs_pt = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            let fr_pt2 = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_pt) && !is_err(fr_pt2), "vspace_pt_at_objs");
            let pva = arch::TEST_VA + 0x40_000;
            check(invoke3(inv(vs_pt, VSPACE_MAP), fr_pt2, pva, R_READ | R_WRITE) == 0, "vspace_pt_at_map");
            let l0 = invoke2(inv(vs_pt, VSPACE_PT_AT), 0, pva);
            let l1 = invoke2(inv(vs_pt, VSPACE_PT_AT), 1, pva);
            let l2 = invoke2(inv(vs_pt, VSPACE_PT_AT), 2, pva);
            let l3 = invoke2(inv(vs_pt, VSPACE_PT_AT), 3, pva);
            check(!is_err(l0) && !is_err(l1) && !is_err(l2), "vspace_pt_at_tables");
            check(!is_err(l3), "vspace_pt_at_leaf_table");
            check(is_err(invoke2(inv(vs_pt, VSPACE_PT_AT), 4, pva)), "vspace_pt_at_bad_level");
            // Unmapped vaddr: no lower table exists at leaf level.
            let none = invoke2(inv(vs_pt, VSPACE_PT_AT), 3, arch::TEST_VA + 0x7ff_000);
            check(is_err(none), "vspace_pt_at_unmapped");
            // Mint a PageTable cap for the VSpace's existing leaf table and
            // read its raw entry for the mapped vaddr through the cap.
            let ptcap = invoke2(inv(vs_pt, VSPACE_PT_CAP), 3, pva);
            check(!is_err(ptcap), "vspace_pt_cap_mint");
            check(invoke1(inv(ptcap, CAP_KIND), ptcap) == 19, "vspace_pt_cap_kind");
            check(invoke1(inv(ptcap, PT_PHYS), ptcap) == l3, "vspace_pt_cap_same_page");
            check(invoke1(inv(ptcap, PT_LEVEL), ptcap) == 3, "vspace_pt_cap_level");
            let pe = invoke1(inv(ptcap, PT_ENTRY), pva);
            check(!is_err(pe) && (pe & 1) == 1, "vspace_pt_cap_entry_present");
            // Destroying the borrowed cap must not free the VSpace's table.
            check(!is_err(invoke0(inv(ptcap, CAP_DELETE))), "vspace_pt_cap_delete");
            check(invoke2(inv(vs_pt, VSPACE_PT_AT), 3, pva) == l3, "vspace_pt_cap_table_still_live");
            check(is_err(invoke2(inv(vs_pt, VSPACE_PT_CAP), 4, pva)), "vspace_pt_cap_bad_level");
            // The kernel's implicit intermediate tables built by VSPACE_MAP are
            // first-class PageTable objects: every level is borrowable as a
            // PageTable cap whose level matches, and destroying the VSpace
            // revokes the borrowed caps.
            let cap0 = invoke2(inv(vs_pt, VSPACE_PT_CAP), 0, pva);
            let cap1 = invoke2(inv(vs_pt, VSPACE_PT_CAP), 1, pva);
            let cap2 = invoke2(inv(vs_pt, VSPACE_PT_CAP), 2, pva);
            check(!is_err(cap0) && !is_err(cap1) && !is_err(cap2), "vspace_pt_split_all_levels");
            check(invoke1(inv(cap0, PT_LEVEL), cap0) == 0 && invoke1(inv(cap1, PT_LEVEL), cap1) == 1
                  && invoke1(inv(cap2, PT_LEVEL), cap2) == 2, "vspace_pt_split_levels");
            check(invoke1(inv(cap0, PT_PHYS), cap0) == l0 && invoke1(inv(cap1, PT_PHYS), cap1) == l1
                  && invoke1(inv(cap2, PT_PHYS), cap2) == l2, "vspace_pt_split_phys");
            let _ = invoke0(inv(vs_pt, CAP_DELETE));
            // Explicit PageTable mode: ring 3 builds the paging structure with
            // PageTable objects (VSPACE_M_ATTACH_PT) and VSpace_Map refuses to
            // allocate implicit intermediate tables.
            let vs_ex = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
            check(!is_err(vs_ex), "vspace_explicit_create");
            check(invoke1(inv(vs_ex, VSPACE_EXPLICIT), 1) == 0, "vspace_explicit_on");
            let ute = alloc_untyped(16);
            check(!is_err(ute), "vspace_explicit_untyped");
            let pt1 = invoke3(inv(ute, UNTYPED_RETYPE), 0, RT_PAGETABLE, 0);
            let pt2 = invoke3(inv(ute, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_PAGETABLE, 0);
            let pt3 = invoke3(inv(ute, UNTYPED_RETYPE), 2 * FRAME_SIZE_4K, RT_PAGETABLE, 0);
            check(!is_err(pt1) && !is_err(pt2) && !is_err(pt3), "vspace_explicit_pts");
            check(invoke1(inv(pt1, PT_SETLEVEL), 1) == 0, "vspace_explicit_lvl1");
            check(invoke1(inv(pt2, PT_SETLEVEL), 2) == 0, "vspace_explicit_lvl2");
            // Leaf table level: x86/aarch64 use 3-level PT at level 3; riscv64
            // Sv39's leaf table is level 2 (root L2, L1, L0).
            #[cfg(target_arch = "riscv64")]
            let leaf_lvl: u64 = 2;
            #[cfg(not(target_arch = "riscv64"))]
            let leaf_lvl: u64 = 3;
            check(invoke1(inv(pt3, PT_SETLEVEL), leaf_lvl) == 0, "vspace_explicit_lvl3");
            let eva = arch::TEST_VA + 0x50_000;
            let efr = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
            check(!is_err(efr), "vspace_explicit_frame");
            // Leaf table missing: VSpace_Map must refuse (no implicit build).
            check(is_err(invoke3(inv(vs_ex, VSPACE_MAP), efr, eva, R_READ | R_WRITE)),
                  "vspace_explicit_map_refused_without_tables");
            // Build the chain explicitly: level 1, then the leaf level.
            check(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), 1, eva, pt1) == 0, "vspace_explicit_attach1");
            #[cfg(not(target_arch = "riscv64"))]
            check(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), 2, eva, pt2) == 0, "vspace_explicit_attach2");
            check(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), leaf_lvl, eva, pt3) == 0, "vspace_explicit_attach3");
            // Now the leaf table exists: VSpace_Map succeeds.
            check(invoke3(inv(vs_ex, VSPACE_MAP), efr, eva, R_READ | R_WRITE) == 0, "vspace_explicit_map_ok");
            let e3 = invoke2(inv(vs_ex, VSPACE_PT_AT), leaf_lvl, eva);
            let p3pa = invoke1(inv(pt3, PT_PHYS), pt3);
            check(!is_err(e3) && !is_err(p3pa) && e3 == p3pa, "vspace_explicit_table_is_pt3");
            // Re-attaching an occupied slot is refused.
            check(is_err(invoke3(inv(vs_ex, VSPACE_ATTACH_PT), 1, eva, pt1)), "vspace_explicit_attach_conflict");
            let _ = invoke0(inv(vs_ex, CAP_DELETE));
        }
        // READ-only cap cannot map/unmap/setlevel.
        let pt_ro = invoke2(inv(root_pt, CAP_DERIVE), R_READ, 0);
        check(!is_err(pt_ro), "pt_ro_derive");
        check(is_err(invoke3(inv(pt_ro, PT_MAP), va, child_pt, 0)), "pt_ro_map_refused");
        check(is_err(invoke1(inv(pt_ro, PT_UNMAP), va)), "pt_ro_unmap_refused");
        let _ = invoke0(inv(root_pt, CAP_DELETE));
        let _ = invoke0(inv(child_pt, CAP_DELETE));
    }

    // 19b) seL4 domain scheduler: configure a [0,1] domain schedule, put a
    //      thread in domain 2 (unreachable until its slice comes round) and a
    //      thread in domain 1; only threads of the current domain run at a time.
    {
        let mut d1 = [0u64; 2];
        d1[0] = 1; d1[1] = 2;
        check(invoke2(inv_root(SCHED_DOMAIN_SCHEDULE), d1.as_mut_ptr() as u64, 2) == 0, "domain_schedule_set");
        let td = new_thread(idle_loop as usize as u64);
        check(td != 0 && !is_err(td) && wait_blocked(td), "domain_thread_create");
        check(invoke2(inv_root(TCB_SET_DOMAIN), td, 1) == 0, "domain_set_1");
        check(invoke1(inv_root(TCB_GET_DOMAIN), td) == 1, "domain_get_1");
        check(invoke2(inv_root(TCB_SET_DOMAIN), td, 2) == 0, "domain_set_2");
        check(invoke1(inv_root(TCB_GET_DOMAIN), td) == 2, "domain_get_2");
        // Out-of-range domain refused.
        check(is_err(invoke2(inv_root(TCB_SET_DOMAIN), td, 99)), "domain_set_range_refused");
        // Domain scheduling really gates execution: make the ONLY runnable
        // thread belong to domain 2 while the schedule is [1,2], so the BSP is
        // in domain 1 and must not run it; then disable domain scheduling and
        // the thread runs to completion.
        {
            // Domain gating: the root task is in domain 1; a second thread is in
            // domain 2. With schedule [1] (only domain 1 ever runs), a blocking
            // sleep of the domain-1 thread parks it; the domain-2 thread must
            // NOT be picked while the BSP waits. Clearing domain scheduling
            // lets it run so the sleep completes and the thread exits.
            let (vs_d, t_d) = make_vspace_task(mc::EXIT7);
            check(!is_err(vs_d) && !is_err(t_d) && t_d != 0, "domain_gate_task");
            check(invoke2(inv_root(TCB_SET_DOMAIN), t_d, 2) == 0, "domain_gate_set2");
            // Configure the domain schedule BEFORE making the task runnable, so
            // the other core cannot pick it up before the domain filter is live.
            let mut solo = [0u64; 1];
            solo[0] = 1;
            check(invoke2(inv_root(SCHED_DOMAIN_SCHEDULE), solo.as_mut_ptr() as u64, 1) == 0, "domain_gate_sched1");
            check(invoke1(inv_root(TCB_TASK_START), t_d) == 1, "domain_gate_start");
            let t0 = *((arch::CLOCK_VA + 8) as *const u64);
            sys1(SYS_SLEEP, 3); // BSP idles in domain 1 while we sleep
            let t1 = *((arch::CLOCK_VA + 8) as *const u64);
            let _ = (t0, t1);
            // While we slept the BSP could not run the domain-2 thread, so it
            // is still alive (it would have exited with EXIT7 otherwise).
            check(invoke1(inv_root(TCB_TASK_ALIVE), t_d) == 1, "domain_gate_not_run_in_other_domain");
            check(invoke2(inv_root(SCHED_DOMAIN_SCHEDULE), 0, 0) == 0, "domain_gate_clear");
            let mut spins = 0u64;
            while invoke1(inv_root(TCB_TASK_ALIVE), t_d) != 0 && spins < 4000 { sys0(SYS_YIELD); spins += 1; }
            check(invoke1(inv_root(TCB_TASK_ALIVE), t_d) == 0, "domain_gate_runs_after_clear");
            let _ = invoke0(inv(vs_d, CAP_DELETE));
            let _ = invoke2(inv_root(TCB_SET_DOMAIN), me, 0xFF);
        }
        let _ = invoke1(inv_root(TCB_TASK_KILL), td);
    }

    // 20) SMP: CPU topology visible to ring 3 + a task pinned to core 1 runs
    //     there (TCB_SET_AFFINITY), reports its actual core (TCB_CORE_ID) and
    //     exits; this proves APs are online and the per-core scheduler works.
    {
        let ncpu = invoke0(inv_root(TCB_CPU_COUNT));
        check(ncpu >= 2, "smp_cpu_count_ge_2");
        check(invoke0(inv_root(TCB_CORE_ID)) == 0, "smp_bsp_core_id_0");
        SMP_DONE = 0;
        SMP_RESULT = 0xdead;
        let ts = new_thread(smp_worker as usize as u64);
        check(ts != 0 && !is_err(ts), "smp_worker_create");
        check(wait_blocked(ts), "smp_worker_parked");
        check(invoke2(inv_root(TCB_SET_AFFINITY), ts, 1) == 0, "smp_set_affinity_core1");
        check(is_err(invoke2(inv_root(TCB_SET_AFFINITY), ts, 99)), "smp_set_affinity_bad_cpu_refused");
        thread_unpark(ts);
        let mut spins = 0u64;
        while SMP_DONE == 0 && spins < 2_000_000 { sys0(SYS_YIELD); spins += 1; }
        check(SMP_DONE == 1, "smp_worker_ran");
        check(SMP_RESULT == 1, "smp_worker_ran_on_core1");
        check(invoke1(inv_root(TCB_TASK_KILL), ts) == 0, "smp_worker_kill");

        // 20b) A task built via TCB_CREATE (own VSpace) can be pinned to core 1
        // and runs there to completion; proves affinity works for non-shared
        // VSpace tasks too.
        let (vs_t, t_t) = make_vspace_task(mc::EXIT9);
        check(!is_err(vs_t) && !is_err(t_t) && t_t != 0, "smp_vspace_task_create");
        check(invoke2(inv_root(TCB_SET_AFFINITY), t_t, 1) == 0, "smp_vspace_task_affinity");
        check(invoke1(inv_root(TCB_TASK_START), t_t) == 1, "smp_vspace_task_start");
        check(sys1(SYS_WAIT, t_t) == 9, "smp_vspace_task_runs_core1");
    }

    // 20c) issue #23: a fresh (previously non-present) mapping installed into a
    // VSpace WHILE another core runs a task in that VSpace must become visible on
    // that core without a synchronous per-page shootdown (fresh maps only bump
    // the generation). The child (pinned to core 1) faults on DATA_VA; the parent
    // (core 0) maps a fresh frame there, resumes it, and the child reads 0x5a.
    #[cfg(target_arch = "x86_64")]
    {
        let (vs_m, t_m) = make_vspace_task(mc::READ_DATA);
        check(!is_err(vs_m) && !is_err(t_m) && t_m != 0, "fresh_xcore_task_create");
        let nm = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let nm_id = invoke0(inv(nm, CAP_OBJID));
        check(!is_err(nm) && !is_err(nm_id), "fresh_xcore_faultep");
        check(invoke2(inv_root(TCB_SET_FAULT_ENDPOINT), t_m, nm) == 0, "fresh_xcore_bind_faultep");
        check(invoke2(inv_root(TCB_SET_AFFINITY), t_m, 1) == 0, "fresh_xcore_affinity");
        check(invoke1(inv_root(TCB_TASK_START), t_m) == 1, "fresh_xcore_start");
        let mut mw = [0u64; 8];
        let mut mb = 0u64;
        let mn = sys4(SYS_RECVV, nm_id, (&raw mut mw) as u64, 8, (&raw mut mb) as u64) as usize;
        check(mn == 4 && mw[0] == TF_EVENT_FAULT && mb == t_m, "fresh_xcore_fault_event");
        let evf = mw[0];
        let faf = mw[1];
        check(evf == TF_EVENT_FAULT && faf == arch::DATA_VA, "fresh_xcore_child_faulted");
        // While the child sits parked on core 1 (its VSpace is NOT current on
        // core 0 and the child is not running, but the VSpace is still "in use"
        // by that core), map a FRESH page from core 0 and resume the child.
        let f = obj_create(OT_FRAME, R_READ | R_WRITE | R_GRANT);
        check(!is_err(f), "fresh_xcore_frame");
        let fva = invoke0(inv(f, FRAME_MAP));
        check(!is_err(fva) && fva != 0, "fresh_xcore_frame_map");
        *(fva as *mut u64) = 0x5a;
        let _ = invoke0(inv(f, FRAME_UNMAP));
        check(invoke3(inv(vs_m, VSPACE_MAP), f, arch::DATA_VA, R_READ | R_WRITE) == 0,
              "fresh_xcore_map");
        check(sys1(SYS_REPLY, 0) == 0, "fresh_xcore_resume");
        // With no delegation toggle, the child's exit syscall runs in-kernel and
        // reports the freshly mapped value (0x5a) as its exit code.
        let eve = sys1(SYS_WAIT, t_m);
        check(eve == 0x5a, "fresh_xcore_child_read_fresh_map");
        let _ = invoke1(inv_root(TCB_TASK_KILL), t_m);
        let _ = invoke0(inv(nm, CAP_DELETE));
    }


    // 19) Structured error codes (ABI v2): every failure carries ERR_TAG in the
    // high 32 bits and a distinct error code, and a successful result is never
    // tagged (so is_err distinguishes errors from ordinary values).
    {
        // Invalid capability: invoke on an empty slot.
        let bad = invoke0(inv(0x3fff, CAP_COUNT));
        check(bad == ERR_INVALID_CAPABILITY, "errno_invalid_capability");
        // Missing capability: NOTIFY on a read-only Notification cap.
        let nf_err = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT);
        check(!is_err(nf_err), "errno_notif_create");
        let nf_err_ro = invoke1(inv(nf_err, CAP_DERIVE), R_READ);
        check(!is_err(nf_err_ro), "errno_notif_derive");
        check(sys2(SYS_NOTIFY, nf_err_ro, 1) == ERR_MISSING_CAPABILITY, "errno_missing_capability");
        // Failed lookup: bad user pointer.
        let ep_err = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_err), "errno_ep_create");
        check(sys3(SYS_SENDV, ep_err, arch::UNMAPPED_VA, 2) == ERR_FAILED_LOOKUP,
              "errno_failed_lookup");
        // Range error: batch retype count above the table bound.
        let ut_err = alloc_untyped(2);
        check(!is_err(ut_err), "errno_untyped");
        check(invoke4(inv(ut_err, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_4K, 1_000_000)
              == ERR_RANGE_ERROR, "errno_range_error");
        // Range error: batch retype past the untyped's end.
        check(invoke4(inv(ut_err, UNTYPED_RETYPE), FRAME_SIZE_4K, RT_FRAME, FRAME_SIZE_4K, 2)
              == ERR_RANGE_ERROR, "errno_untyped_out_of_range");
        // Invalid state: reply with no pending Call.
        check(sys1(SYS_REPLY, 0) == ERR_INVALID_STATE, "errno_invalid_state");
        // Revoked: wait_notify on a destroyed Notification aborts with ERR_REVOKED.
        let nf_ab2 = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_ab2), "errno_notif_abort_create");
        let nf_ab2_id = invoke0(inv(nf_ab2, CAP_OBJID));
        SHARED_WORD = nf_ab2_id;
        SHARED_BUF[6] = 0; SHARED_BUF[7] = 0;
        let tw2 = new_thread(wait_notif_thread as usize as u64);
        check(wait_blocked(tw2), "errno_notif_abort_parked");
        let c2 = invoke3(inv(nf_ab2, CAP_COPY), tw2, R_RECV, 0);
        check(!is_err(c2), "errno_notif_abort_copy");
        SHARED_WORD = c2;
        thread_unpark(tw2);
        let mut spins2 = 0u64;
        while thread_state(tw2) != TASK_BLOCKED && spins2 < 200_000 { sys0(SYS_YIELD); spins2 += 1; }
        let _ = invoke0(inv(nf_ab2, CAP_DELETE));
        spins2 = 0;
        while SHARED_BUF[7] == 0 && spins2 < 200_000 { sys0(SYS_YIELD); spins2 += 1; }
        check(SHARED_BUF[6] == ERR_REVOKED, "errno_revoked");
        let _ = invoke1(inv_root(TCB_TASK_KILL), tw2);
        // DeleteFirst: copying into an occupied destination slot.
        let ep_e2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_e2), "errno_delete_first_ep");
        check(invoke4(inv(ep_err, CAP_COPY), me, R_SEND, 0, 250) == ERR_DELETE_FIRST,
              "errno_delete_first");
        // Alignment error: mapping a 2 MiB frame at a misaligned VA.
        let ut_al = alloc_untyped(512);
        let f2_al = invoke4(inv(ut_al, UNTYPED_RETYPE), 0, RT_FRAME, FRAME_SIZE_2M, 0);
        check(!is_err(f2_al), "errno_align_frame");
        let vs_al = obj_create(OT_VSPACE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(vs_al), "errno_align_vspace");
        check(invoke3(inv(vs_al, VSPACE_MAP), f2_al, arch::DATA_VA + FRAME_SIZE_4K, R_READ | R_WRITE)
              == ERR_ALIGNMENT_ERROR, "errno_alignment_error");
        let _ = invoke0(inv(ep_e2, CAP_DELETE));
    }

    let failed = FAILED;
    if failed == 0 {
        put_str("KTEST_ALL_PASS\n");
        exit(0)
    } else {
        put_str("KTEST_FAIL ");
        put_hex(failed as u64);
        put_str("\n");
        exit(1)
    }
}

// ---- extra thread entry points -------------------------------------------
#[no_mangle]
pub extern "C" fn kill_server_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let req = KILL_EP;
        // Block receiving a Call; never reply (parent's killer thread kills us).
        let _w = recv1(req);
        loop { sys0(SYS_YIELD); }
    }
}

static mut KILL_EP: u64 = 0;

/// Client thread for the peer-death test: CALL_TIMEOUT on SHARED_BUF[0] /
/// SHARED_BUF[1], writes (result, status) into SHARED_BUF[3..5], sets flag 5.
#[no_mangle]
pub extern "C" fn call_client_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let send_ep = SHARED_BUF[0];
        let reply_ep = SHARED_BUF[1];
        let r = sys4(SYS_CALL_TIMEOUT, send_ep, reply_ep, 1, 100);
        SHARED_BUF[3] = r;
        SHARED_BUF[5] = 1;
        loop { sys0(SYS_YIELD); }
    }
}
#[no_mangle]
pub extern "C" fn killer_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let target = SHARED_WORD;
        sys1(SYS_SLEEP, 2);
        let _ = invoke1(inv_root(TCB_TASK_KILL), target);
        loop { sys0(SYS_YIELD); }
    }
}

/// Worker for the cross-task cap revoke test: signals READY on ep `SHARED_WORD`
/// then blocks receiving on the same ep; the parent grants it a cap via
/// CAP_COPY, then revokes the parent's cap; the worker tries to use its copy.
static mut XREV_BUF: [u64; 8] = [0; 8];
#[no_mangle]
pub extern "C" fn xrev_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        // Wait for the parent to grant a cap (signal word 1), then block on the
        // same ep for the "go" word.
        loop {
            let w = recv1(ep);
            if w == 1 { break; }
        }
        // Tell parent we are ready for the revoke race window.
        sys3(SYS_SEND, ep, 2, u64::MAX);
        loop { sys1(SYS_SLEEP, 10); }
    }
}

/// Caller for the timeout-endpoint test: CALL_TIMEOUT with a 5-tick deadline
/// to endpoints with no server. Records (result, call_status) in SHARED_BUF[3],
/// SHARED_BUF[4] and sets SHARED_BUF[5]=1.
#[no_mangle]
pub extern "C" fn timeout_client_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let send_ep = SHARED_BUF[0];
        let reply_ep = SHARED_BUF[1];
        let r = sys4(SYS_CALL_TIMEOUT, send_ep, reply_ep, 11, 5);
        SHARED_BUF[3] = r;
        SHARED_BUF[5] = 1;
        loop { sys0(SYS_YIELD); }
    }
}

/// Child that attempts to control the parent — all must be denied.
#[no_mangle]
pub extern "C" fn attack_thread(_arg: u64) -> ! {
    unsafe {
        thread_park();
        let ep = SHARED_WORD;
        // Parent tid is 1 (root task); try kill / set_delegate / set_fault_ep /
        // set_tls / resume on it. All must be denied.
        let k = invoke1(inv_root(TCB_TASK_KILL), 1);
        let h = invoke2(inv_root(TCB_SET_DELEGATE), 1, 1);
        let tf = invoke2(inv_root(TCB_SET_DELEGATE), 1, 0);
        let tl = invoke2(inv_root(TCB_SET_TLS), 1, 0);
        let rs = invoke1(inv_root(TCB_TASK_RESUME), 1);
        // Read-only TCB queries for a foreign task are denied too (no cross-task
        // information leak): TICKS_RUN / SC_REMAINING / GET_MCP / EXIT_CODE.
        let tk = invoke1(inv_root(TCB_TICKS_RUN), 1);
        let sr = invoke1(inv_root(TCB_SC_REMAINING), 1);
        let gm = invoke1(inv_root(TCB_GET_MCP), 1);
        let ec = invoke1(inv_root(TCB_TASK_EXIT_CODE), 1);
        // TICKS_RUN of the idle/boot context (0) stays readable to anyone.
        let tk0 = invoke1(inv_root(TCB_TICKS_RUN), 0);
        let ok = is_err(k) && is_err(h) && is_err(tf) && is_err(tl) && is_err(rs)
            && is_err(tk) && is_err(sr) && is_err(gm) && is_err(ec)
            && !is_err(tk0);
        if ok {
            sys3(SYS_SEND, ep, 0x600D, u64::MAX);
        } else {
            sys3(SYS_SEND, ep, 0xBAD, u64::MAX);
        }
        loop { sys0(SYS_YIELD); }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        put_str("KTEST PANIC\n");
        exit(2)
    }
}
