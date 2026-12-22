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

mod tests;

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

    crate::tests::boot::run();
    crate::tests::ipc::run();
    crate::tests::cap::run();
    crate::tests::vspace::run();
    crate::tests::tcb::run();
    crate::tests::spawn::run();
    crate::tests::virt::run();
    crate::tests::smp::run();
    crate::tests::errno::run();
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
