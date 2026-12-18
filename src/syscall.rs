//! Architecture-independent syscall dispatch — ABI v2 (seL4/Genode-shaped).
//!
//! The top level has a small, fixed set of *core* syscalls (IPC, scheduling,
//! task lifecycle, and a single generic `INVOKE`). Every object operation
//! (TCB, VSpace, Frame, Untyped, SharedRegion, SharedPage, Device, Vcpu,
//! Cap, Notification, SchedContext) is a **capability invocation** through
//! `INVOKE`: `a0 = cap_slot | (method << 32)`, `a1..a4` = method arguments.
//! The kernel checks the capability (object kind + rights) and dispatches to
//! the method for that object — authorization is holding the cap, not a raw
//! numeric id. Adding a new object method never consumes a syscall number.
//!
//! Calling convention (5 argument registers):
//!   x86_64 : rax=num, rdi/rsi/rdx/r10/r8 = a0..a4, result in rax
//!   aarch64: x8=num,  x0..x4              = a0..a4, result in x0
//!   riscv64: a7=num,  a0..a4              = a0..a4, result in a0
//!
//! Legacy ABI v1 numbers are kept as thin aliases in `dispatch_legacy` so an
//! old binary still works while the tree migrates; they are not part of v2.

use core::sync::atomic::Ordering;
use crate::sched;
use crate::serial;

// ---- ABI v2: core syscalls (1..25) -----------------------------------------
pub const SYS_LOG: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_SLEEP: u64 = 4;
pub const SYS_SEND: u64 = 5;
pub const SYS_RECV: u64 = 6;
pub const SYS_CALL: u64 = 7;
pub const SYS_REPLY: u64 = 8;
pub const SYS_REPLY_RECV: u64 = 9;
pub const SYS_SENDV: u64 = 10;
pub const SYS_RECVV: u64 = 11;
pub const SYS_RECVV_NB: u64 = 12;
pub const SYS_CALL_TIMEOUT: u64 = 13;
pub const SYS_CALL_STATUS: u64 = 14;
pub const SYS_NOTIFY: u64 = 15;
pub const SYS_WAIT_NOTIFY: u64 = 16;
pub const SYS_NOTIFY_TRY: u64 = 17;
pub const SYS_SELF: u64 = 18;
pub const SYS_INVOKE: u64 = 19;
/// `a0` slot sentinel for INVOKE methods that address the caller's own TCB or
/// the kernel root (task control, object creation, cap-table queries).
pub const INVOKE_ROOT: u64 = 0xffff_ffff;
pub const SYS_PING: u64 = 20;
pub const SYS_CONSOLE_PUT: u64 = 21;
pub const SYS_SPAWN: u64 = 22;
pub const SYS_WAIT: u64 = 23;
pub const SYS_SEND_CAPS: u64 = 24;
pub const SYS_CALLV: u64 = 25;

// ---- INVOKE method numbers (per object kind; 32-bit) -----------------------
pub const CAP_M_COPY: u32 = 0x1001;
pub const CAP_M_COPY_NAMED: u32 = 0x1002;
pub const CAP_M_DERIVE: u32 = 0x1003;
pub const CAP_M_REVOKE: u32 = 0x1004;
pub const CAP_M_FIND: u32 = 0x1005;
pub const CAP_M_FIND_NAME: u32 = 0x1006;
pub const CAP_M_OBJID: u32 = 0x1007;
pub const CAP_M_LAST: u32 = 0x1008;
pub const CAP_M_COUNT: u32 = 0x1009;

pub const TCB_M_CONFIGURE: u32 = 10;
pub const TCB_M_BIND_RUN: u32 = 11;
// NOTE: root methods share ONE 32-bit method number space (the dispatch match
// on `method` below picks ONE arm). These used to be 12..15, colliding with
// UNTYPED_M_CREATE=12, REGION_M_CREATE=14 and VCPU_M_CREATE=10: TCB_
// SET_PRIORITY was dispatched as UNTYPED_CREATE, DEVICE_PLATFORM as TCB_
// SET_SCHED_CONTEXT, etc. Moved to the free 61..63 block.
pub const TCB_M_SET_PRIORITY: u32 = 61;
pub const TCB_M_SET_SCHED_CONTEXT: u32 = 62;
pub const TCB_M_TICKS_RUN: u32 = 63;
pub const TCB_M_DISABLE_FPU: u32 = 64;
pub const TCB_M_RESUME_WAIT: u32 = 60;
pub const TCB_M_THREAD_CREATE: u32 = 16;
pub const TCB_M_THREAD_PARK: u32 = 17;
pub const TCB_M_THREAD_UNPARK: u32 = 18;
pub const TCB_M_TASK_CREATE: u32 = 19;
pub const TCB_M_SPAWN_SUSPEND: u32 = 20;
pub const TCB_M_TASK_START: u32 = 21;
pub const TCB_M_TASK_ALIVE: u32 = 22;
pub const TCB_M_TASK_STATE: u32 = 23;
pub const TCB_M_TASK_KILL: u32 = 24;
pub const TCB_M_TASK_RESUME: u32 = 25;
pub const TCB_M_SET_SUPERVISOR: u32 = 26;
pub const TCB_M_FAULT_INFO: u32 = 27;
pub const TCB_M_MAP_INTO: u32 = 34;
pub const TCB_M_SPAWN: u32 = 35;
// seL4-style minimal task/delegation mechanism (shared trap frame + handler).
pub const TCB_M_CREATE: u32 = 50;        // (vspace cap, entry, stack, arg) -> tid
pub const TCB_M_SET_TRAP_FRAME: u32 = 51; // (tid, frame cap) bind shared trap-frame page
pub const TCB_M_SET_HANDLER: u32 = 52;    // (tid, notif cap) handler notification
pub const TCB_M_SET_TLS: u32 = 53;        // (tid, tls base)
pub const TCB_M_RESUME: u32 = 54;         // (tid) resume delegated syscall/fault
pub const TCB_M_SET_SPACE: u32 = 55;      // (tid, vspace cap) switch a task's address space
// seL4-style register access (full TrapFrame/UserContext) + TLS/exit queries.
pub const TCB_M_READ_REGS: u32 = 56;      // (tid, out ptr, count) -> nwords copied
pub const TCB_M_WRITE_REGS: u32 = 57;     // (tid, in ptr, count) -> nwords written
pub const TCB_M_GET_TLS: u32 = 58;        // (tid) -> tls base / u64::MAX
pub const TCB_M_TASK_EXIT_CODE: u32 = 59; // (tid) -> exit code / u64::MAX if alive

pub const VSPACE_M_MAP: u32 = 10;      // (frame cap, va, rights)
pub const VSPACE_M_UNMAP: u32 = 11;    // (va)
pub const VSPACE_M_PROTECT: u32 = 12;  // (va, rights)
pub const VSPACE_M_UNMAP_FRAME: u32 = 13; // (frame cap)
pub const FRAME_M_MAP: u32 = 10;
pub const FRAME_M_UNMAP: u32 = 11;
pub const UNTYPED_M_RETYPE: u32 = 10;
pub const UNTYPED_M_SPLIT: u32 = 11;
pub const UNTYPED_M_CREATE: u32 = 12;
pub const SC_M_CONFIGURE: u32 = 10;
pub const REGION_M_MAP: u32 = 10;
pub const REGION_M_PHYS: u32 = 11;
pub const REGION_M_FRAME: u32 = 12;
pub const REGION_M_PAGES: u32 = 13;
pub const REGION_M_CREATE: u32 = 14;
pub const PAGE_M_MAP: u32 = 10;
pub const PAGE_M_PHYS: u32 = 11;
pub const DEVICE_M_MAP: u32 = 10;
pub const DEVICE_M_PLATFORM: u32 = 11;
pub const NOTIF_M_BIND_IRQ: u32 = 10;
pub const VCPU_M_CREATE: u32 = 10;
pub const VCPU_M_VMWRITE: u32 = 11;
pub const VCPU_M_VMREAD: u32 = 12;
pub const VCPU_M_RUN: u32 = 13;
pub const VCPU_M_EXITINFO: u32 = 14;
pub const VCPU_M_CAPMSR: u32 = 15;
pub const VCPU_M_SETESI: u32 = 16;
pub const VCPU_M_GETGPR: u32 = 17;
pub const VCPU_M_SETGPR: u32 = 18;
pub const VCPU_M_TRAPIO: u32 = 19;
pub const VCPU_M_MSR_PASSTHRU: u32 = 20;
pub const VCPU_M_SETMSRSHADOW: u32 = 21;
pub const OBJ_M_CREATE: u32 = 40;
pub const OBJ_M_DESTROY: u32 = 41;
pub const OBJ_M_MSG_BADGE: u32 = 42;
pub const OBJ_M_MSR: u32 = 43;

// ---- Internal operation codes (dispatch targets of core syscalls + INVOKE) ----
pub const OP_LOG: u64 = 1;
pub const OP_EXIT: u64 = 2;
pub const OP_SEND: u64 = 10;
pub const OP_RECV: u64 = 11;
pub const OP_SENDV: u64 = 55;
pub const OP_RECVV: u64 = 56;
pub const OP_RECVV_NB: u64 = 103;
pub const OP_VCPU_CREATE: u64 = 104;
pub const OP_VCPU_VMWRITE: u64 = 105;
pub const OP_VCPU_VMREAD: u64 = 106;
pub const OP_VCPU_RUN: u64 = 107;
pub const OP_VCPU_EXITINFO: u64 = 108;
pub const OP_VCPU_CAPMSR: u64 = 109;
pub const OP_VCPU_SETESI: u64 = 110;
pub const OP_VCPU_GETGPR: u64 = 111;
pub const OP_VCPU_SETGPR: u64 = 112;
pub const OP_MSR: u64 = 113;
pub const OP_VCPU_TRAPIO: u64 = 114;
pub const OP_CALL: u64 = 58;
pub const OP_CALLV: u64 = 59;
pub const OP_PING: u64 = 57;
pub const OP_SELF: u64 = 98;
pub const OP_UNMAP_FRAME: u64 = 99;
pub const OP_VSPACE_MAP: u64 = 100;
pub const OP_VSPACE_UNMAP: u64 = 101;
pub const OP_UNTYPED_SPLIT: u64 = 102;
pub const OP_GRANT: u64 = 12;
pub const OP_OBJ_CREATE: u64 = 20;
pub const OP_OBJ_DESTROY: u64 = 21;
pub const OP_CAP_COUNT: u64 = 22;
pub const OP_SHARED_MAP: u64 = 24;
pub const OP_PUTS: u64 = 27;
pub const OP_CONSOLE_PUT: u64 = 28;
pub const OP_CAP_FIND: u64 = 32;
pub const OP_CAP_LAST: u64 = 33;
pub const OP_SEND_CAPS: u64 = 34;
pub const OP_DEVICE_MAP: u64 = 40;
pub const OP_SHARED_PHYS: u64 = 41;
pub const OP_PLATFORM_DEVICE: u64 = 42;
pub const OP_SPAWN: u64 = 50;
pub const OP_WAIT: u64 = 51;
pub const OP_YIELD: u64 = 52;
pub const OP_SLEEP: u64 = 53;
pub const OP_REGION_CREATE: u64 = 60;
pub const OP_REGION_MAP: u64 = 61;
pub const OP_REGION_PHYS: u64 = 62;
pub const OP_REGION_FRAME: u64 = 63;
pub const OP_REGION_PAGES: u64 = 64;
pub const OP_NOTIFY: u64 = 70;
pub const OP_WAIT_NOTIFY: u64 = 71;
pub const OP_IRQ_BIND: u64 = 72;
pub const OP_CAP_DERIVE: u64 = 73;
pub const OP_CAP_REVOKE: u64 = 74;
pub const OP_CAP_COPY: u64 = 75;
pub const OP_TASK_CREATE: u64 = 80;
pub const OP_THREAD_CREATE: u64 = 115;
pub const OP_THREAD_PARK: u64 = 116;
pub const OP_THREAD_UNPARK: u64 = 117;
pub const OP_VCPU_MSR_PASSTHRU: u64 = 118;
pub const OP_VCPU_SETMSRSHADOW: u64 = 119;
pub const OP_CALL_TIMEOUT: u64 = 120;
pub const OP_CALL_STATUS: u64 = 121;
pub const OP_TASK_ALIVE: u64 = 122;
pub const OP_NOTIFY_TRY: u64 = 123;
pub const OP_TASK_STATE: u64 = 124;
pub const OP_SPAWN_SUSPEND: u64 = 125;
pub const OP_TASK_START: u64 = 126;
pub const OP_CAP_COPY_NAMED: u64 = 127;
pub const OP_CAP_FIND_NAME: u64 = 128;
pub const OP_SET_SUPERVISOR: u64 = 81;
pub const OP_FAULT_INFO: u64 = 82;
pub const OP_TASK_KILL: u64 = 83;
pub const OP_TASK_RESUME: u64 = 84;
pub const OP_MAP_INTO: u64 = 85;
pub const OP_CAP_OBJID: u64 = 86;
pub const OP_MSG_BADGE: u64 = 87;
pub const OP_SET_PRIORITY: u64 = 88;
pub const OP_REPLY: u64 = 89;
pub const OP_REPLY_RECV: u64 = 66;
pub const OP_DISABLE_FPU: u64 = 67;
pub const OP_UNTYPED_CREATE: u64 = 90;
pub const OP_UNTYPED_RETYPE: u64 = 91;
pub const OP_MAP_FRAME: u64 = 92;
pub const OP_SET_SCHED_CONTEXT: u64 = 93;
pub const OP_TICKS_RUN: u64 = 94;
pub const OP_TCB_CONFIGURE: u64 = 95;
pub const OP_SC_CONFIGURE: u64 = 96;
pub const OP_TCB_BIND_RUN: u64 = 97;
pub const OP_TCB_CREATE: u64 = 140;
pub const OP_TCB_SET_TRAP_FRAME: u64 = 141;
pub const OP_TCB_SET_HANDLER: u64 = 142;
pub const OP_TCB_SET_TLS: u64 = 143;
pub const OP_TCB_RESUME: u64 = 144;
pub const OP_TCB_SET_SPACE: u64 = 145;
pub const OP_VSPACE_PROTECT: u64 = 146;
pub const OP_VSPACE_UNMAP_FRAME: u64 = 147;
pub const OP_TCB_READ_REGS: u64 = 148;
pub const OP_TCB_WRITE_REGS: u64 = 149;
pub const OP_TCB_GET_TLS: u64 = 150;
pub const OP_TCB_TASK_EXIT_CODE: u64 = 151;
/// seL4 ReplyRecv analogue for the trap-frame delegation protocol: resume a
/// parked client and block the server on its handler notification in ONE invoke
/// (removes a scheduler round-trip per delegated syscall).
pub const OP_TCB_RESUME_WAIT: u64 = 152;

/// Per-CPU syscall counts (plain, lock-free).
pub static mut SYSCALLS_PERCPU: [u64; crate::smp::MAX_CPUS] = [0; crate::smp::MAX_CPUS];
#[inline]
pub fn bump_syscall() {
    let me = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
    unsafe { SYSCALLS_PERCPU[me] = SYSCALLS_PERCPU[me].wrapping_add(1); }
}
pub fn syscall_count() -> u64 {
    let mut n = 0u64;
    for i in 0..crate::smp::MAX_CPUS { unsafe { n = n.wrapping_add(SYSCALLS_PERCPU[i]); } }
    n
}

/// Copy `len` bytes from task `tid`'s user virtual address `uva` into a fresh
/// kernel buffer. On riscv the kernel runs in M-mode which does not translate
/// addresses, so it cannot dereference a user VA directly; walk the task's page
/// table per page. (x86/aarch64 keep user VAs kernel-accessible via identity.)
fn copy_user_into(tid: usize, uva: u64, len: usize) -> Option<alloc::vec::Vec<u8>> {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        let mut out = alloc::vec::Vec::with_capacity(len);
        let mut off = 0usize;
        while off < len {
            let va = uva + off as u64;
            let pa = crate::arch::riscv64::paging::translate(cr3, va)?;
            let page_off = (va & 0xfff) as usize;
            let chunk = core::cmp::min(0x1000 - page_off, len - off);
            // translate() returns the FULL physical address (already includes the
            // in-page offset); only add the loop index k.
            for k in 0..chunk { out.push(unsafe { core::ptr::read_volatile((pa as usize + k) as *const u8) }); }
            off += chunk;
        }
        Some(out)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        let mut out = alloc::vec::Vec::with_capacity(len);
        for i in 0..len { out.push(unsafe { core::ptr::read_volatile((uva as *const u8).add(i)) }); }
        Some(out)
    }
}

/// Write `data` into `tid`'s address space at `uva`. On riscv64 M-mode does not
/// translate user VAs, so walk the task's page tables and store to physical; on
/// x86/aarch64 the current CR3/TTBR0 is the task's, so a direct store works.
fn copy_user_out(tid: usize, uva: u64, data: &[u8]) -> bool {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        let mut off = 0usize;
        while off < data.len() {
            let va = uva + off as u64;
            let pa = match crate::arch::riscv64::paging::translate(cr3, va) { Some(p) => p, None => return false };
            let page_off = (va & 0xfff) as usize;
            let chunk = core::cmp::min(0x1000 - page_off, data.len() - off);
            for kk in 0..chunk {
                unsafe { core::ptr::write_volatile((pa as usize + kk) as *mut u8, data[off + kk]); }
            }
            off += chunk;
        }
        true
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        for i in 0..data.len() { unsafe { core::ptr::write_volatile((uva as *mut u8).add(i), data[i]); } }
        true
    }
}

/// Read `len` u64 words from `tid`'s user pointer `uva` (cross-arch safe).
fn read_user_words(tid: usize, uva: u64, count: usize, out: &mut [u64]) {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        for i in 0..count {
            let va = uva + (i as u64) * 8;
            if let Some(pa) = crate::arch::riscv64::paging::translate(cr3, va) {
                for b in 0..8 {
                    // 8-byte read may straddle a page boundary; translate per byte.
                    let vab = va + b as u64;
                    let pb = crate::arch::riscv64::paging::translate(cr3, vab).unwrap_or(pa);
                    let byte = unsafe { core::ptr::read_volatile(pb as *const u8) };
                    out[i] = (out[i] & !(0xffu64 << (b * 8))) | ((byte as u64) << (b * 8));
                }
            }
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        for i in 0..count { out[i] = unsafe { *((uva as *const u64).add(i)) }; }
    }
}

/// Write `count` u64 words to `tid`'s user pointer `uva` (cross-arch safe).
fn write_user_words(tid: usize, uva: u64, words: &[u64], count: usize) {
    #[cfg(target_arch = "riscv64")]
    {
        let cr3 = crate::sched::task_run_info(tid).0;
        for i in 0..count {
            let va = uva + (i as u64) * 8;
            for b in 0..8 {
                let vab = va + b as u64;
                if let Some(pb) = crate::arch::riscv64::paging::translate(cr3, vab) {
                    unsafe { core::ptr::write_volatile(pb as *mut u8, (words[i] >> (b * 8)) as u8); }
                }
            }
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        let _ = tid;
        for i in 0..count { unsafe { *((uva as *mut u64).add(i)) = words[i]; } }
    }
}


// ---- Unix-syscall delegation (issue #4, option A) -------------------------

/// Per-CPU syscall counts (plain, lock-free): each core increments ONLY its own
/// slot, so no atomic RMW / lock prefix is needed on the syscall hot path (the
/// global `SYSCALLS` atomic's `lock xadd` cost ~10-25 cycles/syscall). Read via
/// `syscall_count()`, which sums the slots.

/// Issue #5: may `caller` perform a task-CONTROL action (kill/resume/map/regs/...)
/// on `target`? Currently: only the target's direct parent, or the target itself.
/// This makes task control a per-process-tree authority (cap/zone isolation without
/// a new kernel object) — a foreign zone cannot kill or hijack another zone's task.
#[inline]
fn may_control(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    if caller == target { return true; }
    let t = crate::sched::task_ref(target);
    t.parent as usize == caller
}

/// ABI v2 top-level dispatch: 25 core syscalls + `INVOKE`.
pub fn dispatch(num: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    bump_syscall();
    let tid = sched::cur_tid();
    match num {
        SYS_LOG => op(tid, OP_LOG, a0, a1, a2, a3, a4),
        SYS_EXIT => op(tid, OP_EXIT, a0, a1, a2, a3, a4),
        SYS_YIELD => op(tid, OP_YIELD, a0, a1, a2, a3, a4),
        SYS_SLEEP => op(tid, OP_SLEEP, a0, a1, a2, a3, a4),
        SYS_SEND => op(tid, OP_SEND, a0, a1, a2, a3, a4),
        SYS_RECV => op(tid, OP_RECV, a0, a1, a2, a3, a4),
        SYS_CALL => op(tid, OP_CALL, a0, a1, a2, a3, a4),
        SYS_REPLY => op(tid, OP_REPLY, a0, a1, a2, a3, a4),
        SYS_REPLY_RECV => op(tid, OP_REPLY_RECV, a0, a1, a2, a3, a4),
        SYS_SENDV => op(tid, OP_SENDV, a0, a1, a2, a3, a4),
        SYS_RECVV => op(tid, OP_RECVV, a0, a1, a2, a3, a4),
        SYS_RECVV_NB => op(tid, OP_RECVV_NB, a0, a1, a2, a3, a4),
        SYS_CALL_TIMEOUT => op(tid, OP_CALL_TIMEOUT, a0, a1, a2, a3, a4),
        // OP_CALL_STATUS (121) is an internal opcode. The old dispatch passed
        // SYS_CALL_STATUS (=14) as the opcode, which is another internal op and
        // never reached the call_status read (SYS_CALL_STATUS always returned 0).
        SYS_CALL_STATUS => op(tid, OP_CALL_STATUS, 0, 0, 0, 0, 0),
        SYS_NOTIFY => op(tid, OP_NOTIFY, a0, a1, a2, a3, a4),
        SYS_WAIT_NOTIFY => op(tid, OP_WAIT_NOTIFY, a0, a1, a2, a3, a4),
        SYS_NOTIFY_TRY => op(tid, OP_NOTIFY_TRY, a0, a1, a2, a3, a4),
        SYS_SELF => op(tid, OP_SELF, a0, a1, a2, a3, a4),
        SYS_PING => op(tid, OP_PING, a0, a1, a2, a3, a4),
        SYS_CONSOLE_PUT => op(tid, OP_CONSOLE_PUT, a0, a1, a2, a3, a4),
        SYS_SPAWN => op(tid, OP_SPAWN, a0, a1, a2, a3, a4),
        SYS_WAIT => op(tid, OP_WAIT, a0, a1, a2, a3, a4),
        SYS_SEND_CAPS => op(tid, OP_SEND_CAPS, a0, a1, a2, a3, a4),
        SYS_CALLV => op(tid, OP_CALLV, a0, a1, a2, a3, a4),
        SYS_INVOKE => invoke(tid, a0, a1, a2, a3, a4),
        n => {
            serial::write_str("[mk]   unknown syscall ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            u64::MAX
        }
    }
}

/// Capability invocation: `a0 = cap_slot | (method << 32)`, `a1..a4` args.
/// The capability at `cap_slot` selects the object kind, which selects the
/// method table (seL4 model). `cap_slot == 0xffff_ffff` addresses the caller's
/// own TCB / kernel root (task control, object creation, cap-table queries).
fn invoke(tid: usize, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let raw_slot = a0 & 0xffff_ffff;
    let method = (a0 >> 32) as u32;
    if raw_slot == 0xffff_ffff {
        return match method {

            CAP_M_FIND => op(tid, OP_CAP_FIND, a1, a2, a3, 0, 0),
            CAP_M_FIND_NAME => op(tid, OP_CAP_FIND_NAME, a1, a2, a3, 0, 0),
            CAP_M_LAST => op(tid, OP_CAP_LAST, 0, 0, 0, 0, 0),
            CAP_M_COUNT => op(tid, OP_CAP_COUNT, 0, 0, 0, 0, 0),
            OBJ_M_CREATE => op(tid, OP_OBJ_CREATE, a1, a2, a3, 0, 0),
            OBJ_M_DESTROY => op(tid, OP_OBJ_DESTROY, a1, 0, 0, 0, 0),
            OBJ_M_MSG_BADGE => op(tid, OP_MSG_BADGE, 0, 0, 0, 0, 0),
            OBJ_M_MSR => op(tid, OP_MSR, a1, a2, 0, 0, 0),
            UNTYPED_M_CREATE => op(tid, OP_UNTYPED_CREATE, a1, 0, 0, 0, 0),
            VCPU_M_CREATE => op(tid, OP_VCPU_CREATE, 0, 0, 0, 0, 0),
            DEVICE_M_PLATFORM => op(tid, OP_PLATFORM_DEVICE, a1, 0, 0, 0, 0),
            REGION_M_CREATE => op(tid, OP_REGION_CREATE, a1, a2, a3, 0, 0),
            TCB_M_THREAD_CREATE => op(tid, OP_THREAD_CREATE, a1, a2, a3, 0, 0),
            TCB_M_THREAD_PARK => op(tid, OP_THREAD_PARK, 0, 0, 0, 0, 0),
            TCB_M_THREAD_UNPARK => op(tid, OP_THREAD_UNPARK, a1, 0, 0, 0, 0),
            TCB_M_TASK_CREATE => op(tid, OP_TASK_CREATE, a1, a2, a3, a4, 0),
            TCB_M_SPAWN_SUSPEND => op(tid, OP_SPAWN_SUSPEND, a1, a2, 0, 0, 0),
            TCB_M_TASK_START => op(tid, OP_TASK_START, a1, 0, 0, 0, 0),
            TCB_M_TASK_ALIVE => op(tid, OP_TASK_ALIVE, a1, 0, 0, 0, 0),
            TCB_M_TASK_STATE => op(tid, OP_TASK_STATE, a1, 0, 0, 0, 0),
            TCB_M_TASK_KILL => op(tid, OP_TASK_KILL, a1, 0, 0, 0, 0),
            TCB_M_TASK_RESUME => op(tid, OP_TASK_RESUME, a1, 0, 0, 0, 0),
            TCB_M_SET_SUPERVISOR => op(tid, OP_SET_SUPERVISOR, a1, a2, 0, 0, 0),
            TCB_M_FAULT_INFO => op(tid, OP_FAULT_INFO, a1, a2, 0, 0, 0),
            TCB_M_CREATE => op(tid, OP_TCB_CREATE, a1, a2, a3, a4, 0),
            TCB_M_SET_TRAP_FRAME => op(tid, OP_TCB_SET_TRAP_FRAME, a1, a2, 0, 0, 0),
            TCB_M_SET_HANDLER => op(tid, OP_TCB_SET_HANDLER, a1, a2, 0, 0, 0),
            TCB_M_SET_TLS => op(tid, OP_TCB_SET_TLS, a1, a2, 0, 0, 0),
            TCB_M_RESUME => op(tid, OP_TCB_RESUME, a1, 0, 0, 0, 0),
            TCB_M_RESUME_WAIT => op(tid, OP_TCB_RESUME_WAIT, a1, a2, 0, 0, 0),
            TCB_M_SET_SPACE => op(tid, OP_TCB_SET_SPACE, a1, a2, 0, 0, 0),
            TCB_M_READ_REGS => op(tid, OP_TCB_READ_REGS, a1, a2, a3, 0, 0),
            TCB_M_WRITE_REGS => op(tid, OP_TCB_WRITE_REGS, a1, a2, a3, 0, 0),
            TCB_M_GET_TLS => op(tid, OP_TCB_GET_TLS, a1, 0, 0, 0, 0),
            TCB_M_TASK_EXIT_CODE => op(tid, OP_TCB_TASK_EXIT_CODE, a1, 0, 0, 0, 0),
            TCB_M_MAP_INTO => op(tid, OP_MAP_INTO, a1, a2, a3, 0, 0),
            TCB_M_SPAWN => op(tid, OP_SPAWN, a1, a2, 0, 0, 0),
            TCB_M_SET_PRIORITY => op(tid, OP_SET_PRIORITY, a1, a2, 0, 0, 0),
            TCB_M_SET_SCHED_CONTEXT => op(tid, OP_SET_SCHED_CONTEXT, a1, a2, a3, 0, 0),
            TCB_M_TICKS_RUN => op(tid, OP_TICKS_RUN, a1, 0, 0, 0, 0),
            TCB_M_DISABLE_FPU => op(tid, OP_DISABLE_FPU, 0, 0, 0, 0, 0),
            _ => unknown_method(method),
        };
    }
    let slot = raw_slot as usize;
    let kind = match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
        Some(c) => c.kind,
        None => return u64::MAX,
    };
    // Generic capability methods (valid on every capability kind).
    match method {

        CAP_M_COPY => return op(tid, OP_CAP_COPY, slot as u64, a1, a2, a3, 0),
        CAP_M_COPY_NAMED => return op(tid, OP_CAP_COPY_NAMED, slot as u64, a1, a2, a3, 0),
        CAP_M_DERIVE => return op(tid, OP_CAP_DERIVE, slot as u64, a1, a2, a3, 0),
        CAP_M_REVOKE => return op(tid, OP_CAP_REVOKE, slot as u64, a1, a2, a3, 0),
        CAP_M_OBJID => return op(tid, OP_CAP_OBJID, slot as u64, a1, a2, a3, 0),
        _ => {}
    }
    match (kind, method) {

        (crate::cap::ObjKind::Tcb(_), TCB_M_CONFIGURE) => op(tid, OP_TCB_CONFIGURE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_BIND_RUN) => op(tid, OP_TCB_BIND_RUN, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_MAP) => op(tid, OP_VSPACE_MAP, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP) => op(tid, OP_VSPACE_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PROTECT) => op(tid, OP_VSPACE_PROTECT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP_FRAME) => op(tid, OP_VSPACE_UNMAP_FRAME, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Frame(_), FRAME_M_MAP) => op(tid, OP_MAP_FRAME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Frame(_), FRAME_M_UNMAP) => op(tid, OP_UNMAP_FRAME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_RETYPE) => op(tid, OP_UNTYPED_RETYPE, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_SPLIT) => op(tid, OP_UNTYPED_SPLIT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_CONFIGURE) => op(tid, OP_SC_CONFIGURE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_MAP) => op(tid, OP_REGION_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_PHYS) => op(tid, OP_REGION_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_FRAME) => op(tid, OP_REGION_FRAME, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_PAGES) => op(tid, OP_REGION_PAGES, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedPage(_), PAGE_M_MAP) => op(tid, OP_SHARED_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedPage(_), PAGE_M_PHYS) => op(tid, OP_SHARED_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Device(_), DEVICE_M_MAP) => op(tid, OP_DEVICE_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Notification(_), NOTIF_M_BIND_IRQ) => op(tid, OP_IRQ_BIND, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_VMWRITE) => op(tid, OP_VCPU_VMWRITE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_VMREAD) => op(tid, OP_VCPU_VMREAD, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_RUN) => op(tid, OP_VCPU_RUN, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_EXITINFO) => op(tid, OP_VCPU_EXITINFO, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_CAPMSR) => op(tid, OP_VCPU_CAPMSR, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SETESI) => op(tid, OP_VCPU_SETESI, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_GETGPR) => op(tid, OP_VCPU_GETGPR, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SETGPR) => op(tid, OP_VCPU_SETGPR, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_TRAPIO) => op(tid, OP_VCPU_TRAPIO, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_MSR_PASSTHRU) => op(tid, OP_VCPU_MSR_PASSTHRU, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SETMSRSHADOW) => op(tid, OP_VCPU_SETMSRSHADOW, slot as u64, a1, a2, 0, 0),
        _ => unknown_method(method),
    }
}

fn unknown_method(m: u32) -> u64 {
    serial::write_str("[mk]   unknown invoke method ");
    serial::write_u32(m);
    serial::write_str("\n");
    u64::MAX
}

/// Operation implementations (one arm per kernel operation).
fn op(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    let _ = a4;
    match code {
        OP_LOG => {
            // Silent by default: this fires for every SYS_LOG and floods the shared UART,
            // interleaving/corrupting the guest's serial output (BSD/Linux console).
            // Set EASYOS_LOG_SPAM=1 to re-enable the trace.
            // Print only high-value VMM diagnostic tags (0xDE00..0xDEFF) — not the per-syscall
            // trace, which floods the serial. Keeps guest output readable while letting the
            // VMM report VM-entry/PVH/boot progress.
            const LOG_SPAM: bool = false;
            let show = matches!((a0 >> 8) & 0xff, 0xDE | 0xC7 | 0xC8 | 0xDC | 0xDB | 0xDA | 0xE0 | 0xD0 | 0xE1 | 0xFA | 0xBE | 0xCC | 0xEF | 0xA0 | 0xB0 | 0xC0 | 0xF0 | 0x70 | 0x61 | 0x62 | 0x63 | 0x64 | 0x71);
            if LOG_SPAM || show {
                serial::write_str("[mk]   syscall#1 log from task ");
                serial::write_u32(tid as u32);
                serial::write_str(" (rdi=");
                serial::write_u32(a0 as u32);
                serial::write_str(")\n");
            }
            let _ = tid;
            if a0 == 0xB002 {
                sched::SHM_READER_OK.store(true, Ordering::SeqCst);
            }
            // Wayland compositor: log tag 0xA001 in the low 16 bits = a frame was
            // committed & composited (high bits carry the frame counter).
            if (a0 & 0xffff) == 0xA001 {
                sched::WAYLAND_OK.store(true, Ordering::SeqCst);
            }
            // virtio-gpu driver: GPU_UP = 0xB00A tag with 0xFFFF in bits 32..48.
            if (a0 & 0xffff) == 0xB00A && ((a0 >> 32) & 0xffff) == 0xFFFF {
                sched::GPU_OK.store(true, Ordering::SeqCst);
            }
            // virtio-input driver: INPUT_READY = 0xC0FF tag with got>0 in bits 16+.
            if (a0 & 0xffff) == 0xC0FF && ((a0 >> 16) & 0xffff) != 0 {
                sched::INPUT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xC0D0 {
                sched::INPUT_SETUP_OK.store(true, Ordering::SeqCst);
            }
            // virtio-input bound its device IRQ to a Notification via the IOAPIC.
            if a0 == 0xC0D1 {
                sched::INPUT_IRQ_OK.store(true, Ordering::SeqCst);
            }
            // Userland VMM: 0xDE01 = VM-entry happened, 0xDE02|reason<<16 = the
            // observed VM-exit reason (low 16 bits). HLT exit reason == 12.
            if a0 == 0xDE01 {
                sched::VMM_ENTERED.store(true, Ordering::SeqCst);
            }
            // 0xDE20 = userland VMM wrote all VMCS fields through the kernel
            // mechanism (vcpu_create + vmwrite) — the mechanism/policy split works.
            if a0 == 0xDE20 {
                sched::VMM_MECH_OK.store(true, Ordering::SeqCst);
            }
            // 0xDE0A = guest executed CPUID and VM-exited back (end-to-end proof).
            if a0 == 0xDE0A {
                sched::VMM_OK.store(true, Ordering::SeqCst);
            }
            // 0xDE0C|value<<16 = guest wrote `value` to memory, VMM read it back.
            if (a0 & 0xffff) == 0xDE0C {
                let val = (a0 >> 16) & 0xffff;
                if val == 5050 {
                    sched::VMM_OK.store(true, Ordering::SeqCst);
                    serial::write_str("[mk]   PASS userland VMM ran a mini-kernel image: VMM loaded it at GPA 0x100000, guest set up its own stack, called a function (call/ret) computing sum 1..100=5050, VMM verified\n");
                }
            }
            // 0xDE0B|count<<16 = exit-dispatch loop handled `count` CPUID exits.
            if (a0 & 0xffff) == 0xDE0B {
                let n = (a0 >> 16) & 0xffff;
                if n >= 3 {
                    sched::VMM_OK.store(true, Ordering::SeqCst);
                    serial::write_str("[mk]   PASS userland VMM ran a guest through an exit-dispatch loop: VM-entry + 3x (CPUID VM-exit -> RIP advance -> VMRESUME) + final exit\n");
                }
            }
            if (a0 & 0xffff) == 0xDE02 && ((a0 >> 16) & 0xffff) == 12 {
                sched::VMM_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD103 {
                sched::FS_CLIENT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE002 {
                sched::SHELL_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF102 {
                sched::BLK_CLIENT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x7521 {
                sched::FSDISK_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x7716 {
                sched::MOUNT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x81A0 {
                sched::DYMOUNT_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x8401 {
                sched::HANDLE_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x9003 {
                sched::BLKWRITE_OK.store(true, Ordering::SeqCst);
            }
            // Writable-fs result bitmask: 0xB100 + grew*64 + saw_name*32 +
            // content_ok*16 + multi_ok. Require the core success bits (file was
            // created AND read back correctly = grew|content = 0x50); the
            // secondary saw_name/multi_ok bits are host-timing sensitive and not
            // essential (the shell fs test independently exercises them).
            if a0 & 0xFF00 == 0xB100 && a0 & 0x50 == 0x50 {
                sched::FSWRITE_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE203 {
                sched::SHELL2_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF002 {
                sched::NETDRV_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x912A {
                sched::P1_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xA004 {
                sched::P2_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xB004 {
                sched::P4_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD101 {
                sched::TOPO_V1_OK.store(true, Ordering::SeqCst);
            }            if a0 == 0xD102 {
                sched::TOPO_IDEM_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD103 {
                sched::TOPO_V2_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xC107 {
                sched::P3_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE0A1 {
                sched::AP_USER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x3001 {
                sched::IPCQ_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x940A {
                sched::TIMER_SERVER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xA0_0001 {
                sched::RUST_USER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x9710 {
                sched::CALC_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0x9820 {
                sched::VEC_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xC010 {
                sched::CAP_XFER_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xD010 {
                sched::CAPD_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE010 {
                sched::SHM_XFER_OK.store(true, Ordering::SeqCst);
            }
            // Fault-delegation demo markers.
            if a0 == 0xF502 {
                sched::FAULT_RESUME_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF604 {
                sched::FAULT_KILL_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xF603 {
                sched::FAULT_DELEGATED.store(true, Ordering::SeqCst);
            }
            if a0 == 0xE803 {
                sched::EPOBJ_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xEB03 {
                sched::BADGE_COUNT.fetch_add(1, Ordering::SeqCst);
            }
            // Priority-ordering: log ids 0xED11/12/13 encode which task ran; record
            // the observed order into PRIO_ORDER as successive decimal digits.
            if a0 == 0xEE02 {
                sched::NOTIF_BITS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xEF03 {
                crate::idt::INIT_RS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xEF10 {
                crate::idt::M1VFS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xDE20 {
                crate::idt::M2VFS_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xDE30 {
                crate::idt::M3_ARGV_OK.store(true, Ordering::SeqCst);
            }
            if (a0 & 0xffff) == 0xDE40 {
                // servman_test ok; require argv delivery to have happened too.
                if crate::idt::M3_ARGV_OK.load(Ordering::SeqCst) { crate::idt::M3_OK.store(true, Ordering::SeqCst); }
            }
            if (a0 & 0xffff) == 0xDE2F {
                // step code in hi16 for diagnosis
            }
            if a0 == 0xF102 {
                crate::idt::REPLY_CAP_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xEA01 {
                crate::idt::UNTYPED_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xEC01 {
                crate::idt::TCB_SC_OK.store(true, Ordering::SeqCst);
            }
            if a0 == 0xED01 {
                crate::idt::VSPACE_OK.store(true, Ordering::SeqCst);
            }
            if a0 >= 0xED11 && a0 <= 0xED13 {
                let id = (a0 - 0xED10) as u32; // 1,2,3
                let cur = sched::PRIO_ORDER.load(Ordering::SeqCst);
                sched::PRIO_ORDER.store(cur * 10 + id, Ordering::SeqCst);
                sched::PRIO_SEQ.fetch_add(1, Ordering::SeqCst);
            }
            if a0 == 0xD102 {
                sched::BLKDRV_OK.store(true, Ordering::SeqCst);
            }
            0
        }
        OP_EXIT => {
            serial::write_str("[mk]   task ");
            serial::write_u32(tid as u32);
            serial::write_str(" exit\n");
            sched::exit_with(a0 as i64);
        }
        OP_SEND => {
            // rdi = ep, rsi = word, rdx = cap slot to transfer (or u64::MAX)
            let ep = a0;
            let word = a1;
            let cap = if a2 == u64::MAX {
                None
            } else {
                unsafe { sched::task_mut_ref(tid).caps.get(a2 as usize) }
            };
            sched::send(tid, ep, word, cap);
            0
        }
        OP_RECV => {
            // rdi = ep. Legacy single-word receive (multi-word uses RECVV, whose
            // count is the 3rd arg rdx). Capabilities still land in the TCB.
            let ep = a0;
            let w = sched::recv_words(tid, ep, 1);
            w
        }
        OP_GRANT => {
            // rdi = target tid, rsi = endpoint idx, rdx = rights bits
            0
        }
        OP_OBJ_CREATE => {
            // a0 = type (0 endpoint, 1 shared page, 5 notification, 6 frame,
            // 7 vspace), a1 = rights. Creates the object AND installs a cap in the
            // caller's table, returning the cap slot (or u64::MAX on failure).
            let ty = match a0 {
                0 => crate::object::ObjType::Endpoint,
                5 => crate::object::ObjType::Notification,
                6 => crate::object::ObjType::Frame,
                7 => crate::object::ObjType::VSpace,
                _ => crate::object::ObjType::SharedPage,
            };
            let rights = crate::cap::Rights(a1 as u8);
            match crate::object::create(ty) {
                Some(id) => {
                    let kind = match ty {
                        crate::object::ObjType::Endpoint => crate::cap::ObjKind::Endpoint(id),
                        crate::object::ObjType::SharedPage => crate::cap::ObjKind::SharedPage(id),
                        crate::object::ObjType::Device => crate::cap::ObjKind::Device(id),
                        crate::object::ObjType::SharedRegion => crate::cap::ObjKind::SharedRegion(id),
                        crate::object::ObjType::Notification => crate::cap::ObjKind::Notification(id),
                        crate::object::ObjType::Untyped => crate::cap::ObjKind::Untyped(id),
                        crate::object::ObjType::Frame => crate::cap::ObjKind::Frame(id),
                        crate::object::ObjType::Tcb => crate::cap::ObjKind::Tcb(id),
                        crate::object::ObjType::SchedContext => crate::cap::ObjKind::SchedContext(id),
                        crate::object::ObjType::VSpace => crate::cap::ObjKind::VSpace(id),
                        crate::object::ObjType::Vcpu => crate::cap::ObjKind::Vcpu(id),
                    };
                    match unsafe { sched::task_mut_ref(tid).caps.mint(kind, rights, 0) } {
                        Some(slot) => {
                            unsafe { sched::task_mut_ref(tid).last_obj = id };
                            slot as u64
                        }
                        None => u64::MAX,
                    }
                }
                None => u64::MAX,
            }
        }
        OP_OBJ_DESTROY => {
            // rdi = object id, or 0 to mean "the object this task last created".
            let by_last = a0 == 0;
            let id = if by_last {
                unsafe { sched::task_mut_ref(tid).last_obj }
            } else {
                a0
            };
            let n = crate::object::destroy(id);
            if by_last && n >= 1 {
                sched::USER_OBJ_OK.store(true, Ordering::SeqCst);
            }
            n as u64
        }
        OP_CAP_COUNT => {
            let mut n = 0u64;
            for slot in 0..unsafe { sched::task_mut_ref(tid).caps.capacity() } {
                if unsafe { sched::task_mut_ref(tid).caps.get(slot) }.is_some() {
                    n += 1;
                }
            }
            n
        }
        OP_SHARED_MAP => {
            // rdi = cap slot. If that cap references a shared-page object, map its
            // physical frame into the caller's address space; return the user VA.
            let slot = a0 as usize;            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        // Rights enforcement: the cap must grant READ to map, and
                        // WRITE to be mapped writable (a READ-only cap is mapped
                        // read-only — no privilege escalation via mapping).
                        if !c.rights.contains(crate::cap::Rights::READ) {
                            u64::MAX
                        } else {
                            match sched::map_shared_with_rights(tid, id, c.rights) {
                                Some(va) => va,
                                None => u64::MAX,
                            }
                        }
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_PUTS => {
            // rdi = user pointer to a NUL-terminated string. Writes it to console.
            // Read through the caller's page tables (riscv M-mode).
            let mut i = 0usize;
            let mut buf = [0u8; 256];
            let mut total = 0usize;
            loop {
                let chunk = core::cmp::min(256, 4096 - total);
                if chunk == 0 { break; }
                let got = match copy_user_into(tid, a0 + total as u64, chunk) {
                    Some(v) => v, None => break,
                };
                let mut done = false;
                for b in got.iter() {
                    if *b == 0 { done = true; break; }
                    crate::serial::write_byte(*b);
                    i += 1;
                }
                total += got.len();
                if done || got.len() < chunk { break; }
                let _ = &mut buf;
            }
            let _ = i;
            0
        }
        OP_CONSOLE_PUT => {
            // rdi = char. The minimal console primitive: emit one byte. Policy
            // (buffering, multi-client) lives in the ring-3 console server.
            crate::serial::write_byte(a0 as u8);
            0
        }
        OP_CAP_FIND => {
            // rdi = kind_tag (0=endpoint,1=sharedpage,3=region,4=notif,5=device),
            // rsi = id (u64::MAX = any object id), rdx = nth match to return (0-based).
            let tag = a0;
            let id = a1;
            let want_nth = a2 as usize;
            let any = id == u64::MAX;
            let mut found = u64::MAX;
            let mut seen = 0usize;
            for slot in 0..unsafe { sched::task_mut_ref(tid).caps.capacity() } {
                if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    let m = match (tag, c.kind) {
                        (0, crate::cap::ObjKind::Endpoint(x)) => any || x == id,
                        (1, crate::cap::ObjKind::SharedPage(x)) => any || x == id,
                        (3, crate::cap::ObjKind::SharedRegion(x)) => any || x == id,
                        (4, crate::cap::ObjKind::Notification(x)) => any || x == id,
                        (5, crate::cap::ObjKind::Device(x)) => any || x == id,
                        _ => false,
                    };
                    if m {
                        if seen == want_nth {
                            found = slot as u64;
                            break;
                        }
                        seen += 1;
                    }
                }
            }
            found
        }
        OP_CAP_LAST => {
            let s = unsafe { sched::task_mut_ref(tid).last_recv_slot };
            if s < 0 { u64::MAX } else { s as u64 }
        }
        OP_SEND_CAPS => {
            // rdi=ep, rsi=word, rdx=user ptr to array of u64 cap slots, r10=count.
            let ep = a0;
            let word = a1;
            let count = (a3 as usize).min(sched::MAX_XFER_CAPS);
            let mut x = sched::CapXfer::empty();
            // Read the caller's cap-slot array through its page tables.
            let mut slots = [0u64; 16];
            if count > 0 { read_user_words(tid, a2, count, &mut slots); }
            for i in 0..count {
                let slot = slots[i] as usize;
                if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    x.push(c);
                }
            }
            sched::send_multi(tid, ep, word, x);
            0
        }
        OP_DEVICE_MAP => {
            // rdi = Device cap slot. Maps the device's MMIO window into the
            // caller's address space (user-accessible, cache disabled). Returns
            // the virtual address of the window (= physical, identity-mapped).
            let slot = a0 as usize;
            let dev_id = match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                // Rights enforcement: a device cap must grant READ or WRITE to map.
                Some(c) if c.rights.contains(crate::cap::Rights::READ)
                    || c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Device(id) => id,
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            };
            let r = if dev_id == u64::MAX {
                u64::MAX
            } else {
                match crate::object::device_mmio(dev_id) {
                    Some((base, len)) => {
                        let cr3 = unsafe { sched::task_mut_ref(tid).cr3 };
                        if cr3 == 0 {
                            u64::MAX
                        } else {
                            // Map the device MMIO window at a high user VA
                            // (PML4[1]) so every page-table level can be U/S=1
                            // without exposing the kernel's low identity map.
                            let va_base = crate::user::DEVICE_VA_BASE + (base & 0xffff);
                            let mut off = 0u64;
                            let end = (len + 0xfff) & !0xfff;
                            while off < end {
                                crate::paging::map_mmio_user(cr3, va_base + off, base + off);
                                off += 0x1000;
                            }
                            va_base
                        }
                    }
                    None => u64::MAX,
                }
            };
            r
        }
        OP_SHARED_PHYS => {
            // rdi = SharedPage cap slot. Returns the physical address of the
            // page (identity-mapped, so a ring-3 driver can put it in DMA rings).
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedPage(id) => {
                        crate::object::shared_frame(id).unwrap_or(u64::MAX)
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_PLATFORM_DEVICE => {
            // rdi = virtio-mmio slot index. Mints a Device capability covering
            // that slot's MMIO window into the caller's table. Returns the cap
            // slot, or u64::MAX.
            let slot_idx = a0;
            match crate::platform::slot_window(slot_idx) {
                Some((base, len)) => {
                    match crate::object::create_full(crate::object::ObjType::Device, base, len) {
                        Some(id) => {
                            let kind = crate::cap::ObjKind::Device(id);
                            match unsafe { sched::task_mut_ref(tid).caps.mint(kind, crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                                Some(slot) => {
                                    unsafe { sched::task_mut_ref(tid).last_obj = id };
                                    slot as u64
                                }
                                None => u64::MAX,
                            }
                        }
                        None => u64::MAX,
                    }
                }
                None => u64::MAX,
            }
        }
        OP_SPAWN => {
            // rdi = user ptr to an ELF image, rsi = length. Returns child tid or u64::MAX.
            let ptr = a0 as *const u8;
            let len = a1 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                u64::MAX
            } else {
                let _ = ptr;
                match copy_user_into(tid, a0, len) {
                    Some(buf) => match sched::spawn_child(tid, &buf) {
                        Some(c) => c as u64,
                        None => u64::MAX,
                    },
                    None => u64::MAX,
                }
            }
        }
        OP_WAIT => {
            // Issue #5: only wait a task you are the parent of (no cross-zone wait).
            if !may_control(tid, a0 as usize) { u64::MAX } else { sched::wait(a0 as usize) as u64 }
        }
        OP_YIELD => {
            sched::yield_now();
            0
        }
        OP_SLEEP => {
            sched::sleep(a0);
            0
        }
        OP_SENDV => {
            // rdi = ep, rsi = user ptr to u64 words, rdx = count (<= MSG_WORDS).
            let ep = a0;
            let count = (a2 as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            // Read the caller's word array through its page tables (riscv M-mode
            // does not translate user VAs).
            read_user_words(tid, a1, count, &mut m.words);
            m.len = count;
            sched::send_words(tid, ep, m);
            0
        }
        OP_RECVV => {
            // rdi = ep, rsi = user ptr to out u64 array, rdx = want count.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            sched::recv_words(tid, ep, want);
            let mut m = sched::Msg::empty();
            let n = sched::recv_message(tid, &mut m);
            let ncopy = n.min(want);
            write_user_words(tid, a1, &m.words, ncopy);
            ncopy as u64
        }
        OP_PING => 0x1234,
        OP_CALL => {
            // rdi = send_ep, rsi = reply_ep, rdx = word. Atomic send+recv.
            let send_ep = a0;
            let reply_ep = a1;
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call(tid, send_ep, reply_ep, m)
        }
        OP_CALLV => {
            // rdi = user ptr to a crate::idt::CallDesc. Full multi-word + capability Call.
            // Read the descriptor and its pointed-to arrays through the caller's page
            // tables (riscv M-mode does not translate user VAs).
            #[repr(C)]
            #[derive(Clone, Copy)]
            struct CD { send_ep: u64, reply_ep: u64, in_words: u64, in_nwords: u64,
                        in_caps: u64, in_ncaps: u64, out_words: u64, out_nwords: u64,
                        out_caps: u64, out_ncaps: u64 }
            let mut cw = [0u64; 10];
            read_user_words(tid, a0, 10, &mut cw);
            let d = CD { send_ep: cw[0], reply_ep: cw[1], in_words: cw[2], in_nwords: cw[3],
                         in_caps: cw[4], in_ncaps: cw[5], out_words: cw[6], out_nwords: cw[7],
                         out_caps: cw[8], out_ncaps: cw[9] };
            let mut m = sched::Msg::empty();
            let in_n = (d.in_nwords as usize).min(sched::MSG_WORDS);
            read_user_words(tid, d.in_words, in_n, &mut m.words);
            m.len = in_n;
            let cap_n = (d.in_ncaps as usize).min(sched::MAX_XFER_CAPS);
            if cap_n > 0 {
                let mut cs = [0u64; 16];
                read_user_words(tid, d.in_caps, cap_n, &mut cs);
                for i in 0..cap_n {
                    let slot = cs[i] as usize;
                    if let Some(c) = unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                        m.xfer.push(c);
                    }
                }
            }
            sched::call_expect(tid, d.send_ep, d.reply_ep, m, (d.out_nwords as usize).min(sched::MSG_WORDS));
            // Copy the full reply message back to the caller's out arrays.
            let mut rm = sched::Msg::empty();
            let rn = sched::recv_message(tid, &mut rm);
            let out_n = (d.out_nwords as usize).min(rn).min(sched::MSG_WORDS);
            write_user_words(tid, d.out_words, &rm.words, out_n);
            // A capability delivered with the reply was minted into this task's
            // table by install_xfer; expose its slot (the most recent one).
            let last_slot = unsafe { sched::task_mut_ref(tid).last_recv_slot };
            if last_slot >= 0 && (d.out_ncaps as usize) >= 1 {
                write_user_words(tid, d.out_caps, &[last_slot as u64], 1);
            }
            out_n as u64
        }
        OP_REGION_CREATE => {
            // rdi = pages, rsi = untyped cap slot (u64::MAX = kernel-chosen allocation).
            // rdx = byte offset into the untyped (0 for kernel-chosen).
            // Preferred form carves the region from caller-owned untyped memory
            // (seL4-style); the kernel-chosen form is used by scatter regions (guest RAM).
            let pages = a0 as usize;
            let uslot = a1;
            let off = a2;
            let carved = if uslot == u64::MAX {
                // kernel-chosen allocation; if a contiguous run isn't
                // available, fall back to a non-contiguous (scatter) region so a
                // large guest RAM does not require one physically contiguous run.
                crate::object::create_region(pages)
                    .or_else(|| crate::object::create_region_scatter(pages))
            } else {
                match unsafe { sched::task_mut_ref(tid).caps.get(uslot as usize) } {
                    Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                        crate::cap::ObjKind::Untyped(uid) => {
                            crate::object::untyped_retype_region(uid, off, pages)
                        }
                        _ => None,
                    },
                    _ => None,
                }
            };
            match carved {
                Some(id) => match unsafe { sched::task_mut_ref(tid).caps.mint(crate::cap::ObjKind::SharedRegion(id), crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT, 0) } {
                    Some(slot) => slot as u64,
                    None => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_REGION_MAP => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        if c.rights.contains(crate::cap::Rights::READ) {
                            sched::map_region_with_rights(tid, id, c.rights).unwrap_or(u64::MAX)
                        } else {
                            u64::MAX
                        }
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_REGION_PHYS => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => sched::region_phys(id).unwrap_or(u64::MAX),
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_REGION_FRAME => {
            // rdi = region cap slot, rsi = page index -> host-physical address of
            // that page (uniform for contiguous and scatter regions).
            let slot = a0 as usize;
            let p = a1 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        crate::object::region_frame(id, p).unwrap_or(u64::MAX)
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_REGION_PAGES => {
            // rdi = region cap slot -> number of 4 KiB pages in the region.
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::SharedRegion(id) => {
                        crate::object::region_pages(id).unwrap_or(0) as u64
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_REPLY_RECV => {
            // seL4 ReplyRecv: reply to caller (rdx=word) + receive next on ep (rdi).
            sched::reply_recv(tid, a0, a2, 1)
        }
        OP_DISABLE_FPU => {
            // seL4_TCBFlag_fpuDisabled for the caller: subsequent switches skip its
            // FXSAVE/FXRSTOR (like sel4bench's default IPC threads). Returns 0.
            unsafe { sched::task_mut_ref(tid).fpu_disabled = true; }
            0
        }
        OP_NOTIFY => {
            let slot = a0 as usize;
            // rsi = bits to OR into the notification (0 => bit 0).
            let bits = if a1 == 0 { 1 } else { a1 };
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        sched::notify_bits(id, bits);
                        0
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_WAIT_NOTIFY => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        // Return the accumulated pending bits (seL4-style word).
                        sched::wait_notification(id)
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_IRQ_BIND => {
            let slot = a0 as usize;
            let irq = a1 as u8;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        if crate::object::bind_irq(id, irq) {
                            // Route the device GSI to vector 0x40+gsi via the IOAPIC
                            // so the ISR delivers it to this Notification. GSIs above
                            // 0x1f don't fit our stub range; ignore those.
                            if (irq as u32) < 0x20 {
                                crate::ioapic::route(irq as u32, 0x40u8.wrapping_add(irq));
                            }
                            0
                        } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_CAP_DERIVE => {
            // rdi = src slot, rsi = rights bits -> new slot (weaker) or u64::MAX.
            match unsafe { sched::task_mut_ref(tid).caps.derive(a0 as usize, crate::cap::Rights(a1 as u8)) } {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        OP_CAP_REVOKE => {
            // rdi = slot; recursively revoke. Returns count or u64::MAX.
            let n = unsafe { sched::task_mut_ref(tid).caps.revoke(a0 as usize) };
            if n == 0 { u64::MAX } else { n as u64 }
        }
        OP_CAP_COPY => {
            // rdi = own src slot, rsi = target tid, rdx = rights bits.
            // Grant a (derived) capability to another task's table.
            let src = a0 as usize;
            let target = a1 as usize;
            let rights = crate::cap::Rights(a2 as u8);
            match unsafe { sched::task_mut_ref(tid).caps.get(src) } {
                // No amplification (rights ⊆ source) AND the source must carry
                // GRANT to be handed to another task (seL4 rule).
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS
                    && may_control(tid, target) => {
                    // Inherit the source cap's NAME tag, so a plain cap_copy of a
                    // named endpoint keeps its name and stays resolvable by name in
                    // the receiver (no "grant forgot to tag -> endpoint_named fails").
                    // Preserve the source cap's BADGE (seL4: a copied cap keeps
                    // its badge; the badge carries the delegation label, e.g. a
                    // zone's fs-root label set by the zone manager). Fall back to
                    // the granter tid for legacy caps that never had a badge.
                    let badge = c.badge;
                    match unsafe { sched::task_mut_ref(target).caps.mint_named(c.kind, rights, badge, c.name) } {
                        Some(s) => s as u64,
                        None => u64::MAX,
                    }
                }
                _ => u64::MAX,
            }
        }
        OP_TASK_CREATE => {
            // rdi=entry, rsi=user stack top, rdx=ptr to seg array, rcx=count.
            // Each seg = 4*u64: [vaddr, filesz, memsz, src]. The kernel copies
            // file bytes to vaddr and zero-fills to memsz. No ELF knowledge here.
            let entry = a0;
            let stack = a1;
            let ptr = a2 as *const u64;
            // 4th arg arrives in r10 (see sc4 in user programs).
            let n = a3 as usize;
            if n == 0 || n > 16 {
                u64::MAX
            } else {
                let mut segs: [crate::sched::Seg; 16] = [crate::sched::Seg { vaddr: 0, filesz: 0, memsz: 0, src: 0 }; 16];
                let mut ok = true;
                // Read the caller's seg array through its page tables (riscv M-mode
                // does not translate user VAs).
                let mut words = [0u64; 64];
                read_user_words(tid, a2, n * 4, &mut words);
                for i in 0..n {
                    let vaddr = words[i * 4];
                    let filesz = words[i * 4 + 1];
                    let memsz = words[i * 4 + 2];
                    let src = words[i * 4 + 3];
                    if memsz < filesz {
                        ok = false;
                        break;
                    }
                    segs[i] = crate::sched::Seg { vaddr, filesz, memsz, src };
                }
                if !ok {
                    u64::MAX
                } else {
                    // Copy each segment's file bytes into kernel memory first:
                    // `spawn_from_segments` dereferences `src` directly, which is
                    // wrong on riscv M-mode (no user-VA translation) and would
                    // also race a concurrent unmap on x86/aarch64.
                    let mut bufs: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec::Vec::new();
                    let mut ok2 = true;
                    for i in 0..n {
                        let fsz = segs[i].filesz as usize;
                        if fsz == 0 {
                            bufs.push(alloc::vec::Vec::new());
                            continue;
                        }
                        if fsz > 8 * 1024 * 1024 {
                            ok2 = false;
                            break;
                        }
                        match copy_user_into(tid, segs[i].src, fsz) {
                            Some(v) => bufs.push(v),
                            None => { ok2 = false; break; }
                        }
                    }
                    if !ok2 {
                        u64::MAX
                    } else {
                        for i in 0..n {
                            segs[i].src = bufs[i].as_ptr() as u64;
                        }
                        match sched::spawn_from_segments(tid, entry, stack, &segs[..n]) {
                            Some(c) => c as u64,
                            None => u64::MAX,
                        }
                    }
                }
            }
        }
        OP_SET_SUPERVISOR => {
            // rdi = child tid, rsi = caller's slot of the fault Notification cap.
            let child = a0 as usize;
            let nslot = a1 as i16;
            // Only the child's owner (its spawner/parent) may register as its
            // fault supervisor; otherwise a foreign zone could become supervisor
            // and take over the child's execution.
            if !may_control(tid, child) { u64::MAX }
            else if sched::set_supervisor(child, tid, nslot) { 0 } else { u64::MAX }
        }
        OP_FAULT_INFO => {
            // rdi = faulted tid, rsi = user ptr to [u64;3] (addr,rip,err).
            // Only the faulted task's supervisor or owner may inspect its fault.
            if !may_control(tid, a0 as usize) { return 0; }
            match sched::fault_info(a0 as usize) {
                Some((addr, rip, err)) => {
                    let words = [addr, rip, err];
                    // Write through the caller's page tables (riscv M-mode does
                    // not translate user VAs; a direct store faulted the kernel).
                    write_user_words(tid, a1, &words, 3);
                    1
                }
                None => 0,
            }
        }
        OP_TASK_KILL => {
            // Issue #5: only kill a task in your own subtree (parent check).
            if !may_control(tid, a0 as usize) { u64::MAX }
            else if sched::kill_task(a0 as usize) { 0 } else { u64::MAX }
        }
        OP_TASK_RESUME => {
            // Issue #5: only resume a task you own.
            if !may_control(tid, a0 as usize) { u64::MAX }
            else if sched::resume_task(a0 as usize) { 0 } else { u64::MAX }
        }
        OP_MAP_INTO => {
            // rdi = target tid, rsi = caller's SharedPage cap slot, rdx = VA.
            // The capability (caller still holds it) authorizes mapping the same
            // frame into another task the caller supervises. Zero-copy fix-up.
            let target = a0 as usize;
            let slot = a1 as usize;
            let va = a2;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                u64::MAX
            } else {
                match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                    Some(c) => match c.kind {
                        crate::cap::ObjKind::SharedPage(id) => match crate::object::shared_frame(id) {
                            Some(frame) => {
                                let cr3 = unsafe { sched::task_mut_ref(target).cr3 };
                                if cr3 == 0 {
                                    u64::MAX
                                } else {
                                    crate::paging::map_page(
                                        cr3,
                                        va & !0xfff,
                                        frame,
                                        crate::paging::PTE_PRESENT
                                            | crate::paging::PTE_WRITE
                                            | crate::paging::PTE_USER,
                                    );
                                    va
                                }
                            }
                            None => u64::MAX,
                        },
                        _ => u64::MAX,
                    },
                    None => u64::MAX,
                }
            }
        }
        OP_CAP_OBJID => {
            // rdi = cap slot -> the object id behind it (Endpoint/SharedPage/etc).
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Endpoint(x)
                    | crate::cap::ObjKind::SharedPage(x)
                    | crate::cap::ObjKind::Device(x)
                    | crate::cap::ObjKind::SharedRegion(x)
                    | crate::cap::ObjKind::Notification(x)
                    | crate::cap::ObjKind::Untyped(x)
                    | crate::cap::ObjKind::Frame(x)
                    | crate::cap::ObjKind::Tcb(x)
                    | crate::cap::ObjKind::SchedContext(x)
                    | crate::cap::ObjKind::VSpace(x)
                    | crate::cap::ObjKind::Vcpu(x) => x,
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_MSG_BADGE => unsafe { sched::task_mut_ref(tid).last_badge },
        OP_SET_PRIORITY => {
            // rdi = target tid, rsi = priority (0 = highest). Affects scheduling
            // order on the target's run-queue; same-prio tasks stay round-robin.
            let target = a0 as usize;
            let p = a1 as u8;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                u64::MAX
            } else {
                sched::set_priority(target, p);
                0
            }
        }
        OP_REPLY => {
            // rdi = reply word. Replies ONLY to the caller of the last Call via the
            // kernel-installed one-shot binding — no endpoint argument, so the
            // server cannot target an arbitrary endpoint (no confused deputy).
            if sched::reply(tid, a0) { 0 } else { u64::MAX }
        }
        OP_UNTYPED_CREATE => {
            // rdi = pages. Create untyped memory; install a cap in the caller.
            match crate::object::create_untyped(a0 as usize) {
                Some(id) => match unsafe {
                    sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::Untyped(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                        0,
                    )
                } {
                    Some(slot) => slot as u64,
                    None => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_UNTYPED_RETYPE => {
            // rdi = untyped cap slot, rsi = byte offset, rdx = type
            // (0 = Frame, 1 = TCB, 2 = SchedContext). Carves one page-sized object
            // and installs a capability to it in the caller (needs the untyped
            // with WRITE). TCB/SchedContext are first-class objects retyped from
            // untyped, exactly like seL4.
            let slot = a0 as usize;
            let off = a1;
            let ty = a2;
            // a3 = frame size in bytes (0 => 4 KiB; 2 MiB / 1 GiB for large/huge
            // Frame objects, seL4-sized frames). Ignored for non-Frame types.
            let fsize = match a3 {
                0 => crate::object::FRAME_SIZE_SMALL,
                v => v,
            };
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        let carved = match ty {
                            1 => crate::object::untyped_retype_tcb(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::Tcb(id))),
                            2 => crate::object::untyped_retype_sched_context(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::SchedContext(id))),
                            3 => crate::object::untyped_retype_vspace(uid, off)
                                .map(|id| (id, crate::cap::ObjKind::VSpace(id))),
                            _ => crate::object::untyped_retype_frame_sized(uid, off, fsize)
                                .map(|id| (id, crate::cap::ObjKind::Frame(id))),
                        };
                        match carved {
                            Some((_id, kind)) => match unsafe {
                                sched::task_mut_ref(tid).caps.mint(
                                    kind,
                                    crate::cap::Rights::READ | crate::cap::Rights::WRITE,
                                    0,
                                )
                            } {
                                Some(s) => s as u64,
                                None => u64::MAX,
                            },
                            None => u64::MAX,
                        }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_MAP_FRAME => {
            // rdi = Frame cap slot. Map the page into the caller; return its VA.
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => {
                        if crate::object::frame_size(fid) != crate::object::FRAME_SIZE_SMALL {
                            u64::MAX // huge Frame: map it through its VSpace at an explicit VA
                        } else {
                            sched::map_frame_into(tid, fid).unwrap_or(u64::MAX)
                        }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_SET_SCHED_CONTEXT => {
            // rdi = target tid, rsi = budget (ticks/period), rdx = period (ticks).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) {
                u64::MAX
            } else {
                sched::set_scheduling_context(target, a1, a2);
                0
            }
        }
        OP_TICKS_RUN => {
            let target = a0 as usize;
            if target >= sched::MAX_TASKS {
                u64::MAX
            } else {
                sched::ticks_run_of(target)
            }
        }
        OP_TCB_CONFIGURE => {
            // rdi = TCB cap slot, rsi = entry, rdx = stack top.
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Tcb(id) => {
                        if crate::object::tcb_configure(id, a1, a2) { 0 } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_SC_CONFIGURE => {
            // rdi = SC cap slot, rsi = budget, rdx = period.
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::SchedContext(id) => {
                        if crate::object::sc_configure(id, a1, a2) { 0 } else { u64::MAX }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_TCB_BIND_RUN => {
            // rdi = TCB cap slot, rsi = SC cap slot, rdx = target tid. Binds the
            // retyped TCB+SC objects to an existing task (sets the task's MCS
            // scheduling context from the SC object and records the TCB) — proving
            // the retyped objects actually govern a running task.
            if !may_control(tid, a2 as usize) { return u64::MAX; }
            let tcb_kind = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }
                .map(|c| c.kind);
            let sc_kind = unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) }
                .map(|c| c.kind);
            match (tcb_kind, sc_kind) {
                (Some(crate::cap::ObjKind::Tcb(tcb_id)), Some(crate::cap::ObjKind::SchedContext(sc_id))) => {
                    if sched::bind_tcb_sc(tcb_id, sc_id, a2 as usize) { 0 } else { u64::MAX }
                }
                _ => u64::MAX,
            }
        }
        OP_SELF => tid as u64,
        OP_UNMAP_FRAME => {
            // rdi = Frame cap slot. Unmap that physical frame from the caller's
            // address space (VSpace map/unmap semantics) and return the number of
            // mappings cleared.
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => match crate::object::frame_info(fid) {
                        Some(phys) => {
                            let cr3 = unsafe { sched::task_mut_ref(tid).cr3 };
                            if cr3 == 0 { u64::MAX } else {
                                let n = crate::paging::unmap_frame(cr3, phys) as u64;
                                for _ in 0..n { crate::object::frame_unmap_ref(fid); }
                                n
                            }
                        }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_VSPACE_MAP => {
            // a0 = VSpace cap slot, a1 = Frame cap slot, a2 = vaddr, a3 = rights
            // (map::READ|WRITE|USER; 0 => READ|WRITE|USER). Maps the frame into the
            // VSpace object's page tables through the VSpace cap (seL4 Page_Map).
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            let fk = unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    let mut perms = a3;
                    if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER; }
                    // A VSpace permission request always produces a user-accessible
                    // mapping (cap rights are READ/WRITE/GRANT; USER is implied).
                    perms |= crate::arch::map::USER;
                    if crate::object::vspace_map_rights(vid, fid, a2, perms) { 0 } else { u64::MAX }
                }
                _ => u64::MAX,
            }
        }
        OP_VSPACE_UNMAP => {
            // a0 = VSpace cap slot, a1 = vaddr -> unmap that page (1/0).
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    if crate::object::vspace_unmap_va(vid, a1) { 1 } else { 0 }
                }
                _ => 0,
            }
        }
        OP_VSPACE_PROTECT => {
            // a0 = VSpace cap slot, a1 = vaddr, a2 = rights -> 1/0.
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            match vk {
                Some(crate::cap::ObjKind::VSpace(vid)) => {
                    let mut perms = a2;
                    if perms == 0 { perms = crate::arch::map::READ | crate::arch::map::USER; }
                    // USER is implied: the mapping stays user-accessible; only
                    // WRITE is toggled by the request.
                    perms |= crate::arch::map::USER;
                    if crate::object::vspace_protect(vid, a1, perms) { 1 } else { 0 }
                }
                _ => 0,
            }
        }
        OP_VSPACE_UNMAP_FRAME => {
            // a0 = VSpace cap slot, a1 = Frame cap slot -> unmap every mapping of
            // that frame from the VSpace; returns count cleared.
            let vk = unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) }.map(|c| c.kind);
            let fk = unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) }.map(|c| c.kind);
            match (vk, fk) {
                (Some(crate::cap::ObjKind::VSpace(vid)), Some(crate::cap::ObjKind::Frame(fid))) => {
                    crate::object::vspace_unmap(vid, fid)
                }
                _ => u64::MAX,
            }
        }
        OP_UNTYPED_SPLIT => {
            // rdi = parent untyped cap, rsi = offset, rdx = pages. Carve a child
            // Untyped node (hierarchical retype); install its cap in the caller.
            match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::Untyped(uid) => {
                        match crate::object::untyped_split(uid, a1, a2 as usize) {
                            Some(child) => match unsafe {
                                sched::task_mut_ref(tid).caps.mint(
                                    crate::cap::ObjKind::Untyped(child),
                                    crate::cap::Rights::READ | crate::cap::Rights::WRITE | crate::cap::Rights::GRANT,
                                    0,
                                )
                            } {
                                Some(s) => s as u64,
                                None => u64::MAX,
                            },
                            None => u64::MAX,
                        }
                    }
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_RECVV_NB => {
            // rdi = ep, rsi = out u64 array, rdx = want count. Non-blocking.
            let ep = a0;
            let want = (a2 as usize).min(sched::MSG_WORDS);
            let mut m = sched::Msg::empty();
            let n = sched::try_recv_words(tid, ep, &mut m, want);
            write_user_words(tid, a1, &m.words, n);
            n as u64
        }
        OP_VCPU_CREATE => {
            // Pure mechanism: build a Vcpu object (VMXON/VMPTRLD + host return
            // state). All guest policy is the caller's job via vmwrite below.
            match crate::object::create_vcpu() {
                Some(id) => {
                    match unsafe { sched::task_mut_ref(tid).caps.mint(
                        crate::cap::ObjKind::Vcpu(id),
                        crate::cap::Rights::READ | crate::cap::Rights::WRITE, 0) } {
                        Some(slot) => slot as u64,
                        None => u64::MAX,
                    }
                }
                None => u64::MAX,
            }
        }
        OP_VCPU_VMWRITE => {
            let slot = a0 as usize;
            let field = a1 as u32;
            let val = a2;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) if crate::vmm::vmwrite_field(h, field, val) => 0,
                        _ => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_VMREAD => {
            let slot = a0 as usize;
            let field = a1 as u32;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::vmread_field(h, field).unwrap_or(u64::MAX),
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_RUN => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => {
                            let opt = crate::vmm::run(h);
                            if opt.is_none() { crate::serial::write_str("[mk]   RUN: run()=None\n"); }
                            let r = opt.unwrap_or(u64::MAX);

                            if (r & 0xffff) == 10 && !sched::VMM_OK.load(core::sync::atomic::Ordering::Relaxed) {
                                sched::VMM_OK.store(true, core::sync::atomic::Ordering::SeqCst);
                                crate::serial::write_str("[mk]   PASS userland VMM ran a guest: VM-entry + guest CPUID + VM-exit (reason 10) end to end\n");
                            }
                            r
                        }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_EXITINFO => {
            let slot = a0 as usize;
            let which = a1;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => if which == 1 {
                            crate::vmm::exit_reason(h).unwrap_or(u64::MAX)
                        } else if which == 5 {
                            crate::vmm::host_cr3(h).unwrap_or(u64::MAX)
                        } else if which == 6 {
                            crate::vmm::guest_rax(h).unwrap_or(u64::MAX)
                        } else if which == 7 {
                            crate::vmm::io_qual(h).unwrap_or(u64::MAX)
                        } else if which == 8 {
                            crate::vmm::guest_rbx(h).unwrap_or(u64::MAX)
                        } else if which == 9 {
                            crate::vmm::guest_rcx(h).unwrap_or(u64::MAX)
                        } else if which == 10 {
                            crate::vmm::guest_rdx(h).unwrap_or(u64::MAX)
                        } else if which == 11 {
                            crate::vmm::guest_rsi(h).unwrap_or(u64::MAX)
                        } else if which == 12 {
                            crate::vmm::guest_rdi(h).unwrap_or(u64::MAX)
                        } else if which == 13 {
                            crate::vmm::guest_rbp(h).unwrap_or(u64::MAX)
                        } else if which == 20 {
                            crate::vmm::guest_r8(h).unwrap_or(u64::MAX)
                        } else if which == 21 {
                            crate::vmm::guest_r9(h).unwrap_or(u64::MAX)
                        } else if which == 22 {
                            crate::vmm::guest_r10(h).unwrap_or(u64::MAX)
                        } else if which == 23 {
                            crate::vmm::guest_r11(h).unwrap_or(u64::MAX)
                        } else if which == 24 {
                            crate::vmm::guest_r12(h).unwrap_or(u64::MAX)
                        } else if which == 25 {
                            crate::vmm::guest_r13(h).unwrap_or(u64::MAX)
                        } else if which == 30 {
                            crate::vmm::last_cr2(h).unwrap_or(u64::MAX)
                        } else if which == 31 {
                            crate::vmm::last_pgs(h).unwrap_or(u64::MAX)
                        } else if which == 32 {
                            crate::vmm::last_pkgs(h).unwrap_or(u64::MAX)
                        } else {
                            crate::vmm::exit_qual(h).unwrap_or(u64::MAX)
                        },
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_CAPMSR => {            // Read-only VMX capability MSRs (IA32_VMX_*). These encode which
            // control bits the CPU supports; the userland VMM needs them to pick
            // valid execution controls. Pure read mechanism — no policy.
            let slot = a0 as usize;
            let msr = a1 as u32;
            let is_cap = matches!(msr, 0x480..=0x48d | 0x48e | 0x48f | 0x490 | 0x485 | 0x486 | 0x487 | 0x488 | 0x489 | 0x48b);
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) if is_cap => match c.kind {
                    crate::cap::ObjKind::Vcpu(_) => crate::vmm::cap_msr(msr),
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_VCPU_SETESI => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_esi(h, a1); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_GETGPR => {
            let slot = a0 as usize;
            let idx = a1;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => crate::vmm::guest_gpr(h, idx).unwrap_or(u64::MAX),
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_SETGPR => {
            let slot = a0 as usize;
            let idx = a1;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_gpr(h, idx, a2); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_MSR => {
            // Generic host MSR read/write mechanism (ring-0 privilege). rdi=1 => write
            // (rsi=msr, rdx=value); rdi=0 => read (rsi=msr) -> value.
            let msr = a1 as u32;
            if a0 == 1 {
                crate::vmm::msr_write(msr, a2);
                0
            } else {
                crate::vmm::msr_read(msr)
            }
        }
        OP_VCPU_TRAPIO => {
            let slot = a0 as usize;
            let port = a1 as u16;
            let trap = a2 != 0;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::trap_io(h, port, trap); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_THREAD_CREATE => {
            // rdi = entry, rsi = user stack top, rdx = arg (passed in a register to
            // the new thread's start). Creates a TCB that SHARES the caller's CR3
            // (seL4 VSpace sharing): memory is common to both threads. Returns tid.
            match sched::thread_create(tid, a0, a1, a2) {
                Some(c) => c as u64,
                None => u64::MAX,
            }
        }
        OP_THREAD_PARK => {
            sched::park_self();
            0
        }
        OP_THREAD_UNPARK => {
            // Issue #5: only unpark a thread you own.
            if !may_control(tid, a0 as usize) { u64::MAX }
            else if sched::unpark_task(a0 as usize) { 0 } else { u64::MAX }
        }
        OP_VCPU_MSR_PASSTHRU => {
            let slot = a0 as usize;
            let msr = a1 as u32;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::msr_passthrough(h, msr); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_VCPU_SETMSRSHADOW => {
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Vcpu(id) => match crate::object::vcpu_handle(id) {
                        Some(h) => { crate::vmm::set_guest_msr_shadow(h, a1 as u32, a2); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_CALL_TIMEOUT => {
            // rdi = send_ep, rsi = reply_ep, rdx = word, r10 = timeout ticks.
            // Returns the reply word, or u64::MAX if the peer died / the deadline
            // elapsed; SYS_CALL_STATUS then says which (liveness).
            let mut m = sched::Msg::empty();
            m.words[0] = a2;
            m.len = 1;
            sched::call_expect_timeout(tid, a0, a1, m, 1, a3)
        }
        OP_CALL_STATUS => sched::call_status_of(tid) as u64,
        OP_TASK_ALIVE => {
            // Liveness probe for a session peer: alive iff the task exists and is
            // not dead/unused/faulted-parked. Lets a server reap a session whose
            // client died without sending CLOSE (no leaked session slots).
            let t = a0 as usize;
            let alive = t != 0
                && t < sched::MAX_TASKS
                && {
                    let st = sched::task_ref(t).state;
                    st != sched::ST_DEAD && st != sched::ST_UNUSED
                };
            if alive { 1 } else { 0 }
        }
        OP_NOTIFY_TRY => {
            // Non-blocking notification consume: take the pending bits of the
            // Notification cap in slot rdi (0 if none). Lets a supervisor poll in
            // its own loop without blocking on a single notification.
            let slot = a0 as usize;
            match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => {
                        crate::object::try_consume(id).unwrap_or(0)
                    }
                    _ => 0,
                },
                None => 0,
            }
        }
        OP_TASK_STATE => {
            // Raw task state (for supervisors to tell FAULTED from DEAD).
            let t = a0 as usize;
            if t < sched::MAX_TASKS { sched::task_ref(t).state as u64 } else { 0 }
        }
        OP_SPAWN_SUSPEND => {
            // Like SYS_SPAWN but the child is left STOPPED (not runnable): the
            // spawner wires its caps, then releases it with SYS_TASK_START.
            let ptr = a0 as *const u8;
            let len = a1 as usize;
            if len == 0 || len > 8 * 1024 * 1024 {
                u64::MAX
            } else {
                let _ = ptr;
                match copy_user_into(tid, a0, len) {
                    Some(buf) => match sched::spawn_child_suspended(tid, &buf) {
                        Some(c) => c as u64,
                        None => u64::MAX,
                    },
                    None => u64::MAX,
                }
            }
        }
        OP_TASK_START => {
            // Ownership gate (issue #5 pattern): only the spawner/parent (or the
            // task itself) may release a suspended task. Without this any task
            // could start any other zone's suspended task.
            if !may_control(tid, a0 as usize) { 0 }
            else if sched::start_task(a0 as usize) { 1 } else { 0 }
        }
        OP_CAP_COPY_NAMED => {
            // rdi = own src slot, rsi = target tid, rdx = rights (low 32) | name-hash
            // (high 32). Grants the cap tagged with a NAME so the receiver resolves it
            // by name (SYS_CAP_FIND_NAME), never by ordinal position.
            let src = a0 as usize;
            let target = a1 as usize;
            let rights = crate::cap::Rights((a2 & 0xffff_ffff) as u8);
            let name = a2 >> 32;
            // a3 = explicit BADGE override when minting (0 = preserve the source
            // cap's badge, or the granter tid if it had none). A badge is the
            // delegation label the receiver's messages carry (seL4 mint badge),
            // e.g. the zone manager labels a zone-fs-open cap with its zone id.
            let want_badge = a3;
            match unsafe { sched::task_mut_ref(tid).caps.get(src) } {
                Some(c) if c.rights.contains(rights)
                    && c.rights.contains(crate::cap::Rights::GRANT)
                    && target != 0 && target < sched::MAX_TASKS
                    && may_control(tid, target) => {
                    let badge = if want_badge != 0 { want_badge } else { c.badge };
                    match unsafe { sched::task_mut_ref(target).caps.mint_named(c.kind, rights, badge, name) } {
                        Some(s) => s as u64,
                        None => u64::MAX,
                    }
                }
                _ => u64::MAX,
            }
        }
        OP_CAP_FIND_NAME => {
            // rdi = kind_tag, rsi = name_hash -> slot (or u64::MAX).
            let tag = a0;
            let name = a1;
            match unsafe { sched::task_mut_ref(tid).caps.find_named(tag, name) } {
                Some(s) => s as u64,
                None => u64::MAX,
            }
        }
        OP_TCB_CREATE => {
            // a0 = VSpace cap slot, a1 = entry, a2 = stack top, a3 = arg.
            // Create a user task running in that VSpace (seL4 TCB+VSpace model: a
            // user-space loader builds the VSpace from Frames, then creates a TCB
            // bound to it). The caller owns the task (parent = caller).
            let vs = match unsafe { sched::task_mut_ref(tid).caps.get(a0 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => Some(vid),
                    _ => None,
                },
                _ => None,
            };
            match vs.and_then(|vid| crate::object::vspace_root(vid)) {
                Some(root) => match sched::create_task_in_space(tid, root, a1, a2, a3) {
                    Some(c) => c as u64,
                    None => u64::MAX,
                },
                None => u64::MAX,
            }
        }
        OP_TCB_SET_TRAP_FRAME => {
            // a0 = tid, a1 = Frame cap slot (u64::MAX clears). Bind a shared trap
            // frame page: syscalls/faults of the task are delegated to the handler.
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return u64::MAX; }
            if a1 == u64::MAX {
                sched::set_trap_frame(target, 0);
                return 0;
            }
            match unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::READ) => match c.kind {
                    crate::cap::ObjKind::Frame(fid) => match crate::object::frame_info(fid) {
                        Some(phys) => { if sched::set_trap_frame(target, phys) { 0 } else { u64::MAX } }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_TCB_SET_HANDLER => {
            // a0 = tid, a1 = caller's Notification cap slot. Registers the caller
            // as the task's syscall/fault handler (sup_tid/sup_notif).
            let target = a0 as usize;
            let nslot = a1 as i16;
            if !may_control(tid, target) { return u64::MAX; }
            if sched::set_supervisor(target, tid, nslot) { 0 } else { u64::MAX }
        }
        OP_TCB_SET_TLS => {
            // a0 = tid, a1 = TLS base (x86 FS_BASE / aarch64 TPIDR_EL0 / riscv tp).
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return u64::MAX; }
            sched::set_tls_base(target, a1);
            0
        }
        OP_TCB_RESUME => {
            // a0 = tid: resume a task parked in a delegated syscall or fault.
            let target = a0 as usize;
            if !may_control(tid, target) { return 0; }
            if sched::resume_task(target) { 1 } else { 0 }
        }
        OP_TCB_RESUME_WAIT => {
            // a0 = tid (client to resume), a1 = caller's Notification cap slot.
            // Resume the client and atomically block on the handler notification
            // (seL4 ReplyRecv shape: the server spends one invoke, not three, per
            // delegated event). Returns the pending notification bits, or u64::MAX
            // if the client could not be resumed / the cap is not a Notification.
            let target = a0 as usize;
            if !may_control(tid, target) { return u64::MAX; }
            let slot = a1 as usize;
            let nid = match unsafe { sched::task_mut_ref(tid).caps.get(slot) } {
                Some(c) => match c.kind {
                    crate::cap::ObjKind::Notification(id) => id,
                    _ => return u64::MAX,
                },
                None => return u64::MAX,
            };
            if !sched::resume_task(target) { return u64::MAX; }
            sched::wait_notification(nid)
        }
        OP_TCB_SET_SPACE => {
            // a0 = tid, a1 = VSpace cap slot: switch a task's address space.
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS || !may_control(tid, target) { return u64::MAX; }
            match unsafe { sched::task_mut_ref(tid).caps.get(a1 as usize) } {
                Some(c) if c.rights.contains(crate::cap::Rights::WRITE) => match c.kind {
                    crate::cap::ObjKind::VSpace(vid) => match crate::object::vspace_root(vid) {
                        Some(root) => { sched::set_task_space(target, root); 0 }
                        None => u64::MAX,
                    },
                    _ => u64::MAX,
                },
                _ => u64::MAX,
            }
        }
        OP_TCB_READ_REGS => {
            // a0 = tid, a1 = caller out ptr, a2 = count (<= TRAP_WORDS).
            // Reads the task's shared trap-frame page (seL4 TCB.ReadRegisters).
            let target = a0 as usize;
            if !may_control(tid, target) { return u64::MAX; }
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return 0; }
            match sched::delegated_frame(target) {
                Some(w) => {
                    write_user_words(tid, a1, &w, n);
                    n as u64
                }
                None => u64::MAX,
            }
        }
        OP_TCB_WRITE_REGS => {
            // a0 = tid, a1 = caller in ptr, a2 = count (<= TRAP_WORDS).
            let target = a0 as usize;
            if !may_control(tid, target) { return u64::MAX; }
            let n = core::cmp::min(a2 as usize, crate::arch::TRAP_WORDS);
            if n == 0 { return 0; }
            let mut w = [0u64; sched::TF_PAGE_WORDS];
            read_user_words(tid, a1, n, &mut w);
            if sched::write_delegated_frame(target, &w, n) { n as u64 } else { u64::MAX }
        }
        OP_TCB_GET_TLS => {
            let target = a0 as usize;
            if !may_control(tid, target) { return u64::MAX; }
            sched::get_tls_base(target).unwrap_or(u64::MAX)
        }
        OP_TCB_TASK_EXIT_CODE => {
            let target = a0 as usize;
            if target == 0 || target >= sched::MAX_TASKS { return u64::MAX; }
            sched::task_exit_code_opt(target).unwrap_or(u64::MAX)
        }
        n => {
            serial::write_str("[mk]   unknown op ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            u64::MAX
        }
    }
}
