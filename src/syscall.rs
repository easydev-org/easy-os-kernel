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

use crate::sched;
#[path = "invoke/mod.rs"]
pub(crate) mod invoke;
use crate::serial;
use crate::error::{ERR_INVALID_CAPABILITY, ERR_NOT_SUPPORTED};

pub use crate::abi::*;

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
/// kernel buffer. The kernel NEVER dereferences a user VA directly: it walks
/// the task's page tables and requires every byte to be a USER-accessible
/// mapping (supervisor-only pages are refused), so a bad pointer produces a
/// clean error instead of a kernel-mode page fault. Works identically on all
/// three architectures.
pub(crate) fn copy_user_into(tid: usize, uva: u64, len: usize) -> Option<alloc::vec::Vec<u8>> {
    // User address-space root of the target task (shared_vspace threads share
    // the owner's CR3, so every task has a valid cr3).
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return None; }
    // Reject wraps and the non-canonical user range.
    let end = uva.checked_add(len as u64)?;
    if uva < crate::user::USER_BASE || end > u64::MAX {
        // allow low user mappings? all user images live >= USER_BASE.
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(len);
    let mut off = 0usize;
    while off < len {
        let va = uva + off as u64;
        let pa = crate::arch::probe_user_paddr(cr3, va, false)?;
        let page_off = (va & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - page_off, len - off);
        for k in 0..chunk {
            out.push(unsafe { core::ptr::read_volatile((pa as usize + k) as *const u8) });
        }
        off += chunk;
    }
    Some(out)
}

/// Write `data` into `tid`'s address space at user VA `uva`, walking the page
/// tables and requiring every byte to be a writable USER mapping. Returns false
/// on any unmapped/read-only/foreign pointer.
pub(crate) fn copy_user_out(tid: usize, uva: u64, data: &[u8]) -> bool {
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return false; }
    if data.is_empty() { return true; }
    if uva < crate::user::USER_BASE || uva.checked_add(data.len() as u64).is_none() { return false; }
    let mut off = 0usize;
    while off < data.len() {
        let va = uva + off as u64;
        let pa = match crate::arch::probe_user_paddr(cr3, va, true) { Some(p) => p, None => return false };
        let page_off = (va & 0xfff) as usize;
        let chunk = core::cmp::min(0x1000 - page_off, data.len() - off);
        for k in 0..chunk {
            unsafe { core::ptr::write_volatile((pa as usize + k) as *mut u8, data[off + k]); }
        }
        off += chunk;
    }
    true
}

/// Read `count` u64 words from `tid`'s user pointer `uva` through its page
/// tables. Returns false if any byte is not a readable USER mapping (out is
/// left unchanged in that case). Cross-arch: never dereferences the user VA.
///
/// A word that does not cross a page boundary is fetched with ONE page-table
/// probe (the probe returns the byte-exact physical address), instead of one
/// probe per byte (the register read/write paths copy 22 words at a time).
pub(crate) fn read_user_words(tid: usize, uva: u64, count: usize, out: &mut [u64]) -> bool {
    if count == 0 { return true; }
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return false; }
    if uva < crate::user::USER_BASE || count > out.len() { return false; }
    if uva.checked_add((count as u64) * 8).is_none() { return false; }
    let mut cached_page = u64::MAX; // virtual page base
    let mut cached_phys = 0u64;     // matching physical page base
    for i in 0..count {
        let va = uva + (i as u64) * 8;
        let page = va & !0xfff;
        let mut v = 0u64;
        if (va & 0xfff) <= 0xff8 {
            if page != cached_page {
                let pa = match crate::arch::probe_user_paddr(cr3, va, false) { Some(p) => p, None => return false };
                cached_page = page;
                cached_phys = pa & !0xfff;
            }
            let pa = cached_phys + (va & 0xfff);
            unsafe {
                let src = pa as *const u8;
                for b in 0..8usize {
                    v |= (core::ptr::read_volatile(src.add(b)) as u64) << (b * 8);
                }
            }
        } else {
            for b in 0..8u64 {
                let pb = match crate::arch::probe_user_paddr(cr3, va + b, false) { Some(p) => p, None => return false };
                let byte = unsafe { core::ptr::read_volatile(pb as *const u8) };
                v |= (byte as u64) << (b * 8);
            }
        }
        out[i] = v;
    }
    true
}

/// Write `count` u64 words to `tid`'s user pointer `uva` through its page
/// tables. Returns false if any byte is not a writable USER mapping.
pub(crate) fn write_user_words(tid: usize, uva: u64, words: &[u64], count: usize) -> bool {
    if count == 0 { return true; }
    let cr3 = crate::sched::task_run_info(tid).0;
    if cr3 == 0 { return false; }
    let n = count.min(words.len());
    if uva < crate::user::USER_BASE || uva.checked_add((n as u64) * 8).is_none() { return false; }
    let mut cached_page = u64::MAX;
    let mut cached_phys = 0u64;
    for i in 0..n {
        let va = uva + (i as u64) * 8;
        let page = va & !0xfff;
        let w = words[i];
        if (va & 0xfff) <= 0xff8 {
            if page != cached_page {
                let pa = match crate::arch::probe_user_paddr(cr3, va, true) { Some(p) => p, None => return false };
                cached_page = page;
                cached_phys = pa & !0xfff;
            }
            let pa = cached_phys + (va & 0xfff);
            unsafe {
                let dst = pa as *mut u8;
                for b in 0..8usize {
                    core::ptr::write_volatile(dst.add(b), (w >> (b * 8)) as u8);
                }
            }
        } else {
            for b in 0..8u64 {
                let pb = match crate::arch::probe_user_paddr(cr3, va + b, true) { Some(p) => p, None => return false };
                unsafe { core::ptr::write_volatile(pb as *mut u8, (w >> (b * 8)) as u8); }
            }
        }
    }
    true
}


// ---- Unix-syscall delegation (issue #4, option A) -------------------------

/// Per-CPU syscall counts (plain, lock-free): each core increments ONLY its own
/// slot, so no atomic RMW / lock prefix is needed on the syscall hot path (the
/// global `SYSCALLS` atomic's `lock xadd` cost ~10-25 cycles/syscall). Read via
/// `syscall_count()`, which sums the slots.

/// May `caller` perform a task-CONTROL action (kill/resume/map/regs/...) on
/// `target`?
///
/// Two authorities (mirroring seL4's capability model while keeping the
/// root-task spawn convention):
///  1. **Tcb capability** — the caller holds a capability to the Tcb object
///     bound to `target` with WRITE (seL4 TCB authority). This makes task
///     control capability-based: handing a Tcb cap delegates control, and a
///     cap without WRITE only observes.
///  2. **Parentage** — `target`'s direct parent (the spawner) may always
///     control its own child, so a process tree can supervise its children
///     without needing a Tcb object for each (the root/init convention).
///
/// A foreign zone that has neither is denied (cross-zone isolation).
#[inline]
pub(crate) fn may_control(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    if caller == target { return true; }
    let t = crate::sched::task_ref(target);
    if t.parent as usize == caller { return true; }
    // Tcb capability authority: a WRITE Tcb cap bound to `target`.
    let caps = & { sched::task_mut_ref(caller) }.caps;
    let cap = caps.capacity();
    for slot in 0..cap {
        if let Some(c) = caps.get(slot) {
            if !c.rights.contains(crate::cap::Rights::WRITE) { continue; }
            if let crate::cap::ObjKind::Tcb(obj_id) = c.kind {
                if crate::object::tcb_bound_tid(obj_id) == target as i16 {
                    return true;
                }
            }
        }
    }
    false
}

/// True if `caller` controls `target` through a WRITE Tcb capability (not
/// parentage). Used by tests to prove cap-based delegation.
#[inline]
pub(crate) fn tcb_cap_controls(caller: usize, target: usize) -> bool {
    if target == 0 || target >= crate::sched::MAX_TASKS { return false; }
    let caps = & { sched::task_mut_ref(caller) }.caps;
    let cap = caps.capacity();
    for slot in 0..cap {
        if let Some(c) = caps.get(slot) {
            if !c.rights.contains(crate::cap::Rights::WRITE) { continue; }
            if let crate::cap::ObjKind::Tcb(obj_id) = c.kind {
                if crate::object::tcb_bound_tid(obj_id) == target as i16 {
                    return true;
                }
            }
        }
    }
    false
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
        SYS_CALL => op(tid, OP_CALL, a0, a1, a2, a3, a4),
        SYS_REPLY => op(tid, OP_REPLY, a0, a1, a2, a3, a4),
        SYS_REPLY_RECV => op(tid, OP_REPLY_RECV, a0, a1, a2, a3, a4),
        SYS_REPLY_RECV_REGS => op(tid, OP_REPLY_RECV_REGS, a0, a1, a2, a3, a4),
        SYS_SENDV => op(tid, OP_SENDV, a0, a1, a2, a3, a4),
        SYS_RECVV => op(tid, OP_RECVV, a0, a1, a2, a3, a4),
        SYS_RECVV_NB => op(tid, OP_RECVV_NB, a0, a1, a2, a3, a4),
        SYS_CALL_TIMEOUT => op(tid, OP_CALL_TIMEOUT, a0, a1, a2, a3, a4),
        SYS_NOTIFY => op(tid, OP_NOTIFY, a0, a1, a2, a3, a4),
        SYS_WAIT_NOTIFY => op(tid, OP_WAIT_NOTIFY, a0, a1, a2, a3, a4),
        SYS_NOTIFY_TRY => op(tid, OP_NOTIFY_TRY, a0, a1, a2, a3, a4),
        SYS_SELF => op(tid, OP_SELF, a0, a1, a2, a3, a4),
        SYS_CONSOLE_PUT => op(tid, OP_CONSOLE_PUT, a0, a1, a2, a3, a4),
        SYS_WAIT => op(tid, OP_WAIT, a0, a1, a2, a3, a4),
        SYS_SEND_CAPS => op(tid, OP_SEND_CAPS, a0, a1, a2, a3, a4),
        SYS_CALLV => op(tid, OP_CALLV, a0, a1, a2, a3, a4),
        SYS_INVOKE => invoke(tid, a0, a1, a2, a3, a4),
        n => {
            serial::write_str("[mk]   unknown syscall ");
            serial::write_u32(n as u32);
            serial::write_str("\n");
            ERR_NOT_SUPPORTED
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
    // seL4 model: there is no magic "root slot". Every invocation names a real
    // capability; kernel-root methods (IRQControl_Get, platform enumeration,
    // system queries) are invoked on a `Root` capability explicitly granted at
    // boot and delegatable like any other capability.
    if raw_slot == 0xffff_ffff {
        return ERR_INVALID_CAPABILITY;
    }
    let slot = raw_slot as usize;
    let kind = match  { sched::task_mut_ref(tid).caps.get(slot) } {
        Some(c) => c.kind,
        None => return ERR_INVALID_CAPABILITY,
    };
    // Generic capability methods (valid on every capability kind).
    match method {

        CAP_M_COPY => return op(tid, OP_CAP_COPY, slot as u64, a1, a2, a3, a4),
        CAP_M_DERIVE => return op(tid, OP_CAP_DERIVE, slot as u64, a1, a2, a3, 0),
        CAP_M_REVOKE => return op(tid, OP_CAP_REVOKE, slot as u64, a1, a2, a3, 0),
        CAP_M_OBJID => return op(tid, OP_CAP_OBJID, slot as u64, a1, a2, a3, 0),
        CAP_M_REPLY => return op(tid, OP_REPLY_CAP, slot as u64, a1, a2, a3, 0),
        CAP_M_MOVE => return op(tid, OP_CAP_MOVE, slot as u64, a1, 0, 0, 0),
        CAP_M_MUTATE => return op(tid, OP_CAP_MUTATE, slot as u64, a1, a2, 0, 0),
        CAP_M_ROTATE => return op(tid, OP_CAP_ROTATE, slot as u64, a1, 0, 0, 0),
        CAP_M_DELETE => return op(tid, OP_CAP_DELETE, slot as u64, 0, 0, 0, 0),
        CAP_M_KIND => return op(tid, OP_CAP_KIND, slot as u64, a1, 0, 0, 0),
        _ => {}
    }
    match (kind, method) {
        // ---- Kernel root capability: all former root-slot methods ----
        (crate::cap::ObjKind::Root, CAP_M_FIND) => op(tid, OP_CAP_FIND, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, CAP_M_LAST) => op(tid, OP_CAP_LAST, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, CAP_M_COUNT) => op(tid, OP_CAP_COUNT, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, OBJ_M_MSR) => op(tid, OP_MSR, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, VCPU_M_CREATE) => op(tid, OP_VCPU_CREATE, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, DEVICE_M_PLATFORM) => op(tid, OP_PLATFORM_DEVICE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, REGION_M_CREATE) => op(tid, OP_REGION_CREATE, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_THREAD_CREATE) => op(tid, OP_THREAD_CREATE, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_THREAD_PARK) => op(tid, OP_THREAD_PARK, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_THREAD_UNPARK) => op(tid, OP_THREAD_UNPARK, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_CREATE) => op(tid, OP_TASK_CREATE, a1, a2, a3, a4, 0),
        (crate::cap::ObjKind::Root, TCB_M_SPAWN_SUSPEND) => op(tid, OP_SPAWN_SUSPEND, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_START) => op(tid, OP_TASK_START, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_ALIVE) => op(tid, OP_TASK_ALIVE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_STATE) => op(tid, OP_TASK_STATE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_KILL) => op(tid, OP_TASK_KILL, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_RESUME) => op(tid, OP_TASK_RESUME, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_FAULT_INFO) => op(tid, OP_FAULT_INFO, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_CREATE) => op(tid, OP_TCB_CREATE, a1, a2, a3, a4, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_TLS) => op(tid, OP_TCB_SET_TLS, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_RESUME) => op(tid, OP_TCB_RESUME, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_SPACE) => op(tid, OP_TCB_SET_SPACE, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_READ_REGS) => op(tid, OP_TCB_READ_REGS, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_WRITE_REGS) => op(tid, OP_TCB_WRITE_REGS, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_GET_TLS) => op(tid, OP_TCB_GET_TLS, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_DELEGATE) => op(tid, OP_TCB_SET_DELEGATE, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TASK_EXIT_CODE) => op(tid, OP_TCB_TASK_EXIT_CODE, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_MAP_INTO) => op(tid, OP_MAP_INTO, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SPAWN) => op(tid, OP_SPAWN, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_PRIORITY) => op(tid, OP_SET_PRIORITY, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_SCHED_CONTEXT) => op(tid, OP_SET_SCHED_CONTEXT, a1, a2, a3, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_TICKS_RUN) => op(tid, OP_TICKS_RUN, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_DISABLE_FPU) => op(tid, OP_DISABLE_FPU, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_AFFINITY) => op(tid, OP_SET_AFFINITY, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_CPU_COUNT) => op(tid, OP_CPU_COUNT, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_CORE_ID) => op(tid, OP_CORE_ID, 0, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SAVE_CALLER) => op(tid, OP_SAVE_CALLER, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_FAULT_ENDPOINT) => op(tid, OP_SET_FAULT_ENDPOINT, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_TIMEOUT_ENDPOINT) => op(tid, OP_SET_TIMEOUT_ENDPOINT, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SC_REMAINING) => op(tid, OP_TCB_SC_REMAINING, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_MCP) => op(tid, OP_SET_MCP, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_GET_MCP) => op(tid, OP_GET_MCP, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_SET_DOMAIN) => op(tid, OP_SET_DOMAIN, a1, a2, 0, 0, 0),
        (crate::cap::ObjKind::Root, TCB_M_GET_DOMAIN) => op(tid, OP_GET_DOMAIN, a1, 0, 0, 0, 0),
        (crate::cap::ObjKind::Root, 78) => op(tid, OP_DOMAIN_SCHEDULE, a1, a2, 0, 0, 0), // SCHED_DOMAIN_SCHEDULE
        (crate::cap::ObjKind::Root, IRQ_M_GET) => op(tid, OP_IRQ_HANDLER_GET, a1, 0, 0, 0, 0),
        // UNTYPED_CREATE is intentionally NOT available: all memory reaches
        // tasks solely through the boot untyped capability (split only).
        (crate::cap::ObjKind::Root, _) => unknown_method(method),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CONFIGURE) => op(tid, OP_TCB_CONFIGURE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_BIND_RUN) => op(tid, OP_TCB_BIND_RUN, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CREATE_THREAD) => op(tid, OP_TCB_CREATE_THREAD, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_SUSPEND) => op(tid, OP_TASK_SUSPEND, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_TLS) => op(tid, OP_TCB_CAP_SET_TLS, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_PRIORITY) => op(tid, OP_TCB_CAP_SET_PRIORITY, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_KILL) => op(tid, OP_TCB_CAP_KILL, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_START) => op(tid, OP_TCB_CAP_START, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_FAULT_EP) => op(tid, OP_TCB_CAP_FAULT_EP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_TIMEOUT_EP) => op(tid, OP_TCB_CAP_TIMEOUT_EP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SUSPEND) => op(tid, OP_TCB_CAP_SUSPEND, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_GET_TLS) => op(tid, OP_TCB_CAP_GET_TLS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_GET_PRIORITY) => op(tid, OP_TCB_CAP_GET_PRIORITY, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_GET_AFFINITY) => op(tid, OP_TCB_CAP_GET_AFFINITY, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_AFFINITY) => op(tid, OP_TCB_CAP_SET_AFFINITY, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SET_SPACE) => op(tid, OP_TCB_CAP_SET_SPACE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_READ_REGS) => op(tid, OP_TCB_CAP_READ_REGS, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_WRITE_REGS) => op(tid, OP_TCB_CAP_WRITE_REGS, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_SAVE_CALLER) => op(tid, OP_TCB_CAP_SAVE_CALLER, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Tcb(_), TCB_M_CAP_RESUME) => op(tid, OP_TCB_CAP_RESUME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_MAP) => op(tid, OP_VSPACE_MAP, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP) => op(tid, OP_VSPACE_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PROTECT) => op(tid, OP_VSPACE_PROTECT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP_FRAME) => op(tid, OP_VSPACE_UNMAP_FRAME, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_SPLIT) => op(tid, OP_VSPACE_SPLIT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_MAP_RANGE) => op(tid, OP_VSPACE_MAP_RANGE, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_UNMAP_RANGE) => op(tid, OP_VSPACE_UNMAP_RANGE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PROTECT_RANGE) => op(tid, OP_VSPACE_PROTECT_RANGE, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PT_AT) => op(tid, OP_VSPACE_PT_AT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_PT_CAP) => op(tid, OP_VSPACE_PT_CAP, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_EXPLICIT) => op(tid, OP_VSPACE_EXPLICIT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::VSpace(_), VSPACE_M_ATTACH_PT) => op(tid, OP_VSPACE_ATTACH_PT, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::Frame(_), FRAME_M_MAP) => op(tid, OP_MAP_FRAME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Frame(_), FRAME_M_UNMAP) => op(tid, OP_UNMAP_FRAME, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_RETYPE) => op(tid, OP_UNTYPED_RETYPE, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_SPLIT) => op(tid, OP_UNTYPED_SPLIT, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::Untyped(_), UNTYPED_M_REVOKE) => op(tid, OP_UNTYPED_REVOKE, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_CONFIGURE) => op(tid, OP_SC_CONFIGURE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_BIND) => op(tid, OP_SC_BIND, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_UNBIND) => op(tid, OP_SC_UNBIND, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SchedContext(_), SC_M_ADD_REFILL) => op(tid, OP_SC_ADD_REFILL, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_MAP) => op(tid, OP_REGION_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_PHYS) => op(tid, OP_REGION_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_FRAME) => op(tid, OP_REGION_FRAME, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::SharedRegion(_), REGION_M_PAGES) => op(tid, OP_REGION_PAGES, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedPage(_), PAGE_M_MAP) => op(tid, OP_SHARED_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::SharedPage(_), PAGE_M_PHYS) => op(tid, OP_SHARED_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Device(_), DEVICE_M_MAP) => op(tid, OP_DEVICE_MAP, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Device(_), DEVICE_M_IRQ) => op(tid, OP_DEVICE_IRQ, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Notification(_), NOTIF_M_BIND_TCB) => op(tid, OP_NOTIF_BIND_TCB, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::IrqHandler(_), IRQ_H_BIND_NOTIFICATION) => op(tid, OP_IRQ_BIND_NOTIF, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::IrqHandler(_), IRQ_H_UNBIND) => op(tid, OP_IRQ_UNBIND_NOTIF, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Endpoint(_), EP_M_NB_SEND) => op(tid, OP_EP_NB_SEND, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::Endpoint(_), EP_M_CANCEL_BADGED_SENDS) => op(tid, OP_EP_CANCEL_BADGED_SENDS, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Endpoint(_), EP_M_YIELD_TO) => op(tid, OP_EP_YIELD_TO, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_COPY) => op(tid, OP_CNODE_COPY, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_MINT) => op(tid, OP_CNODE_MINT, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::CNode(_), CNODE_M_GET) => op(tid, OP_CNODE_GET, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_DELETE) => op(tid, OP_CNODE_DELETE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_REVOKE) => op(tid, OP_CNODE_REVOKE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_MOVE) => op(tid, OP_CNODE_MOVE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_ROTATE) => op(tid, OP_CNODE_ROTATE, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::CNode(_), CNODE_M_MUTATE) => op(tid, OP_CNODE_MUTATE, slot as u64, a1, a2, a3, 0),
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
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_FAULT_GPA) => op(tid, OP_VCPU_FAULT_GPA, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SET_TCB) => op(tid, OP_VCPU_SET_TCB, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_GET_TCB) => op(tid, OP_VCPU_GET_TCB, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_INJECT_IRQ) => op(tid, OP_VCPU_INJECT_IRQ, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_SET_EPT) => op(tid, OP_VCPU_SET_EPT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Vcpu(_), VCPU_M_GET_EPT) => op(tid, OP_VCPU_GET_EPT, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_LEVEL) => op(tid, OP_PT_LEVEL, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_PHYS) => op(tid, OP_PT_PHYS, slot as u64, 0, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_MAP) => op(tid, OP_PT_MAP, slot as u64, a1, a2, a3, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_UNMAP) => op(tid, OP_PT_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_ENTRY) => op(tid, OP_PT_ENTRY, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_INSTALL) => op(tid, OP_PT_INSTALL, slot as u64, a1, a2, 0, 0),
        (crate::cap::ObjKind::PageTable(_), PT_M_SETLEVEL) => op(tid, OP_PT_SETLEVEL, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Ept(_), EPT_M_MAP) => op(tid, OP_EPT_MAP, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Ept(_), EPT_M_UNMAP) => op(tid, OP_EPT_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Ept(_), EPT_M_TRANSLATE) => op(tid, OP_EPT_TRANSLATE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_MAP) => op(tid, OP_IOMMU_MAP, slot as u64, a1, a2, a3, a4),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_UNMAP) => op(tid, OP_IOMMU_UNMAP, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_TRANSLATE) => op(tid, OP_IOMMU_TRANSLATE, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_ATTACH) => op(tid, OP_IOMMU_ATTACH, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_CONTEXT) => op(tid, OP_IOMMU_CONTEXT, slot as u64, a1, 0, 0, 0),
        (crate::cap::ObjKind::Iommu(_), IOMMU_M_PLATFORM) => op(tid, OP_IOMMU_PLATFORM, slot as u64, a1, 0, 0, 0),
        _ => unknown_method(method),
    }
}

/// True if the caller holds a capability referencing object `id`: in its own
/// table, or inside the capability table of any CNode object it holds.
pub(crate) fn caller_holds_object(tid: usize, id: u64) -> bool {
    let caps = & { sched::task_mut_ref(tid) }.caps;
    let cap = caps.capacity();
    for slot in 0..cap {
        if let Some(c) = caps.get(slot) {
            if c.kind.references(id) { return true; }
            if let crate::cap::ObjKind::CNode(cn_id) = c.kind {
                if let Some(t) = crate::object::cnode_table(cn_id) {
                    let n = t.capacity();
                    for s2 in 0..n {
                        if let Some(c2) = t.get(s2) {
                            if c2.kind.references(id) { return true; }
                        }
                    }
                }
            }
        }
    }
    false
}

fn unknown_method(m: u32) -> u64 {
    serial::write_str("[mk]   unknown invoke method ");
    serial::write_u32(m);
    serial::write_str("\n");
    ERR_NOT_SUPPORTED
}

/// Operation implementations (one arm per kernel operation).
/// Resolve a Tcb cap slot to (tcb object id, bound task tid) when the cap has
/// WRITE and the Tcb object is bound to a live task.
/// True if `caller` is the fault-endpoint handler currently servicing `target`
/// (target parked on a one-shot reply to caller). seL4 grants the fault
/// handler TCB register access through the reply capability, not parentage.
pub(crate) fn fault_handler_for(caller: usize, target: usize) -> bool {
    if target == 0 || target >= sched::MAX_TASKS { return false; }
    let t = sched::task_ref(target);
    t.faulting && t.call_server == caller as i16
}

pub(crate) fn tcb_cap_target(tid: usize, slot: u64) -> Option<(u64, usize)> {
    let c =  { sched::task_mut_ref(tid).caps.get(slot as usize) }?;
    if !c.rights.contains(crate::cap::Rights::WRITE) { return None; }
    let tcb_id = match c.kind {
        crate::cap::ObjKind::Tcb(x) => x,
        _ => return None,
    };
    let bound = crate::object::tcb_bound_tid(tcb_id);
    if bound <= 0 || (bound as usize) >= sched::MAX_TASKS { return None; }
    Some((tcb_id, bound as usize))
}

fn op(tid: usize, code: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> u64 {
    for f in [
        invoke::ipc::dispatch,
        invoke::cap::dispatch,
        invoke::tcb::dispatch,
        invoke::irq::dispatch,
        invoke::vspace::dispatch,
        invoke::frame::dispatch,
        invoke::untyped::dispatch,
        invoke::sched::dispatch,
        invoke::virt::dispatch,
    ] {
        if let Some(r) = f(tid, code, a0, a1, a2, a3, a4) {
            return r;
        }
    }
    serial::write_str("[mk]   unknown op ");
    serial::write_u32(code as u32);
    serial::write_str("\n");
    ERR_NOT_SUPPORTED
}
