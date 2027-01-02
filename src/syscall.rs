//! seL4 syscall dispatch (architecture independent).
//!
//! Mirrors `src/api/syscall.c` (`handleSyscall`, `handleInvocation`, `handleRecv`,
//! `handleReply`, `handleYield`) and `src/object/objecttype.c`
//! (`decodeInvocation`). The arch entry code extracts the registers from the
//! caller's trap frame, calls [`dispatch`], and writes the resulting registers
//! back into the trap frame.
#![allow(dead_code)]

use crate::abi::*;
use crate::cap::{Cap, ObjKind, Rights};
use crate::cspace;
use crate::error;
use crate::ipc_buf;
use crate::object;
use crate::regs;
use crate::sched;
use crate::serial;

/// Per-CPU syscall counts, cache-line padded so independent cores do not
/// bounce the counter line on every syscall.
#[repr(C, align(64))]
pub struct PaddedCounter(pub core::sync::atomic::AtomicU64);
pub static SYSCALLS_PERCPU: [PaddedCounter; crate::smp::MAX_CPUS] =
    [const { PaddedCounter(core::sync::atomic::AtomicU64::new(0)) }; crate::smp::MAX_CPUS];
#[inline]
pub fn bump_syscall() {
    let me = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
    // Each core owns its padded counter line; a plain load/store avoids a
    // locked RMW on every syscall.
    let c = &SYSCALLS_PERCPU[me].0;
    c.store(c.load(core::sync::atomic::Ordering::Relaxed).wrapping_add(1),
            core::sync::atomic::Ordering::Relaxed);
}

/// Decoded syscall arguments.
pub(crate) struct Args {
    pub(crate) tid: usize,
    pub(crate) info: u64,
    pub(crate) length: u64,
    pub(crate) label: u64,
    pub(crate) cptr: u64,
    pub(crate) reply_cptr: u64,
    pub(crate) nbsend_recv_dest: u64,
    pub(crate) extra: sched::CapXfer,
    pub(crate) is_call: bool,
}
impl Args {
    fn extra_caps_n(&self) -> usize { self.extra.n }
    fn extra_cap(&self, tid: usize, i: usize) -> Cap {
        let _ = tid;
        if i < self.extra.n { self.extra.caps[i] } else { crate::cap::EMPTY_CAP }
    }
}

/// Read a syscall argument: MR0..MR3 in registers, the rest from the IPC buffer.
pub(crate) fn get_arg(tid: usize, i: usize) -> u64 {
    let t = sched::task_ref(tid);
    if i < 4 {
        regs::get_mr(&t.regs, i)
    } else if ipc_buf::has(t) {
        ipc_buf::read(t, IPC_W_MSG + i)
    } else {
        0
    }
}

/// seL4 `c_handle_syscall` fastpath dispatch: handle the common same-core
/// Call / ReplyRecv before the generic invocation decoder (and before the
/// per-core syscall counter / error reset, which the fastpath never reads).
/// On x86_64 a fastpath hit returns to user mode directly and never returns
/// here; the bool result is only consumed on the other architectures (and on
/// an x86_64 miss, where false means "take the slow path untouched").
#[inline(never)]
pub fn fastpath_try(tid: usize) -> bool {
    // easyos extension P0-1: delegated TCBs take the UnknownSyscall path.
    if crate::extension::syscall_delegate::delegated(tid) { return false; }
    // Callers (arch entry paths) validate the current tid before dispatching;
    // avoid the second TASKS_LEN load on every syscall.
    let t = sched::task_fast(tid);
    // Direct indexed reads (the frame is a fixed [u64; TRAP_WORDS] array).
    let scno = t.regs[regs::SCNO_REG] as i64;
    let info = t.regs[regs::MSGINFO_REG];
    let cptr = t.regs[regs::CAP_REG];
    // seL4 c_traps.c / fastpath.c: the entry word is recorded BEFORE the
    // fastpath runs (`benchmark_debug_syscall_start(cptr, msgInfo, syscall);
    // ksKernelEntry.is_fastpath = 1;`). A fastpath hit on x86 never returns to
    // syscall_dispatch_entry (fastpath_restore returns to user mode directly),
    // so the word must be in place before the call for the exit hook to log it.
    if scno == SYS_CALL {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-SYS_CALL) as u64, 0, true, mi_label(info)));
        sched::fastpath_call(tid, cptr, info)
    } else if scno == SYS_REPLY_RECV {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-SYS_REPLY_RECV) as u64, 0, true, mi_label(info)));
        let reply_cptr = t.regs[regs::REPLY_REG];
        sched::fastpath_reply_recv(tid, cptr, info, reply_cptr)
    } else if scno == SYS_SEND {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-SYS_SEND) as u64, 0, true, mi_label(info)));
        // seL4 CONFIG_SIGNAL_FASTPATH: SysSend to a Notification.
        sched::fastpath_signal(tid, cptr)
            // easyos extension P0-2: SysSend to a waiting Endpoint receiver.
            || sched::fastpath_send(tid, cptr, info)
    } else if scno == SYS_WAIT {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-SYS_WAIT) as u64, 0, true, mi_label(info)));
        // easyos extension P0-2: Wait that finds a queued plain sender.
        sched::fastpath_recv(tid, cptr, true, 0)
    } else if scno == SYS_YIELD {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-SYS_YIELD) as u64, 0, true, mi_label(info)));
        let core = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
        sched::fastpath_yield(tid, core)
    } else {
        false
    }
}

/// Entry point called by the arch trap handler. Returns the syscall number so
/// the arch can advance the program counter where needed.
pub fn dispatch(tid: usize, scno: u64) -> u64 {
    let t = sched::task_ref(tid);
    let info = regs::get(&t.regs, regs::MSGINFO_REG);
    let cptr = regs::get(&t.regs, regs::CAP_REG);
    let reply_cptr = regs::get(&t.regs, regs::REPLY_REG);
    let sys = scno as i64;
    // seL4 `benchmark_debug_syscall_start` / `slowpath`: a syscall handled by
    // the generic decoder is not a fastpath entry (is_fastpath = 0); the
    // command is `seL4_Syscall` = -sys (seL4 TRACK_KERNEL_ENTRIES).
    // cap_type is filled below only when a fastpath check is not needed.
    if sys <= -1 && sys >= -33 {
        crate::benchmark::set_kernel_entry(crate::benchmark::syscall_entry_word(
            (-sys) as u64, 0, false, mi_label(info)));
    } else {
        crate::benchmark::set_kernel_entry(crate::benchmark::ENTRY_UNKNOWN_SYSCALL);
    }
    // seL4 MCS `MCS_DO_IF_BUDGET` (include/api/syscall.h):
    //   updateTimestamp();
    //   if (!checkBudgetRestart()) { /* skip syscall body */ }
    // checkBudget() only returns false when the current SC cannot cover
    // ksConsumed; chargeBudget(ksConsumed, true) then delivers the Timeout
    // fault (or postpones), and the thread is set to Restart when still
    // runnable (callbacks/restores happen at the trap return).
    sched::mcs::update_timestamp();
    if !sched::mcs::check_budget_restart() {
        sched::request_resched();
        return scno;
    }
    bump_syscall();
    error::reset();
    // easyos extension P0-1: a TCB with TCB_FLAG_SYSCALL_DELEGATE turns every
    // syscall instruction into a seL4 UnknownSyscall fault carrying the full
    // register context (seL4 handleUnknownSyscall layout), so a ring-3 ABI
    // server can handle it with one fault reply instead of
    // TCB_ReadRegisters + TCB_WriteRegisters.
    if crate::extension::syscall_delegate::delegated(tid) {
        return crate::extension::syscall_delegate::deliver(tid, scno);
    }
    let nbsend_recv_dest = regs::get(&t.regs, regs::NBSEND_RECV_DEST);
    let a = Args {
        tid, info, length: mi_length(mi_from_word(info)), label: mi_label(info), cptr, reply_cptr, nbsend_recv_dest,
        extra: sched::CapXfer::empty(), is_call: false,
    };
    // easyos extension P1-2: arm a Notification timer (extension syscall,
    // outside seL4's -1..-33 space; strict builds treat it as unknown).
    if sys == crate::extension::timer_notify::SYS_EXT_NTFN_TIMEOUT {
        if !crate::extension::ENABLED {
            handle_unknown_syscall(tid, scno);
            return scno;
        }
        let rc = match cspace::lookup_cap(tid, cptr) {
            Ok((cap, _)) if cap.cap_type() == crate::cap::captype::NOTIFICATION && cap.can_send() => {
                let ntfn_id = cap.notification_ptr();
                let us = regs::get_mr(&sched::task_ref(tid).regs, 0);
                // The timer signal carries the arming cap's badge: the same
                // badge a direct Send on this cap would deliver.
                let r = crate::extension::timer_notify::arm(ntfn_id, us, cap.badge());
                if r == 0 {
                    sched::mcs::set_next_interrupt();
                    sched::request_resched();
                }
                r
            }
            _ => SE_INVALID_CAPABILITY,
        };
        let t = sched::task_mut(tid);
        // Extension syscall result: MR0 = 0 on success, seL4_Error code on
        // failure; msgInfo = empty (length 0).
        regs::set_mr(&mut t.regs, 0, rc);
        regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 0));
        regs::set(&mut t.regs, regs::BADGE_REG, 0);
        return scno;
    }
    // Debug / extension syscalls (seL4 handleUnknownSyscall path).
    match sys {
        // seL4 CONFIG_ENABLE_BENCHMARKS (src/api/syscall.c, src/benchmark/).
        SYS_BENCHMARK_NULL_SYSCALL => {
            // seL4 handle_SysBenchmarkNullSyscall: returns EXCEPTION_NONE with
            // no register changes (a syscall entry/exit calibration marker).
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, 0);
            return scno;
        }
        SYS_BENCHMARK_SET_LOG_BUFFER => {
            // seL4 handle_SysBenchmarkSetLogBuffer: cap = Frame cap (2 MiB).
            let ok = match cspace::lookup_cap(tid, cptr) {
                Ok((cap, _)) => crate::benchmark::set_log_buffer(&cap),
                Err(_) => false,
            };
            if !ok {
                error::set_type(SE_ILLEGAL_OPERATION);
                sched::reply_from_kernel_error(tid);
                sched::task_mut(tid).state = sched::ST_RESTART;
                return scno;
            }
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, SE_NO_ERROR);
            return scno;
        }
        SYS_BENCHMARK_RESET_LOG => {
            // seL4 handle_SysBenchmarkResetLog: requires a log buffer.
            // A user-level buffer has to be set before resetting benchmark.
            if !crate::benchmark::has_log_buffer() {
                error::set_type(SE_ILLEGAL_OPERATION);
                sched::reply_from_kernel_error(tid);
                sched::task_mut(tid).state = sched::ST_RESTART;
                return scno;
            }
            crate::benchmark::reset_log();
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, SE_NO_ERROR);
            return scno;
        }
        SYS_BENCHMARK_FINALIZE_LOG => {
            // seL4 handle_SysBenchmarkFinalizeLog: cap register = final index.
            let n = crate::benchmark::finalize_log();
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, n);
            return scno;
        }
        SYS_DEBUG_PUT_CHAR => {
            // seL4 CONFIG_PRINTING: the debug putchar syscall exists only when
            // printing is enabled; otherwise it is an UnknownSyscall fault.
            if !crate::PRINTING {
                handle_unknown_syscall(tid, sys as u64);
                return scno;
            }
            serial::write_byte(cptr as u8);
            return scno;
        }
        SYS_DEBUG_HALT => {
            if !crate::PRINTING {
                handle_unknown_syscall(tid, sys as u64);
                return scno;
            }
            // Root task (tid 1) exiting is a fatal boot failure: halt the
            // machine. Any other task calling `e::exit` is treated as a
            // service that stopped/failed: deliver an UnknownSyscall fault to
            // its fault handler (init) so the supervisor can reap/restart the
            // service instead of freezing the whole VM (issue #29).
            if tid == 1 {
                serial::write_str("[mk] DebugHalt\n");
                loop { crate::arch::idle_halt(); }
            }
            serial::write_str("[mk] DebugHalt tid=");
            crate::serial::write_u32(tid as u32);
            serial::write_str(" (task stopped, supervised)\n");
            handle_unknown_syscall(tid, scno);
            sched::sync_blk_to_tcb(tid);
            return scno;
        }
        SYS_DEBUG_SNAPSHOT => {
            // seL4 CONFIG_DEBUG_BUILD: SysDebugSnapshot -> debug_capDL():
            // dump the kernel object table and capability map in the capDL
            // `objects { ... }` / `caps { ... }` text format (seL4
            // src/machine/capdl.c) so a userspace capDL extractor can parse it.
            debug_capdl_dump(tid);
            return scno;
        }
        SYS_DEBUG_CAP_IDENTIFY => {
            let out = match cspace::lookup_cap(tid, cptr) {
                Ok((cap, _)) => cap_type_word_cap(&cap),
                Err(_) => 0,
            };
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, out);
            return scno;
        }
        SYS_DEBUG_GET_THREAD_AFFINITY => {
            let cap = match cspace::lookup_cap(tid, cptr) {
                Ok((cap, _)) => cap,
                Err(_) => { crate::arch::arch_halt(); }
            };
            let id = match cap.kind() {
                ObjKind::Tcb(id) => id,
                _ => { crate::arch::arch_halt(); }
            };
            let out = {
                let bound = object::tcb_bound_tid(id);
                if bound > 0 && (bound as usize) < sched::task_count() {
                    sched::task_ref(bound as usize).pref_cpu as u64
                } else { 0 }
            };
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, out);
            return scno;
        }
        SYS_DEBUG_NAME_THREAD => {
            // seL4 SysDebugNameThread: TCB cap; name is at IPC buffer word 1
            // (skip msgInfo), NUL-terminated, max seL4_MsgMaxLength*8 bytes.
            let cap = match cspace::lookup_cap(tid, cptr) {
                Ok((cap, _)) => cap,
                Err(_) => { crate::arch::arch_halt(); }
            };
            let id = match cap.kind() {
                ObjKind::Tcb(id) => id,
                _ => { crate::arch::arch_halt(); }
            };
            let t = sched::task_ref(tid);
            if !ipc_buf::has(t) { crate::arch::arch_halt(); }
            let max = MSG_MAX_LENGTH * 8;
            let mut name = [0u8; MSG_MAX_LENGTH * 8];
            let mut len = 0usize;
            while len < max {
                // seL4: name = (const char *)(lookupIPCBuffer(true, thread) + 1);
                // word 0 is msgInfo, so the name begins at IPC_W_MSG.
                let w = ipc_buf::read(t, IPC_W_MSG + len / 8);
                let b = ((w >> ((len % 8) * 8)) & 0xff) as u8;
                if b == 0 { break; }
                name[len] = b;
                len += 1;
            }
            if len == max { crate::arch::arch_halt(); }
            object::tcb_set_name(id, &name, len);
            return scno;
        }
        SYS_DEBUG_SEND_IPI => {
            // seL4 handle_SysDebugSendIPI (CONFIG_DEBUG_BUILD + SMP): on ARM,
            // target = capRegister, irq = msgInfoRegister; target >
            // CONFIG_MAX_NUM_NODES or irq > 15 halts the kernel; other arches
            // halt ("not supported on this architecture").
            #[cfg(target_arch = "aarch64")]
            {
                let target = cptr;
                let irq = info;
                if crate::arch::irq_trigger_arch(irq, target).is_err() {
                    crate::arch::arch_halt();
                }
                return scno;
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let _ = (cptr, info);
                crate::arch::arch_halt();
            }
        }
        SYS_DEBUG_DUMP_SCHEDULER => {
            // seL4 DebugDumpScheduler (CONFIG_PRINTING): report runnable TCBs.
            crate::serial::write_str("[mk] scheduler dump: tasks=");
            crate::serial::write_u32(sched::task_count() as u32);
            crate::serial::write_str("\n");
            return scno;
        }
        SYS_SET_TLS_BASE => {
            // seL4 Arch_setTLSRegister: non-canonical (x86) returns a syscall
            // error (InvalidArgument(0)); replyFromKernel_error must see a set
            // error (dispatch reset it at entry).
            if !crate::arch::tls_base_valid(cptr) {
                error::set_invalid_argument(0);
                sched::reply_from_kernel_error(tid);
                sched::task_mut(tid).state = sched::ST_RESTART;
                return scno;
            }
            let sanitised = crate::arch::sanitise_register_info(regs::TLS_BASE, cptr, false);
            let t = sched::task_mut(tid);
            t.tls_base = sanitised;
            #[cfg(target_arch = "riscv64")]
            { let i = regs::TLS_BASE as usize; if i < t.regs.len() { t.regs[i] = sanitised; } }
            sched::set_user_fs_base(t.tls_base);
            return scno;
        }
        _ => {}
    }
    // seL4 x86 fastpath (c_traps.c): SysVMEnter (-32) is intercepted only when
    // the current thread has a TCB with a bound VCPU object; otherwise it falls
    // through to the unknown-syscall fault path. On aarch64 there is no
    // SysVMEnter: a thread bound to a VCPU enters the guest directly on the
    // next return to user mode (seL4 ThreadState_RunningVM + restore_vmx /
    // vcpu_restore on switch); SYS_VM_ENTER is therefore an unknown syscall.
    #[cfg(target_arch = "x86_64")]
    if sys == SYS_VM_ENTER {
        let vc = sched::task_ref(tid).vcpu_obj;
        if vc != 0 {
            handle_vm_enter(tid, vc);
            return scno;
        }
    }
    if sys < SYSCALL_MIN || sys > SYSCALL_MAX {
        handle_unknown_syscall(tid, scno);
        sched::request_resched();
        return scno;
    }
    match sys {
        SYS_CALL => {
            handle_invocation(&a, true, true, true, false);
        }
        SYS_SEND => { handle_invocation(&a, false, true, false, false); }
        SYS_NBSEND => { handle_invocation(&a, false, false, false, false); }
        SYS_RECV => { handle_recv(tid, true, true); }
        SYS_WAIT => { handle_recv(tid, true, false); }
        SYS_NB_RECV => { handle_recv(tid, false, true); }
        SYS_NB_WAIT => { handle_recv(tid, false, false); }
        SYS_REPLY_RECV => {
            // seL4 SysReplyRecv: the reply phase is a first-phase invocation
            // (isBlocking=false, so a lookup failure does NOT raise a fault);
            // the receive phase always runs next (A32).
            let ra = Args { cptr: reply_cptr, ..a };
            handle_invocation(&ra, false, false, true, true);
            handle_recv(tid, true, true);
        }
        SYS_NBSEND_RECV => {
            let da = Args { cptr: nbsend_recv_dest, ..a };
            handle_invocation(&da, false, false, true, true);
            handle_recv(tid, true, true);
        }
        SYS_NBSEND_WAIT => {
            let ra = Args { cptr: reply_cptr, ..a };
            handle_invocation(&ra, false, false, true, true);
            handle_recv(tid, true, false);
        }
        SYS_YIELD => { handle_yield(tid); }
        _ => { handle_unknown_syscall(tid, scno); }
    }
    let st = sched::task_ref(tid).state;
    if st == sched::ST_BLOCKED || st == sched::ST_DEAD || st == sched::ST_INACTIVE || st == sched::ST_SUSPENDED
        || sched::take_resched_req() {
        sched::request_resched();
    }
    sched::sync_blk_to_tcb(tid);
    scno
}

/// libsel4/arch_include/x86/sel4/arch/vmenter.h
const SEL4_VMENTER_RESULT_FAULT: u64 = 1;
const SEL4_VMENTER_RESULT_NOTIF: u64 = 0;

fn cap_type_word_cap(cap: &Cap) -> u64 {
    match cap.kind() {
        ObjKind::Empty => 0,                    // null_cap
        ObjKind::Untyped(_) => 2,               // untyped_cap
        ObjKind::Endpoint(_) => 4,              // endpoint_cap
        ObjKind::Notification(_) => 6,          // notification_cap
        ObjKind::Reply(_) => 8,                 // reply_cap
        ObjKind::CNode(_) => 10,                // cnode_cap
        ObjKind::Tcb(_) => 12,                  // thread_cap
        ObjKind::IrqControl => 14,              // irq_control_cap
        ObjKind::IrqHandler(_) => 16,           // irq_handler_cap
        ObjKind::Domain => 20,                  // domain_cap
        ObjKind::SchedContext(_, _) => 22,      // sched_context_cap (MCS)
        ObjKind::SchedControl(_) => 24,         // sched_control_cap (MCS)
        ObjKind::AsidControl => 11,             // asid_control_cap
        ObjKind::AsidPool(_) => 13,             // asid_pool_cap
        ObjKind::Frame(_) => 1,                 // frame_cap
        ObjKind::PageTable(pt_id) => {
            #[cfg(target_arch = "x86_64")]
            {
                // seL4 x86: PT=3, PD=5, PDPT=7 (level 3/2/1), from the cap type.
                let _ = pt_id;
                match object::pagetable_level_from_cap(cap) {
                    Some(1) => 7,
                    Some(2) => 5,
                    _ => 3,
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = pt_id; 3 } // page_table_cap
        }
        #[cfg(target_arch = "x86_64")]
        ObjKind::VSpace(_) => 9,                // pml4_cap
        #[cfg(target_arch = "aarch64")]
        ObjKind::VSpace(_) => 9,                // vspace_cap
        #[cfg(target_arch = "riscv64")]
        ObjKind::VSpace(_) => 3,                // riscv has no separate vspace cap
        #[cfg(target_arch = "x86_64")]
        ObjKind::Vcpu(_) => 21,                 // vcpu_cap
        #[cfg(target_arch = "aarch64")]
        ObjKind::Vcpu(_) => 15,                 // vcpu_cap (riscv has none)
        #[cfg(target_arch = "riscv64")]
        ObjKind::Vcpu(_) => 0,                  // seL4 riscv has no vcpu cap type
        ObjKind::EptPml4(_) => 29,              // ept_pml4_cap
        ObjKind::EptPdpt(_) => 27,              // ept_pdpt_cap
        ObjKind::EptPd(_) => 25,                // ept_pd_cap
        ObjKind::EptPt(_) => 23,                // ept_pt_cap
        ObjKind::IoPortControl => 31,           // io_port_control_cap
        ObjKind::IoPort(_) => 19,               // io_port_cap
        ObjKind::IoPageTable(_) => 17,          // io_page_table_cap
        ObjKind::IOSpace(_) => 15,              // io_space_cap
        ObjKind::Zombie(_) => 18,               // zombie_cap
    }
}

/// seL4 `debug_capDL` (CONFIG_DEBUG_BUILD | CONFIG_PRINTING): print the
/// kernel objects and the capability map in capDL text format. Root/idle TCBs
/// are skipped like seL4's `print_objects`/`print_caps`.
fn debug_capdl_dump(tid: usize) {
    let mut w = crate::serial::write_str;
    w("[capdl] arch ");
    #[cfg(target_arch = "x86_64")] w("x86_64");
    #[cfg(target_arch = "aarch64")] w("aarch64");
    #[cfg(target_arch = "riscv64")] w("riscv64");
    w("\nobjects {\n");
    // Untyped regions (the untyped object is the memory region itself).
    object::for_each_live_object(|id, ty, frame, mmio_len, _dev| {
        let name = object::obj_type_name(ty);
        w("0x"); crate::serial::write_hex(id);
        w("_"); w(name);
        w(" = "); w(name);
        if ty == object::ObjType::Tcb {
            // tcb_t debug attributes: ipc buffer, restart PC, SP, prio, mcp, dom.
            let (va, ip, sp, prio, mcp, dom) = (object::tcb_ipcbuf_va(id),
                object::tcb_regs(id)[crate::regs::FAULT_IP], object::tcb_regs(id)[crate::regs::SP],
                object::tcb_prio(id), object::tcb_mcp(id), object::tcb_domain(id));
            w(" (addr: 0x"); crate::serial::write_hex(va);
            w(", ip: 0x"); crate::serial::write_hex(ip);
            w(", sp: 0x"); crate::serial::write_hex(sp);
            w(", prio: "); crate::serial::write_u32(prio as u32);
            w(", max_prio: "); crate::serial::write_u32(mcp as u32);
            w(", dom: "); crate::serial::write_u32(dom as u32);
            w(")");
        } else if ty == object::ObjType::SchedContext {
            let (b, p) = object::sc_config(id).unwrap_or((0, 0));
            w(" (period: "); crate::serial::write_u64(crate::clock::ticks_to_us(p));
            w(" us, budget: "); crate::serial::write_u64(crate::clock::ticks_to_us(b));
            w(" us)");
        } else if ty == object::ObjType::CNode {
            w(" ("); crate::serial::write_u32(object::cnode_radix(id).unwrap_or(0) as u32);
            w(" bits)");
        } else if ty == object::ObjType::Frame {
            w(" (size: 0x"); crate::serial::write_hex(mmio_len);
            w(", paddr: 0x"); crate::serial::write_hex(frame); w(")");
        }
        w("\n");
    });
    w("}\ncaps {\n");
    // Per-TCB capability slots: CSpace root slots, VSpace/IPC buffer/fault
    // endpoint, plus the TCB's own CNode table.
    for t in 1..sched::task_count() {
        let tcb_id = sched::task_ref(t).tcb_obj;
        if tcb_id == 0 { continue; }
        if t == tid { /* root task: still printed like seL4's non-idle TCBs */ }
        w("0x"); crate::serial::write_hex(tcb_id); w("_tcb {\n");
        let caps = sched::task_caps(t);
        for sl in 0..caps.capacity() {
            if let Some(c) = caps.get(sl) {
                if c.is_null() { continue; }
                w("0x"); crate::serial::write_hex(sl as u64);
                w(": "); debug_capdl_cap(c); w("\n");
            }
        }
        w("}\n");
    }
    w("}\n");
    w("irq maps {\n}\n");
}

/// Print one capability in capDL syntax (seL4 `print_cap`).
fn debug_capdl_cap(c: crate::cap::Cap) {
    use crate::cap::ObjKind;
    let w = crate::serial::write_str;
    match c.kind() {
        ObjKind::Empty => w("null"),
        ObjKind::Untyped(id) => {
            w("0x"); crate::serial::write_hex(id); w("_untyped");
        }
        ObjKind::Endpoint(id) => {
            w("0x"); crate::serial::write_hex(id); w("_ep (");
            if c.can_receive() { w("R"); }
            if c.can_send() { w("W"); }
            if c.can_grant() { w("G"); }
            if c.can_grant_reply() { w("P"); }
            if c.badge() != 0 { w(", badge: "); crate::serial::write_u64(c.badge()); }
            w(")");
        }
        ObjKind::Notification(id) => {
            w("0x"); crate::serial::write_hex(id); w("_notification (");
            if c.can_receive() { w("R"); }
            if c.can_send() { w("W"); }
            if c.badge() != 0 { w(", badge: "); crate::serial::write_u64(c.badge()); }
            w(")");
        }
        ObjKind::Reply(id) => { w("0x"); crate::serial::write_hex(id); w("_reply"); }
        ObjKind::Tcb(id) => { w("0x"); crate::serial::write_hex(id); w("_tcb"); }
        ObjKind::CNode(id) => {
            w("0x"); crate::serial::write_hex(id); w("_cnode (guard: ");
            crate::serial::write_u64(c.cnode_guard()); w(", guard_size: ");
            crate::serial::write_u64(c.cnode_guard_size() as u64); w(")");
        }
        ObjKind::SchedContext(id, _) => { w("0x"); crate::serial::write_hex(id); w("_sc"); }
        ObjKind::SchedControl(core) => { crate::serial::write_u32(core as u32); w("_sched_control"); }
        ObjKind::IrqControl => w("irq_control"),
        ObjKind::IrqHandler(id) => { w("0x"); crate::serial::write_hex(id); w("_irq"); }
        ObjKind::AsidControl => w("asid_control"),
        ObjKind::AsidPool(id) => { w("0x"); crate::serial::write_hex(id); w("_asid_pool"); }
        ObjKind::Frame(id) => { w("0x"); crate::serial::write_hex(id); w("_frame"); }
        ObjKind::PageTable(id) => { w("0x"); crate::serial::write_hex(id); w("_pt"); }
        ObjKind::VSpace(id) => { w("0x"); crate::serial::write_hex(id); w("_vspace"); }
        ObjKind::Vcpu(id) => { w("0x"); crate::serial::write_hex(id); w("_vcpu"); }
        ObjKind::EptPml4(id) => { w("0x"); crate::serial::write_hex(id); w("_ept_pml4"); }
        ObjKind::EptPdpt(id) => { w("0x"); crate::serial::write_hex(id); w("_ept_pdpt"); }
        ObjKind::EptPd(id) => { w("0x"); crate::serial::write_hex(id); w("_ept_pd"); }
        ObjKind::EptPt(id) => { w("0x"); crate::serial::write_hex(id); w("_ept_pt"); }
        ObjKind::IoPort(id) => { w("0x"); crate::serial::write_hex(id); w("_io_port"); }
        ObjKind::IoPageTable(id) => { w("0x"); crate::serial::write_hex(id); w("_iopt"); }
        ObjKind::IOSpace(id) => { w("0x"); crate::serial::write_hex(id); w("_io_space"); }
        ObjKind::Domain => w("domain"),
        ObjKind::IoPortControl => w("io_port_control"),
        ObjKind::Zombie(id) => { w("0x"); crate::serial::write_hex(id); w("_zombie"); }
    }
}

fn handle_yield(tid: usize) {
    // seL4 MCS handleYield: chargeBudget(head.rAmount) consumes the current
    // refill (sporadic) or keeps a round-robin thread runnable; the scheduler
    // then picks the next thread (the yielder goes to the back of the queue).
    sched::yield_budget(tid);
    sched::request_resched();
}

/// seL4 `SysVMEnter` (x86 VTX): enter the guest bound to the current thread's
/// VCPU, then copy the exit information into the message registers per
/// libsel4/arch/x86/sel4/arch/vmenter.h. x86_64 only (aarch64/riscv have no
/// SysVMEnter syscall; the caller is cfg-gated to x86_64).
#[cfg(target_arch = "x86_64")]
fn handle_vm_enter(tid: usize, vcpu_obj: u64) {
    let h = match object::vcpu_handle(vcpu_obj) { Some(h) => h, _ => {
        // No VCPU (VTX unavailable): treat as an unknown syscall.
        handle_unknown_syscall(tid, SYS_VM_ENTER as u64);
        return;
    }};
    // seL4 c_traps.c slowpath: vcpu_update_state_sysvmenter reads MR0..MR2.
    let eip = get_arg(tid, 0);
    let ppc = get_arg(tid, 1);
    let int_info = get_arg(tid, 2);
    crate::vmm::prepare_vmenter(h, eip, ppc, int_info);

    // seL4: a pending bound-notification signal is returned BEFORE entering the
    // guest (result NOTIF, msgInfo = 0, badge = notification badge, MR0..2 kept).
    let tcb_id = sched::task_ref(tid).tcb_obj;
    let bound = if tcb_id != 0 { object::tcb_bound_ntfn(tcb_id) } else { 0 };
    if bound != 0 && object::notification_state(bound) == object::NTFN_ACTIVE {
        let t = sched::task_mut(tid);
        let badge = object::notification_take_active(bound).unwrap_or(0);
        regs::set(&mut t.regs, regs::BADGE_REG, badge);
        // seL4 slowpath on notification return: leave the caller's MR0..2
        // untouched and set raw msgInfoRegister = SEL4_VMENTER_RESULT_NOTIF (0).
        regs::set(&mut t.regs, regs::MSGINFO_REG, SEL4_VMENTER_RESULT_NOTIF);
        t.state = sched::ST_RUNNABLE;
        return;
    }

    // seL4 ThreadState_RunningVM while the guest executes; an async
    // notification on the bound notification preempts at the next VM exit.
    sched::task_mut(tid).state = sched::ST_RUNNING_VM;
    // seL4 `handleVmexit` (src/arch/x86/object/vcpu.c): a VM exit with basic
    // reason 1 (EXTERNAL_INTERRUPT) is NOT returned to the ring-3 VMM — the
    // kernel services the pending host interrupt (handleInterruptEntry /
    // receivePendingIRQ), then VMRESUMEs into the guest (restore_user_context
    // sees ThreadState_RunningVM and restore_vmx). easyos enters the guest
    // synchronously inside SYS_VM_ENTER, so the equivalent is: open a short
    // interrupt window so the pending IRQ is taken through the IDT and
    // EOI'd, then re-enter with the preserved VMCS guest state. A bound
    // notification still preempts (VMCheckBoundNotification).
    let mut r;
    let mut ext_irq_retries = 0u32;
    loop {
        r = crate::vmm::run(h);
        if r != Some(1) { break; }
        // VMCheckBoundNotification: a bound notification preempts before the
        // pending interrupt is serviced (seL4 handleVmexit returns to
        // restore_user_context -> VMCheckBoundNotification).
        if bound != 0 && object::notification_state(bound) == object::NTFN_ACTIVE { break; }
        // seL4: `reason == EXTERNAL_INTERRUPT` -> the kernel takes the pending
        // interrupt (not the ring-3 VMM). Open a short interrupt window so the
        // pending IRQ is handled through the IDT (and EOI'd), then re-enter.
        crate::cpu::enable_interrupts();
        for _ in 0..32 { core::hint::spin_loop(); }
        crate::cpu::disable_interrupts();
        ext_irq_retries += 1;
        if ext_irq_retries >= 64 { break; }
        // The interrupt handling may have changed the thread state (fault
        // delivery / block) or requested a reschedule: do not re-enter the
        // guest in that case — return with the exit information as usual.
        if sched::task_ref(tid).state != sched::ST_RUNNING_VM { break; }
    }
    // VMCheckBoundNotification: if a notification became Active while the VM
    // was running, return to user with the NOTIF result (badge set, MR0..2
    // untouched, raw msgInfo = 0) instead of a VM-exit fault.
    if bound != 0 && object::notification_state(bound) == object::NTFN_ACTIVE {
        let t = sched::task_mut(tid);
        let badge = object::notification_take_active(bound).unwrap_or(0);
        regs::set(&mut t.regs, regs::BADGE_REG, badge);
        regs::set(&mut t.regs, regs::MSGINFO_REG, SEL4_VMENTER_RESULT_NOTIF);
        t.state = sched::ST_RUNNABLE;
        return;
    }
    let t = sched::task_mut(tid);
    let vmfail = matches!(r, None) || r == Some(crate::vmm::VMFAIL) || r == Some(u64::MAX);
    // seL4 setMRs_vmexit: MR0..2 always carry guest RIP / primary controls /
    // entry interruption-info; the fault fields follow in MR3..MR24.
    let mut vals = [0u64; 25];
    vals[0] = crate::vmm::guest_rip(h).unwrap_or(eip);
    vals[1] = crate::vmm::guest_primary_controls(h).unwrap_or(ppc);
    vals[2] = crate::vmm::guest_entry_int_info(h).unwrap_or(int_info);
    if vmfail {
        // seL4 handleVmEntryFail: handleVmxFault(-1, -1).
        vals[3] = u64::MAX;
        vals[4] = u64::MAX;
    } else {
        vals[3] = crate::vmm::exit_reason(h).unwrap_or(0);
        vals[4] = crate::vmm::exit_qual(h).unwrap_or(0);
    }
    vals[5] = crate::vmm::exit_instruction_len(h).unwrap_or(0);
    vals[6] = crate::vmm::fault_gpa(h).unwrap_or(0);
    vals[7] = crate::vmm::guest_rflags(h).unwrap_or(0);
    vals[8] = crate::vmm::guest_int_state(h).unwrap_or(0);
    vals[9] = crate::vmm::guest_cr3(h).unwrap_or(0);
    let gprs = crate::vmm::read_guest_gprs(h);
    for i in 0..15 { vals[10 + i] = gprs[i]; }
    for (i, &v) in vals.iter().enumerate() {
        if i < 4 { regs::set_mr(&mut t.regs, i, v); }
        else if ipc_buf::has(t) { ipc_buf::write(t, IPC_W_MSG + i, v); }
    }
    regs::set(&mut t.regs, regs::BADGE_REG, 0);
    // msgInfo = SEL4_VMENTER_RESULT_FAULT (seL4 handleVmxFault).
    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(SEL4_VMENTER_RESULT_FAULT, 0, 0, 25));
    t.state = sched::ST_RUNNABLE;
}

/// seL4 `handleUnknownSyscall`: deliver an UnknownSyscall fault to the thread's
/// fault handler.
fn handle_unknown_syscall(tid: usize, scno: u64) {
    let t = sched::task_mut(tid);
    t.fault = object::FaultInfo { ty: FAULT_UNKNOWN_SYSCALL, syscall_number: scno, ..object::FaultInfo::null() };
    t.lookup_fault = error::LookupFault::none();
    handle_fault(tid);
}

/// seL4 `handleFault`: send the fault IPC to the thread's fault endpoint.
fn handle_fault(tid: usize) {
    let (cap, can_donate) = {
        let t = sched::task_ref(tid);
        // seL4 faulthandler.c: sendFaultIPC(canDonate = tcbSchedContext != NULL),
        // i.e. the faulting thread donates its SC if it has one (including a
        // round-robin SC whose period is represented as 0).
        let sc = t.sc_obj;
        (sched::task_fault_cap(tid), sc != 0 && object::sc_live(sc))
    };
    if let ObjKind::Endpoint(ep_id) = cap.kind() {
        if cap.can_send() && (cap.can_grant() || cap.can_grant_reply()) {
            // seL4 sendFaultIPC: sendIPC(true, /*do_call=*/false, badge,
            // canGrant, canGrantReply, canDonate, ...). The faulted thread
            // still blocks in BlockedOnReply because its fault is non-null;
            // do_call=false avoids the Call-specific path (A31).
            sched::task_mut(tid).faulting = true;
            sched::send_ipc(true, false, cap.badge(), cap.can_grant(), cap.can_grant_reply(),
                            can_donate, tid, ep_id);
            return;
        }
    }
    // No valid fault handler: the thread becomes inactive (seL4 ThreadState_Inactive).
    sched::task_mut(tid).state = sched::ST_INACTIVE;
}

/// seL4 `handleInvocation`.
fn handle_invocation(a: &Args, is_call: bool, is_blocking: bool, can_donate: bool, first_phase: bool) {
    let tid = a.tid;
    // seL4 handleInvocation: on lookup failure the CapFault is only delivered
    // when isBlocking; in a first-phase invocation (SysReplyRecv/NBSendRecv)
    // isBlocking is false, so no fault is recorded and the following receive
    // phase still runs (A32).
    let (cap, slot) = match cspace::lookup_cap(tid, a.cptr) {
        Ok(v) => v,
        Err(lf) => {
            if !first_phase {
                let t = sched::task_mut(tid);
                t.fault = object::FaultInfo { ty: FAULT_CAP, addr: a.cptr, ..object::FaultInfo::null() };
                t.lookup_fault = lf;
                if is_blocking { handle_fault(tid); }
            }
            return;
        }
    };
    // seL4 handleInvocation: extra CPtrs are always resolved (a bad CPtr is a
    // CapFault); only the transfer phase checks `canGrant` before sending them.
    let extra = match sched::lookup_extra_caps(tid, a.info) {
        Ok(x) => x,
        Err((bad_cptr, _)) => {
            if !first_phase {
                // seL4 tcb.c lookupExtraCaps: CapFault address is the failing extra CPtr.
                let t = sched::task_mut(tid);
                t.fault = object::FaultInfo { ty: FAULT_CAP, addr: bad_cptr, ..object::FaultInfo::null() };
                t.lookup_fault = error::get_lookup_fault();
                if is_blocking { handle_fault(tid); }
            }
            return;
        }
    };
    let mut length = a.length;
    if length > regs::MSG_REGS.len() as u64 && !ipc_buf::has(sched::task_ref(tid)) {
        length = regs::MSG_REGS.len() as u64;
    }
    let a = Args { extra, is_call, ..*a };
    let res = decode_invocation(&a, cap, slot, length, is_blocking, can_donate, first_phase);
    match res {
        Ok(()) => {}
        Err(err) => {
            error::set_type(err);
            if is_call {
                sched::reply_from_kernel_error(tid);
            }
            // seL4 syscall error leaves the thread state untouched (Running
            // stays Running); only a runnable thread becomes Restart.
            let t = sched::task_mut(tid);
            if t.state == sched::ST_RUNNABLE || t.state == sched::ST_RESTART {
                t.state = sched::ST_RESTART;
            }
        }
    }
    if sched::task_ref(tid).state == sched::ST_BLOCKED {
        sched::request_resched();
    }
}

/// Send the empty success reply for an invocation that returned without an
/// explicit reply (called by decoders through `complete_invocation`).
pub(crate) fn complete_invocation_success(tid: usize, is_call: bool) {
    if is_call {
        sched::reply_from_kernel_success_empty(tid);
    }
    // seL4: a completed invocation enters ThreadState_Restart (the thread
    // resumes at its restart PC on the next schedule).
    let t = sched::task_mut(tid);
    if t.state == sched::ST_RUNNABLE || t.state == sched::ST_RESTART {
        t.state = sched::ST_RESTART;
    } else if t.state == sched::ST_BLOCKED && t.blk_kind == sched::BLK_NONE {
        t.state = sched::ST_RESTART;
    }
}

/// seL4 `handleRecv`.
fn handle_recv(tid: usize, is_blocking: bool, can_reply: bool) {
    let cptr = regs::get(&sched::task_ref(tid).regs, regs::CAP_REG);
    let (cap, _) = match cspace::lookup_cap(tid, cptr) {
        Ok(v) => v,
        Err(lf) => {
            let t = sched::task_mut(tid);
            t.fault = object::FaultInfo { ty: FAULT_CAP, addr: cptr, in_receive_phase: true, ..object::FaultInfo::null() };
            t.lookup_fault = lf;
            handle_fault(tid);
            return;
        }
    };
    match cap.kind() {
        ObjKind::Endpoint(ep_id) => {
            if !cap.can_receive() {
                let t = sched::task_mut(tid);
                t.fault = object::FaultInfo { ty: FAULT_CAP, addr: cptr, in_receive_phase: true, ..object::FaultInfo::null() };
                t.lookup_fault = error::LookupFault::missing_capability(0);
                handle_fault(tid);
                return;
            }
            let mut reply_obj = 0u64;
            if can_reply {
                let rcptr = regs::get(&sched::task_ref(tid).regs, regs::REPLY_REG);
                match cspace::lookup_cap(tid, rcptr) {
                    Ok((rcap, _)) => {
                        if let ObjKind::Reply(rid) = rcap.kind() { reply_obj = rid; }
                        else {
                            let t = sched::task_mut(tid);
                            t.fault = object::FaultInfo { ty: FAULT_CAP, addr: rcptr, in_receive_phase: true, ..object::FaultInfo::null() };
                            t.lookup_fault = error::LookupFault::missing_capability(0);
                            handle_fault(tid);
                            return;
                        }
                    }
                    Err(lf) => {
                        let t = sched::task_mut(tid);
                        t.fault = object::FaultInfo { ty: FAULT_CAP, addr: rcptr, in_receive_phase: true, ..object::FaultInfo::null() };
                        t.lookup_fault = lf;
                        handle_fault(tid);
                        return;
                    }
                }
            }
            sched::receive_ipc(tid, ep_id, is_blocking, reply_obj, cap.can_grant());
        }
        ObjKind::Notification(ntfn_id) => {
            let bound = object::notification_bound_tcb(ntfn_id);
            if !cap.can_receive() || (bound >= 0 && bound as usize != tid) {
                let t = sched::task_mut(tid);
                t.fault = object::FaultInfo { ty: FAULT_CAP, addr: cptr, in_receive_phase: true, ..object::FaultInfo::null() };
                t.lookup_fault = error::LookupFault::missing_capability(0);
                handle_fault(tid);
                return;
            }
            sched::receive_signal(tid, ntfn_id, is_blocking);
        }
        _ => {
            let t = sched::task_mut(tid);
            t.fault = object::FaultInfo { ty: FAULT_CAP, addr: cptr, in_receive_phase: true, ..object::FaultInfo::null() };
            t.lookup_fault = error::LookupFault::missing_capability(0);
            handle_fault(tid);
        }
    }
}

/// seL4 `decodeInvocation`: dispatch on capability type.
#[allow(clippy::too_many_arguments)]
fn decode_invocation(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64,
    is_blocking: bool, can_donate: bool, first_phase: bool,
) -> Result<(), u64> {
    let tid = a.tid;
    let is_call = a.is_call;
    match cap.kind() {
        ObjKind::Empty => {
            error::set_invalid_capability(0);
            Err(SE_INVALID_CAPABILITY)
        }
        ObjKind::Endpoint(ep_id) => {
            if !cap.can_send() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            sched::send_ipc(is_blocking, is_call, cap.badge(), cap.can_grant(), cap.can_grant_reply(),
                            can_donate, tid, ep_id);
            Ok(())
        }
        ObjKind::Notification(ntfn_id) => {
            if !cap.can_send() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            object::notify_signal(ntfn_id, cap.badge());
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            if is_call { sched::reply_from_kernel_success_empty(tid); }
            Ok(())
        }
        ObjKind::Reply(reply_id) => {
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            // seL4 performInvocation_Reply (MCS): grant = replyTCB.replyCanGrant,
            // recorded from the receiver's endpoint cap when it called Recv.
            let grant = object::reply_obj_can_grant(reply_id);
            if let Some(w) = sched::do_reply_transfer(tid, reply_id, grant) {
                sched::possible_switch_to(w);
            }
            Ok(())
        }
        ObjKind::Tcb(tcb_id) => {
            if first_phase {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            decode_tcb_invocation(a, tcb_id, slot, length, is_call)
        }
        ObjKind::Domain => {
            if first_phase { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            decode_domain_invocation(a, length)
        }
        ObjKind::CNode(_) => {
            if first_phase { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            decode_cnode_invocation(a, cap, length)
        }
        ObjKind::Untyped(_) => {
            decode_untyped_invocation(a, cap, slot, length)
        }
        ObjKind::IrqControl => {
            decode_irq_control_invocation(a, slot, length)
        }
        ObjKind::IrqHandler(irq_id) => {
            decode_irq_handler_invocation(a, irq_id)
        }
        ObjKind::SchedControl(core) => {
            decode_sched_control_invocation(a, core, length)
        }
        ObjKind::SchedContext(sc_id, _) => {
            decode_sched_context_invocation(a, sc_id, is_call)
        }
        ObjKind::AsidControl => {
            decode_asid_control_invocation(a, length)
        }
        ObjKind::AsidPool(pool_id) => {
            decode_asid_pool_invocation(a, pool_id)
        }
        ObjKind::Frame(_) => {
            decode_frame_invocation(a, cap, slot, length, is_call)
        }
        ObjKind::PageTable(pt_id) => {
            decode_pagetable_invocation(a, pt_id, slot, length)
        }
        ObjKind::VSpace(vs_id) => {
            decode_vspace_invocation(a, vs_id, length, slot)
        }
        ObjKind::Vcpu(vcpu_id) => {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            { decode_vcpu_invocation(a, vcpu_id, length, is_call) }
            #[cfg(target_arch = "riscv64")]
            { let _ = (vcpu_id, length, is_call); Err(SE_ILLEGAL_OPERATION) }
        }
        ObjKind::IoPortControl => {
            decode_ioport_control_invocation(a, length)
        }
        ObjKind::IoPort(io_id) => {
            decode_ioport_invocation(a, io_id, cap, length)
        }
        ObjKind::EptPml4(_) | ObjKind::EptPdpt(_) | ObjKind::EptPd(_) | ObjKind::EptPt(_) => {
            decode_ept_invocation(a, cap, slot, length)
        }
        ObjKind::IoPageTable(io_id) => {
            decode_iopagetable_invocation(a, io_id, slot, length)
        }
        ObjKind::Zombie(_) => { error::set_invalid_capability(0); Err(SE_INVALID_CAPABILITY) },
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

// ---------------------------------------------------------------------------
// Untyped
// ---------------------------------------------------------------------------

fn decode_untyped_invocation(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if a.label as u32 != INV_UNTYPEDRETYPE {
        return Err(SE_ILLEGAL_OPERATION);
    }
    if length < 6 || extra.n == 0 {
        return Err(SE_TRUNCATED_MESSAGE);
    }
    let new_type = get_arg(tid, 0);
    let user_obj_size = get_arg(tid, 1);
    let node_index = get_arg(tid, 2);
    let node_depth = get_arg(tid, 3);
    let node_offset = get_arg(tid, 4);
    let num_objects = get_arg(tid, 5);
    if new_type >= OT_OBJECT_TYPE_COUNT {
        error::set_invalid_argument(0);
        return Err(SE_INVALID_ARGUMENT);
    }
    // seL4 decodeUntypedInvocation checks userObjSize >= wordBits BEFORE
    // calling getObjectSize (so the object-size computation never sees an
    // out-of-range shift).
    if user_obj_size >= 64 {
        error::set_range_error(0, MAX_UNTYPED_BITS as u64);
        return Err(SE_RANGE_ERROR);
    }
    let object_size = match object::object_size_bits(new_type, user_obj_size) {
        Some(b) => b,
        None => { error::set_invalid_argument(0); return Err(SE_INVALID_ARGUMENT); }
    };
    if object_size > MAX_UNTYPED_BITS {
        error::set_range_error(0, MAX_UNTYPED_BITS as u64);
        return Err(SE_RANGE_ERROR);
    }
    if new_type == OT_CAP_TABLE && user_obj_size == 0 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }

    if new_type == OT_UNTYPED && user_obj_size < MIN_UNTYPED_BITS as u64 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if new_type == OT_SCHED_CONTEXT && user_obj_size < MIN_SCHED_CONTEXT_BITS as u64 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    // Destination CNode.
    let root_cap = extra.caps[0];
    let node_cap = if node_depth == 0 {
        root_cap
    } else {
        let s = cspace::lookup_target_slot(tid, root_cap, node_index, node_depth)?;
        s.cap(tid)
    };
    let node_id = match node_cap.kind() {
        ObjKind::CNode(id) => id,
        _ => {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(node_depth));
            return Err(SE_FAILED_LOOKUP);
        }
    };
    let node_radix = node_cap.radix() as u64;
    let node_size = 1u64 << node_radix;
    if node_offset > node_size - 1 {
        error::set_range_error(0, node_size - 1);
        return Err(SE_RANGE_ERROR);
    }
    if num_objects < 1 || num_objects > RETYPE_FAN_OUT_LIMIT {
        error::set_range_error(1, RETYPE_FAN_OUT_LIMIT);
        return Err(SE_RANGE_ERROR);
    }
    if num_objects > node_size - node_offset {
        error::set_range_error(1, node_size - node_offset);
        return Err(SE_RANGE_ERROR);
    }
    // Destination slots must all be empty.
    {
        let ct = cspace::cnode_table_ref(tid, node_id).ok_or(SE_FAILED_LOOKUP)?;
        for i in node_offset..node_offset + num_objects {
            if !ct.is_empty(i as usize) { return Err(SE_DELETE_FIRST); }
        }
    }
    let untyped_id = match cap.kind() { ObjKind::Untyped(id) => id, _ => return Err(SE_INVALID_CAPABILITY) };
    // seL4 decodeUntypedInvocation: the untyped's base is the capability's
    // capPtr and its extent is 1 << capBlockSize (no global table).
    let base = cap.untyped_ptr();
    let device = cap.is_device();
    let block_size = cap.block_size() as u32;
    let len = 1u64 << block_size;
    // seL4 decodeUntypedInvocation: ensureNoChildren on the invoking untyped
    // cap's MDB slot (no reset if derived caps exist).
    let has_children = cspace::cte_has_children(tid, slot);
    let prev_free = cap.free_index();
    let reset = !has_children;
    let free_index = if reset { 0 } else { prev_free };
    let untyped_free = (1u64 << block_size).saturating_sub(free_index);
    if (untyped_free >> object_size) < num_objects {
        error::set_not_enough_memory(untyped_free);
        return Err(SE_NOT_ENOUGH_MEMORY);
    }
    let is_frame_type = {
        #[cfg(target_arch = "x86_64")]
        { matches!(new_type, OT_X64_HUGE_PAGE | OT_X86_4K | OT_X86_LARGE_PAGE) }
        #[cfg(target_arch = "aarch64")]
        { matches!(new_type, OT_ARM_HUGE_PAGE | OT_ARM_SMALL_PAGE | OT_ARM_LARGE_PAGE) }
        #[cfg(target_arch = "riscv64")]
        { matches!(new_type, OT_RISCV_GIGA_PAGE | OT_RISCV_4K_PAGE | OT_RISCV_MEGA_PAGE) }
    };
    // seL4: a device untyped may only be retyped into frames or a child
    // untyped (seL4_UntypedObject); other kernel objects are rejected.
    if device && !is_frame_type && new_type != OT_UNTYPED {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if reset {
        // seL4 resetUntypedCap: the cap has no children, so its recorded
        // freeIndex (byte offset into the region) is the already-used prefix
        // that must be cleared before creating new objects. Device memory is
        // never written.
        if !device {
            let used = prev_free.min(len);
            if used > 0 {
                let bytes = used as usize;
                const CHUNK: usize = 64 * 1024;
                let mut off = 0usize;
                while off < bytes {
                    let n = core::cmp::min(CHUNK, bytes - off);
                    object::fast_zero(base + off as u64, n);
                    off += n;
                    if off < bytes { crate::sched::preempt_point(); }
                }
            }
        }
    }
    let obj_size_bytes = 1u64 << object_size;
    let aligned = (free_index + obj_size_bytes - 1) & !(obj_size_bytes - 1);
    let mut cur = aligned;
    let mut made = 0u64;
    for i in 0..num_objects {
        let addr = base + cur;
        if cur + obj_size_bytes > len {
            if made == 0 {
                error::set_not_enough_memory(len.saturating_sub(cur));
                return Err(SE_NOT_ENOUGH_MEMORY);
            }
            break;
        }
        // seL4 createNewObjects does NOT clear object memory: the untyped
        // memory is zero from boot, and resetUntypedCap already cleared the
        // used prefix above when the untyped had no children; when it had
        // children the new objects come from never-used memory beyond the
        // free index. Re-zeroing here was a redundant pass over every new
        // object (4 KiB frame / 1 KiB TCB) on every retype.
        let (oid, kind) = match object::retype_one(new_type, addr, user_obj_size, device) {
            Some(v) => v,
            None => {
                let left = (1u64 << block_size).saturating_sub(cur);
                error::set_not_enough_memory(left);
                return Err(SE_NOT_ENOUGH_MEMORY);
            }
        };
        // seL4 Arch_createObject(PageTable/PageDirectory/PDPT): the capability
        // type encodes the table level (x86 page_table_cap / page_directory_cap
        // / pdpt_cap); no level is stored in the object.
        let new_cap = match kind {
            #[cfg(target_arch = "x86_64")]
            ObjKind::PageTable(id) => match new_type {
                OT_X86_PAGE_TABLE => Cap::page_table(id, 3, false, 0, 0),
                OT_X86_PAGE_DIRECTORY => Cap::page_table(id, 2, false, 0, 0),
                OT_X86_PDPT => Cap::page_table(id, 1, false, 0, 0),
                _ => Cap::from_kind(kind),
            },
            _ => Cap::from_kind(kind),
        };
        let new_cap = match new_cap.cap_type() {
            crate::cap::captype::SCHED_CONTEXT => new_cap.sched_context_set_size_bits(user_obj_size as u8),
            crate::cap::captype::UNTYPED => new_cap.set_block_size_device(user_obj_size as u8, device),
            crate::cap::captype::CNODE => new_cap.set_radix_guard_size(user_obj_size as u8, 0, 0),
            crate::cap::captype::FRAME => new_cap
                .frame_set_size(object::frame_cap_size_index(new_type) as u64)
                .frame_set_is_device(device),
            _ => new_cap,
        };
        let dest = cspace::SlotRef { cnode_id: node_id, index: (node_offset + i) as usize };
        if !dest.is_empty(tid) {
            let _ = object::destroy(oid);
            return Err(SE_DELETE_FIRST);
        }
        // seL4 createNewObjects -> insertNewCap: the new object cap is an MDB
        // child of the parent untyped cap (revocation subtree).
        cspace::cte_insert_new(tid, slot, dest, new_cap);
        cur += obj_size_bytes;
        made += 1;
    }
    // Update the untyped capability's free index in the invoking slot.
    let uc = cap.set_free_index(cur);
    cspace::cte_set_cap(tid, slot, uc);
    if !has_children {
        // Register the original untyped as parent for future revocations.
        let _ = untyped_id;
    }
    complete_invocation_success(tid, a.is_call);
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    Ok(())
}

// ---------------------------------------------------------------------------
// CNode
// ---------------------------------------------------------------------------

fn decode_cnode_invocation(a: &Args, cap: Cap, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    let label = a.label as u32;
    if label < INV_CNODEREVOKE || label > INV_CNODEROTATE {
        return Err(SE_ILLEGAL_OPERATION);
    }
    if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
    let index = get_arg(tid, 0);
    let depth = get_arg(tid, 1);
    let dest_slot = cspace::lookup_target_slot(tid, cap, index, depth)?;
    match label {
        INV_CNODEREVOKE => {
            let c = dest_slot.cap(tid);
            // seL4 cteRevoke on an untyped cap: reclaim every child object
            // carved from this untyped and reset its free index so the whole
            // region can be retyped again (cteRevoke on an untyped finalises
            // the descendants via resetUntypedCap).
            if let ObjKind::Untyped(_) = c.kind() {
                // seL4 cteRevoke on an untyped cap: cteRevoke walks the MDB
                // derivation subtree and deletes every descendant capability
                // (finalising objects whose last cap is removed). The free
                // index is reset lazily on the next Retype (resetUntypedCap
                // when the cap has no children).
                let _ = object::revoke_cap_subtree(tid, dest_slot);
            } else {
                // seL4 cteRevoke -> cteDelete -> finaliseSlot: after clearing
                // the derivation subtree, any object whose last capability was
                // removed is finalised immediately (frames freed, waiters
                // cancelled, TCBs prepared).
                let _ = object::revoke_and_finalise(tid, dest_slot);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_CNODEDELETE => {
            delete_slot(tid, dest_slot);
            let st = sched::task_ref(tid).state;
            if st != sched::ST_DEAD && st != sched::ST_INACTIVE {
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
            }
            Ok(())
        }
        INV_CNODECANCELBADGEDSENDS => {
            let c = dest_slot.cap(tid);
            // seL4 hasCancelSendRights: Endpoint cap with Send+Receive+Grant+
            // GrantReply rights; anything else is IllegalOperation.
            if let ObjKind::Endpoint(ep_id) = c.kind() {
                if !(c.can_send() && c.can_receive() && c.can_grant() && c.can_grant_reply()) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if c.badge() != 0 { sched::cancel_badged_sends(ep_id, c.badge()); }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            } else {
                Err(SE_ILLEGAL_OPERATION)
            }
        }
        INV_CNODECOPY | INV_CNODEMINT | INV_CNODEMOVE | INV_CNODEMUTATE => {
            if length < 4 || a.extra_caps_n() == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let src_index = get_arg(tid, 2);
            let src_depth = get_arg(tid, 3);
            let src_root = a.extra_cap(tid, 0);
            if !dest_slot.is_empty(tid) { return Err(SE_DELETE_FIRST); }
            let src_slot = cspace::lookup_source_slot(tid, src_root, src_index, src_depth)?;
            let src_cap = src_slot.cap(tid);
            if src_cap.is_null() {
                error::set_failed_lookup(true, error::LookupFault::missing_capability(src_depth));
                return Err(SE_FAILED_LOOKUP);
            }
            let new_cap;
            let mut is_move = false;
            match label {
                INV_CNODECOPY => {
                    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
                    let rights = Rights::from_word(get_arg(tid, 4));
                    let masked = cspace::mask_cap_rights(rights, src_cap);
                    // seL4 deriveCap: a zombie source yields a null cap ->
                    // IllegalOperation.
                    if matches!(masked.kind(), ObjKind::Zombie(_)) { return Err(SE_ILLEGAL_OPERATION); }
                    new_cap = match cspace::derive_cap_checked(masked, tid, src_slot) {
                        Some(c) => c,
                        None => {
                            if matches!(src_cap.kind(), ObjKind::Untyped(_)) {
                                error::set_revoke_first(0);
                                return Err(SE_REVOKE_FIRST);
                            }
                            return Err(SE_ILLEGAL_OPERATION);
                        }
                    };
                }
                INV_CNODEMINT => {
                    if length < 6 { return Err(SE_TRUNCATED_MESSAGE); }
                    let rights = Rights::from_word(get_arg(tid, 4));
                    let badge = get_arg(tid, 5);
                    let masked = cspace::mask_cap_rights(rights, src_cap);
                    let updated = cspace::update_cap_data(false, badge, masked);
                    if updated.is_null() { return Err(SE_ILLEGAL_OPERATION); }
                    new_cap = match cspace::derive_cap_checked(updated, tid, src_slot) {
                        Some(c) => c,
                        None => {
                            if matches!(src_cap.kind(), ObjKind::Untyped(_)) {
                                error::set_revoke_first(0);
                                return Err(SE_REVOKE_FIRST);
                            }
                            return Err(SE_ILLEGAL_OPERATION);
                        }
                    };
                }
                INV_CNODEMOVE => { new_cap = src_cap; is_move = true; }
                INV_CNODEMUTATE => {
                    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
                    let badge = get_arg(tid, 4);
                    new_cap = cspace::update_cap_data(true, badge, src_cap);
                    is_move = true;
                }
                _ => unreachable!(),
            }
            if new_cap.is_null() { return Err(SE_ILLEGAL_OPERATION); }
            if is_move {
                cspace::cte_move(tid, new_cap, src_slot, dest_slot);
            } else {
                cspace::cte_insert(tid, new_cap, src_slot, dest_slot);
                // seL4 cteInsert -> setUntypedCapAsFull: copying/minting an
                // untyped cap of the same region and block size marks the
                // source cap full so the parent cannot be retyped over it.
                if src_cap.is_untyped() && new_cap.is_untyped()
                    && src_cap.untyped_ptr() == new_cap.untyped_ptr()
                    && src_cap.untyped_block_size() == new_cap.untyped_block_size()
                {
                    let sc = src_slot.cap(tid);
                    if sc.is_untyped() {
                        let full = 1u64 << (sc.untyped_block_size() as u32);
                        cspace::cte_set_cap(tid, src_slot, sc.set_free_index(full));
                    }
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_CNODEROTATE => {
            if length < 8 || a.extra_caps_n() < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let pivot_badge = get_arg(tid, 2);
            let pivot_index = get_arg(tid, 3);
            let pivot_depth = get_arg(tid, 4);
            let src_badge = get_arg(tid, 5);
            let src_index = get_arg(tid, 6);
            let src_depth = get_arg(tid, 7);
            let pivot_root = a.extra_cap(tid, 0);
            let src_root = a.extra_cap(tid, 1);
            let src_slot = cspace::lookup_source_slot(tid, src_root, src_index, src_depth)?;
            let pivot_slot = cspace::lookup_source_slot(tid, pivot_root, pivot_index, pivot_depth)?;
            if pivot_slot.index == src_slot.index && pivot_slot.cnode_id == src_slot.cnode_id { return Err(SE_ILLEGAL_OPERATION); }
            if dest_slot.index == pivot_slot.index && dest_slot.cnode_id == pivot_slot.cnode_id { return Err(SE_ILLEGAL_OPERATION); }
            if !(dest_slot.index == src_slot.index && dest_slot.cnode_id == src_slot.cnode_id) {
                if !dest_slot.is_empty(tid) { return Err(SE_DELETE_FIRST); }
            }
            let src_cap = src_slot.cap(tid);
            let pivot_cap = pivot_slot.cap(tid);
            if src_cap.is_null() { error::set_failed_lookup(true, error::LookupFault::missing_capability(src_depth)); return Err(SE_FAILED_LOOKUP); }
            if pivot_cap.is_null() { error::set_failed_lookup(false, error::LookupFault::missing_capability(pivot_depth)); return Err(SE_FAILED_LOOKUP); }
            let new_src = cspace::update_cap_data(true, src_badge, src_cap);
            let new_pivot = cspace::update_cap_data(true, pivot_badge, pivot_cap);
            if new_src.is_null() || new_pivot.is_null() { return Err(SE_ILLEGAL_OPERATION); }
            if dest_slot.index == src_slot.index && dest_slot.cnode_id == src_slot.cnode_id {
                // seL4 invokeCNodeRotate (slot1 == slot3): cteSwap(cap1, slot1,
                // cap2, slot2). Swap the CTEs (caps + MDB nodes) and install the
                // updated cap data.
                cspace::cte_swap(tid, src_slot, pivot_slot);
                cspace::cte_set_cap(tid, src_slot, new_pivot);
                cspace::cte_set_cap(tid, pivot_slot, new_src);
            } else {
                // seL4: cteMove(cap2, slot2, slot3); cteMove(cap1, slot1, slot2).
                cspace::cte_move(tid, new_pivot, pivot_slot, dest_slot);
                cspace::cte_move(tid, new_src, src_slot, pivot_slot);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

/// Delete the capability in `slot`, finalising the object if this was the last
/// capability to it.
/// seL4 `slotCapLongRunningDelete`: these cap kinds have embedded capability
/// entries, so their final capability becomes a zombie first.
fn has_embedded_caps(cap: &Cap) -> bool {
    matches!(cap.kind(), ObjKind::Tcb(_) | ObjKind::CNode(_))
}

/// seL4 `finaliseCap`: returns the zombie type/count for a TCB or CNode cap.
fn zombie_shape(cap: &Cap) -> (u8, u64) {
    match cap.kind() {
        ObjKind::Tcb(_) => (crate::cap::ZOMBIE_TCB, crate::cap::TCB_EMBEDDED_ENTRIES),
        ObjKind::CNode(_) => (cap.radix().max(0), 1u64 << cap.radix()),
        _ => (0, 0),
    }
}

/// seL4 `finaliseCap` for a TCB being deleted: unbind its notification and
/// scheduling context, then suspend the thread (seL4 finaliseCap(thread_cap)).
fn prepare_tcb_finalise(tcb_id: u64) {
    if let Some(i) = object::idx(tcb_id) {
        if (*object::objs())[i].live && (*object::objs())[i].ty == object::ObjType::Tcb {
            let ntfn = object::tcb_bound_ntfn(tcb_id);
            if ntfn != 0 {
                object::tcb_set_bound_ntfn(tcb_id, 0);
                let _ = object::notification_unbind_tcb(ntfn);
            }
            let sc = object::tcb_sc(tcb_id);
            if sc != 0 {
                object::tcb_set_sc(tcb_id, 0);
                object::sc_unbind_tcb_by_sc(sc);
            }
        }
    }
    let bound = object::tcb_bound_tid(tcb_id);
    if bound >= 0 && (bound as usize) < sched::task_count() {
        let _ = sched::suspend_task(bound as usize);
    }
}

/// Delete one capability cell, finalising the object if this is the cap's
/// final reference (seL4 `cteDelete` -> `finaliseSlot` -> `emptySlot`).
/// `is_final` is the caller's `isFinalCapability(slot)` computed BEFORE the
/// CTE was emptied (seL4 passes `final = isFinalCapability(slot)`; there is no
/// global capability scan).
pub fn finalise_cap_value(cap: Cap, is_final: bool, tid: usize) {
    if cap.is_null() { return; }
    if cap.is_zombie() {
        let zt = cap.zombie_type();
        let n = cap.zombie_number();
        let obj = cap.zombie_ptr();
        reduce_zombie(obj, zt, n, tid);
        return;
    }
    if has_embedded_caps(&cap) {
        let (zt, n) = zombie_shape(&cap);
        let obj = crate::cap::obj_id_of(cap.kind());
        // Only the final capability turns into a zombie (seL4 finaliseCap
        // receives `final`); otherwise just drop this capability cell.
        if !is_final {
            return;
        }
        if let ObjKind::Tcb(_) = cap.kind() { prepare_tcb_finalise(obj); }
        reduce_zombie(obj, zt, n, tid);
        return;
    }
    finalise_cap(cap, is_final);
}

/// seL4 `reduceZombie`: delete the `n` embedded capability entries of the
/// zombie's object (TCB embedded CNode or CNode table), then destroy the
/// object and empty the zombie's slot when the count reaches zero.
fn reduce_zombie(obj: u64, zombie_type: u8, mut n: u64, tid: usize) {
    while n > 0 {
        n -= 1;
        if zombie_type == crate::cap::ZOMBIE_TCB {
            // seL4 reduceZombie: the zombie points at the TCB's embedded
            // cte_t[] array; each step is cteDelete(&ctes[n-1], false):
            // isFinalCapability, finaliseCap, then emptySlot (MDB unlink).
            let base = match object::tcb_base_addr(obj) { Some(b) => b, None => break };
            let sr = cspace::SlotRef { cnode_id: base, index: n as usize };
            if sr.cap(0).is_null() { continue; }
            let is_final = cspace::is_final_capability(0, sr);
            let cap = cspace::empty_slot(0, sr);
            finalise_cap_value(cap, is_final, tid);
        } else {
            let sr = cspace::SlotRef { cnode_id: obj, index: n as usize };
            // seL4 reduceZombie skips empty slots (`if (cte->cap is null)
            // continue`): most CNode slots of a freshly deleted CNode are
            // empty, so checking the cap first avoids isFinalCapability +
            // emptySlot table lookups for every empty slot.
            if sr.cap(tid).is_null() { continue; }
            let is_final = cspace::is_final_capability(tid, sr);
            let cap = cspace::empty_slot(tid, sr);
            finalise_cap_value(cap, is_final, tid);
        }
    }
    let _ = object::destroy_by_kind(obj, match zombie_type {
        crate::cap::ZOMBIE_TCB => ObjKind::Tcb(obj),
        _ => ObjKind::CNode(obj),
    });
}

/// Insert a capability with an explicit MDB node (used for freshly retyped
/// objects where seL4 `insertNewCap` makes the cap revocable+firstBadged).
pub fn insert_cap_with_mdb(tid: usize, slot: cspace::SlotRef, cap: Cap, mdb: crate::cap::MdbNode) -> bool {
    match cspace::cnode_table(tid, slot.cnode_id) {
        Some(t) => t.insert_with_mdb(slot.index, cap, mdb),
        None => false,
    }
}

pub fn delete_slot(tid: usize, slot: cspace::SlotRef) {
    // seL4 cteDelete(slot, true): unlink the CTE from the MDB and finalise the
    // capability. cte_empty_with_final already checks the empty slot.
    empty_slot_and_finalise(tid, slot);
}

/// seL4 `cteDelete(slot, true)`: finalise the capability (while the CTE is
/// still linked in the MDB, so `isFinalCapability` sees its siblings), then
/// empty the slot.
pub fn empty_slot_and_finalise(tid: usize, slot: cspace::SlotRef) {
    // Single table resolution for isFinalCapability + emptySlot (seL4
    // cteDelete on a `cte_t *`), then finalise the removed capability.
    let (cap, is_final) = cspace::cte_empty_with_final(tid, slot);
    if cap.is_null() { return; }
    if has_embedded_caps(&cap) {
        if is_final {
            let (zt, n) = zombie_shape(&cap);
            let obj = crate::cap::obj_id_of(cap.kind());
            if let ObjKind::Tcb(_) = cap.kind() { prepare_tcb_finalise(obj); }
            reduce_zombie(obj, zt, n, tid);
        }
        return;
    }
    if cap.is_zombie() {
        let zt = cap.zombie_type();
        let n = cap.zombie_number();
        reduce_zombie(cap.zombie_ptr(), zt, n, tid);
        return;
    }
    finalise_cap(cap, is_final);
}

/// seL4 `Arch_finaliseCap`: detach a mapped table/IO page table from its
/// parent using the capability's own mapping fields (isMapped, mappedASID,
/// mappedAddress, level) before the object is destroyed.
fn finalise_mapping(cap: Cap) {
    match cap.kind() {
        ObjKind::Frame(_) => {
            // seL4 Arch_finaliseCap(frame): unmap only this cap's recorded
            // mapping (VSpace VA / EPT GPA / IOMMU IOVA). A Frame cap carries
            // at most one mapping; derived copies are unmapped. Base/size come
            // from the cap itself (capFBasePtr / capFSize), never a registry.
            if cap.mapped() {
                let size = 1u64 << crate::cap::frame_size_bits(cap.frame_size() as u8);
                let phys = Some(crate::arch::va_to_pa(cap.frame_base()));
                match cap.map_type() {
                    crate::cap::MAP_VSPACE => {
                        let vs_id = mapped_vs_id(cap);
                        if let Some(root) = object::vspace_root(vs_id) {
                            let va = cap.mapped_vaddr();
                            let leaf_sz = crate::arch::probe_mapped_size(root, va);
                            let pa = crate::arch::probe_paddr(root, va).map(|p| p & !(size - 1));
                            if leaf_sz == size && (phys.is_none() || pa == phys) {
                                let _ = crate::arch::unmap_va(root, va);
                            }
                            object::note_vspace_mutation(root);
                        }
                    }
                    crate::cap::MAP_EPT => {
                        #[cfg(target_arch = "x86_64")]
                        {
                            let root = object::ept_pml4_by_ref(cap.mapped_asid());
                            if root != 0 {
                                let _ = crate::arch::ept_unmap(root, cap.mapped_vaddr());
                            }
                        }
                        #[cfg(target_arch = "aarch64")]
                        if let Some(root) = object::ept_pml4_pa(object::ept_pml4_by_ref(cap.mapped_asid())) {
                            let _ = crate::arch::stage2_unmap(root, cap.mapped_vaddr());
                        }
                    }
                    crate::cap::MAP_IOSPACE => {
                        #[cfg(target_arch = "x86_64")]
                        // seL4 Arch_finaliseCap(frame, X86_MappingIOSpace):
                        // unmapIOPage(cap) — the PCI request id is the cap's
                        // mapped ASID (capFMappedASID).
                        crate::vmm::iommu_unmap_iopage(cap.mapped_asid() as u16,
                            cap.mapped_vaddr(), cap.frame_base());
                    }
                    _ => {}
                }
            }
        }
        ObjKind::PageTable(id) => {
            if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(table_pa) = object::pagetable_pa(id) {
                    let vaddr = cap.mapped_vaddr();
                    // seL4 Arch_finaliseCap(page_table): unmapPageTable(asid,
                    // vptr, pt) finds the table in the tree by pointer for
                    // arm/riscv; x86 uses the cap type's level.
                    let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
                    let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                    if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
                }
            }
        }
        ObjKind::EptPdpt(id) | ObjKind::EptPd(id) | ObjKind::EptPt(id) => {
            #[cfg(target_arch = "x86_64")]
            if cap.ept_is_mapped() {
                let table_pa = object::ept_table_pa(id).unwrap_or(0);
                let pml4_id = object::ept_pml4_by_ref(cap.ept_mapped_asid());
                if pml4_id != 0 {
                    let root = pml4_id;
                    let level = match cap.kind() {
                        ObjKind::EptPdpt(_) => 1u32,
                        ObjKind::EptPd(_) => 2,
                        _ => 3,
                    };
                    let _ = crate::arch::ept_detach_table(root, level, cap.ept_mapped_addr(), table_pa);
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = (id, cap); }
        }
        ObjKind::IoPageTable(id) => {
            #[cfg(target_arch = "x86_64")]
            if cap.mapped() {
                let table_pa = object::iopt_pa(id).unwrap_or(0);
                let rid = cap.mapped_asid() as u16;
                let ioaddr = cap.mapped_vaddr();
                let level = cap.io_page_table_level();
                crate::vmm::iommu_delete_iopt(rid, ioaddr, level, table_pa);
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = (id, cap); }
        }
        ObjKind::IOSpace(_) => {
            // seL4 Arch_finaliseCap(io_space, final) -> unmapVTDContextEntry:
            // clear the PCI device's context entry when the final IOSpace
            // capability is deleted (master cap has rid 0 = no entry).
            #[cfg(target_arch = "x86_64")]
            if cap.io_space_pci_device() != 0 {
                crate::vmm::iommu_unmap_context(cap.io_space_pci_device() as u16);
            }
            #[cfg(not(target_arch = "x86_64"))]
            { let _ = cap; }
        }
        _ => {}
    }
}

/// Finalise an object when a capability to it is removed.
///
/// Mirrors seL4 `finaliseCap(cap, final, exposed)` (`src/object/objecttype.c`,
/// `src/arch/x86/object/objecttype.c`): `final` is `isFinalCapability(slot)`
/// (MDB neighbours only — no global capability scan anywhere on this path):
///   * Frame: `Arch_finaliseCap` unmaps the cap's own mapping whether or not
///     this is the final cap (`capFMappedASID` check has no `final` guard);
///     the object is destroyed only when `final`;
///   * PageTable: unmap and destruction are both gated on `final`;
///   * Untyped: seL4 `sameObjectAs(untyped) == false`, so `final` is always
///     true and `finaliseCap(untyped)` does nothing (children are only
///     revoked by an explicit CNode_Revoke);
///   * Endpoint / Notification / Reply / TCB / SchedContext / CNode / IRQ /
///     VSpace / IOMMU / EPT: seL4 does the object teardown only when `final`.
pub fn finalise_cap(cap: Cap, is_final: bool) {
    // Decode the capability kind once (seL4 finaliseCap switches on the cap
    // type once) and dispatch on it for both the mapping and object teardown.
    let kind = cap.kind();
    match kind {
        ObjKind::Untyped(_) => {
            // seL4 finaliseCap(untyped): nothing to do. The untyped region is
            // not memory-owned; its children are only revoked by CNode_Revoke.
        }
        ObjKind::Frame(id) => {
            // seL4 Arch_finaliseCap(frame): unmap regardless of `final`;
            // destroy only when this was the final capability.
            finalise_mapping(cap);
            if is_final { let _ = object::destroy_frame_final(id); }
        }
        ObjKind::PageTable(id) => {
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_pagetable_final(id);
            }
        }
        ObjKind::IoPageTable(id) => {
            // seL4 finaliseCap(io_page_table_cap): deleteIOPageTable only
            // when this is the final capability; the table page is kernel
            // object memory (cleared by destroy_by_kind).
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::EptPml4(id) => {
            // seL4 Arch_finaliseCap(ept_pml4_cap): deleteEPTASID(asid, ept)
            // with the cap's own mapped ASID (the ASID map stores the root
            // pointer, so no per-object side state is needed).
            if is_final {
                let asid = cap.ept_mapped_asid();
                if asid != 0 { object::delete_ept_asid(asid, id); }
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::EptPdpt(id) | ObjKind::EptPd(id) | ObjKind::EptPt(id) => {
            // seL4 Arch_finaliseCap(ept_pdpt/pd/pt_cap): unmap from the parent
            // EPT (finalise_mapping), then clear the table page.
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::IOSpace(id) => {
            // seL4 finaliseCap(io_space_cap): unmapVTDContextEntry on final
            // delete. The global VT-d root/context tables stay kernel state.
            if is_final {
                finalise_mapping(cap);
                let _ = object::destroy_by_kind(id, kind);
            }
        }
        ObjKind::IoPort(_) => {
            // seL4 Arch_finaliseCap(io_port_cap) + Arch_postCapDeletion: clear
            // any VCPU I/O-bitmap mappings and free the port range in the
            // allocation bitmap (the cap itself carries the range).
            let first = cap.io_port_first();
            let last = cap.io_port_last();
            #[cfg(target_arch = "x86_64")]
            if is_final {
                for k in object::live_entry_addrs() {
                    if (*object::objs())[k].live && (*object::objs())[k].ty == object::ObjType::Vcpu {
                        let h = (*object::objs())[k].frame;
                        if h != 0 { let _ = crate::vmm::set_io_bitmap(h, first as u16, last as u16, true); }
                    }
                }
            }
            let _ = is_final;
            if is_final {
                object::ioport_set_range(first, last, false);
            }
        }
        _ => {
            if is_final {
                let id = crate::cap::obj_id_of(kind);
                if id != 0 {
                    finalise_mapping(cap);
                    let _ = object::destroy_by_kind(id, kind);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// TCB
// ---------------------------------------------------------------------------

fn decode_tcb_invocation(
    a: &Args, tcb_id: u64, _slot: cspace::SlotRef, length: u64, is_call: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    let bound = object::tcb_bound_tid(tcb_id);
    let mut target_tid = if bound > 0 && (bound as usize) < sched::task_count() { bound as usize } else { 0 };
    match label {
        INV_TCBCONFIGURE | INV_TCBSETSPACE | INV_TCBSETIPCBUFFER | INV_TCBWRITEREGISTERS
        | INV_TCBSETSCHEDPARAMS | INV_TCBSETPRIORITY | INV_TCBSETMCPRIORITY
        | INV_TCBSETTLSBASE | INV_TCBSETFLAGS | INV_TCBBINDNOTIFICATION
        | INV_TCBRESUME | INV_TCBSUSPEND | INV_TCBCOPYREGISTERS | INV_TCBSETTIMEOUTENDPOINT => {
            if target_tid == 0 {
                if let Some(t) = sched::ensure_task_for_tcb(tcb_id) { target_tid = t; }
            }
        }
        _ => {}
    }
    match label {
        INV_TCBREADREGISTERS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let n = get_arg(tid, 1) as usize;
            // seL4 Arch_decodeTransfer ignores unknown arch flags.
            let max = regs::FRAME_REGS.len() + regs::GP_REGS.len();
            if n < 1 || n > max { error::set_range_error(1, max as u64); return Err(SE_RANGE_ERROR); }
            if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
            if (flags & 1) != 0 && target_tid != 0 { sched::suspend_task(target_tid); }
            let (src_regs, src_tls, src_extra) = (object::tcb_regs(tcb_id), object::tcb_tls_base(tcb_id), object::tcb_extra_gp(tcb_id));
            if is_call {
                let ct = sched::task_mut(tid);
                for i in 0..n.min(4) {
                    let v = regs::ctx_get(&src_regs, src_tls, src_extra, i);
                    regs::set_mr(&mut ct.regs, i, v);
                }
                if ipc_buf::has(ct) {
                    for i in 4..n {
                        let v = regs::ctx_get(&src_regs, src_tls, src_extra, i);
                        ipc_buf::write(ct, IPC_W_MSG + i, v);
                    }
                }
                let mi = mi_new(0, 0, 0, n as u64);
                regs::set(&mut ct.regs, regs::MSGINFO_REG, mi);
                ct.state = sched::ST_RUNNABLE;
            }
            Ok(())
        }
        INV_TCBWRITEREGISTERS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let n = get_arg(tid, 1) as usize;
            if length - 2 < n as u64 { return Err(SE_TRUNCATED_MESSAGE); }
            if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
            let max = regs::FRAME_REGS.len() + regs::GP_REGS.len();
            let n = n.min(max);
            let mut vals = [0u64; 64];
            for i in 0..n { vals[i] = get_arg(tid, 2 + i); }
            // The TCB object is authoritative for the register context;
            // tcb_set_regs / tcb_set_tls_base mirror into the bound Task.
            let mut r = object::tcb_regs(tcb_id);
            let mut tls = object::tcb_tls_base(tcb_id);
            let mut extra = object::tcb_extra_gp(tcb_id);
            // seL4 Arch_getSanitiseRegisterInfo(dest): aarch64 allows EL1 SPSR
            // modes only when the destination has a bound VCPU; x86/riscv false.
            let arch_info = {
                #[cfg(target_arch = "aarch64")]
                { object::tcb_vcpu(tcb_id).is_some() }
                #[cfg(not(target_arch = "aarch64"))]
                { false }
            };
            for i in 0..n {
                let sv = crate::arch::sanitise_register_info(regs::ctx_reg_id(i), vals[i], arch_info);
                regs::ctx_set(&mut r, &mut tls, &mut extra, i, sv);
            }
            // seL4 invokeTCB_WriteRegisters: pc = getRestartPC(dest);
            // setNextPC(dest, pc).
            let pc = r[regs::FAULT_IP];
            set_next_pc(&mut r, pc);
            object::tcb_set_regs(tcb_id, &r);
            object::tcb_set_tls_base(tcb_id, tls);
            object::tcb_set_extra_gp(tcb_id, extra);
            if target_tid != 0 {
                let t = sched::task_ref(target_tid);
                let _ = t;
            }
            if (flags & 1) != 0 && target_tid != 0 { sched::resume_task(target_tid); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBCOPYREGISTERS => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let src_tcb = match extra.caps[0].kind() {
                ObjKind::Tcb(id) => id,
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            };
            let src_tid = object::tcb_bound_tid(src_tcb);
            let src_tid = if src_tid > 0 && (src_tid as usize) < sched::task_count() { src_tid as usize } else { 0 };
            let suspend_src = flags & 1 != 0;
            let resume_target = flags & 2 != 0;
            let transfer_frame = flags & 4 != 0;
            let transfer_integer = flags & 8 != 0;
            if suspend_src && src_tid != 0 { sched::suspend_task(src_tid); }
            let (src_regs, src_tls, src_extra) = (object::tcb_regs(src_tcb), object::tcb_tls_base(src_tcb), object::tcb_extra_gp(src_tcb));
            // seL4 invokeTCB_CopyRegisters: transferFrame and transferInteger
            // are independent flags; both ranges are copied when both are set.
            let nf = regs::FRAME_REGS.len();
            let ntotal = nf + regs::GP_REGS.len();
            let ranges: [(usize, usize); 2] = [
                if transfer_frame { (0, nf) } else { (0, 0) },
                if transfer_integer { (nf, ntotal) } else { (nf, nf) },
            ];
            let arch_info = {
                #[cfg(target_arch = "aarch64")]
                { object::tcb_vcpu(tcb_id).is_some() }
                #[cfg(not(target_arch = "aarch64"))]
                { false }
            };
            {
                let mut r = object::tcb_regs(tcb_id);
                let mut tls = object::tcb_tls_base(tcb_id);
                let mut extra = object::tcb_extra_gp(tcb_id);
                for &(start, end) in ranges.iter() {
                    for i in start..end {
                        let v = regs::ctx_get(&src_regs, src_tls, src_extra, i);
                        let sv = crate::arch::sanitise_register_info(regs::ctx_reg_id(i), v, arch_info);
                        regs::ctx_set(&mut r, &mut tls, &mut extra, i, sv);
                    }
                }
                let pc = r[regs::FAULT_IP];
                set_next_pc(&mut r, pc);
                object::tcb_set_regs(tcb_id, &r);
                object::tcb_set_tls_base(tcb_id, tls);
                object::tcb_set_extra_gp(tcb_id, extra);
                if target_tid != 0 {
                    sched::task_mut(target_tid).regs_valid = true;
                }
            }
            if target_tid == tid { sched::request_resched(); }
            if resume_target && target_tid != 0 { sched::resume_task(target_tid); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBCONFIGURE => {
            if length < 3 || extra.n < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let c_root_data = get_arg(tid, 0);
            let v_root_data = get_arg(tid, 1);
            let buffer_addr = get_arg(tid, 2);
            let c_root_cap = extra.caps[0];
            let v_root_cap = extra.caps[1];
            let buffer_cap = extra.caps[2];
            // seL4 decodeTCBConfigure: reject while an old cRoot/vRoot is
            // mid-deletion (zombie / final TCB or CNode reference), checked
            // with slotCapLongRunningDelete on the TCB's embedded CTE slots.
            let tb = object::tcb_base_addr(tcb_id).unwrap_or(0);
            for s in [object::TCB_CTABLE, object::TCB_VTABLE] {
                let sr = cspace::SlotRef { cnode_id: tb, index: s };
                if object::slot_cap_long_running_delete(0, sr) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
            }
            let c_root_in = if c_root_data != 0 { cspace::update_cap_data(false, c_root_data, c_root_cap) } else { c_root_cap };
            let c_root = match cspace::derive_cap_checked(c_root_in, tid, extra.slots[0].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_cnode(&c_root) { return Err(SE_ILLEGAL_OPERATION); }
            let v_root_in = if v_root_data != 0 { cspace::update_cap_data(false, v_root_data, v_root_cap) } else { v_root_cap };
            let v_root = match cspace::derive_cap_checked(v_root_in, tid, extra.slots[1].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_vspace(&v_root) { return Err(SE_ILLEGAL_OPERATION); }
            let mut bcap = crate::cap::EMPTY_CAP;
            if buffer_addr != 0 {
                if !matches!(buffer_cap.kind(), ObjKind::Frame(_)) {
                    error::set_type(SE_ILLEGAL_OPERATION);
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if let ObjKind::Frame(_) = buffer_cap.kind() {
                    if buffer_cap.frame_is_device() {
                        error::set_type(SE_ILLEGAL_OPERATION);
                        return Err(SE_ILLEGAL_OPERATION);
                    }
                }
                if (buffer_addr & ((1u64 << IPC_BUF_SIZE_BITS) - 1)) != 0 {
                    error::set_type(SE_ALIGNMENT_ERROR);
                    return Err(SE_ALIGNMENT_ERROR);
                }
                bcap = match cspace::derive_cap_checked(buffer_cap, tid, extra.slots[2].unwrap_or(_slot)) {
                    Some(c) => c,
                    None => return Err(SE_ILLEGAL_OPERATION),
                };
            }
            // seL4 invokeTCB_ThreadControlCaps / installTCBCap: the TCB
            // embedded slots are MDB CTEs; the caller's extra-cap slots become
            // their MDB parents via cteInsert (the old caps are cteDelete'd).
            let _ = object::tcb_install_cap(tcb_id, object::TCB_CTABLE, c_root, tid, extra.slots[0]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_VTABLE, v_root, tid, extra.slots[1]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_BUFFER, bcap, tid, extra.slots[2]);
            object::tcb_set_ipcbuf_va(tcb_id, buffer_addr);
            {
                let mut ipb_phys = 0u64;
                if let ObjKind::Frame(_) = bcap.kind() {
                    ipb_phys = crate::arch::va_to_pa(bcap.frame_base()) + (buffer_addr & 0xfff);
                }
                object::tcb_set_ipcbuf_phys(tcb_id, ipb_phys);
            }
            if target_tid != 0 {
                apply_tcb_space_to_task(target_tid, c_root, v_root, bcap, buffer_addr);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETSPACE => {
            if length < 2 || extra.n < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let c_root_data = get_arg(tid, 0);
            let v_root_data = get_arg(tid, 1);
            let fh_cap = extra.caps[0];
            let c_root_cap = extra.caps[1];
            let v_root_cap = extra.caps[2];
            let tb = object::tcb_base_addr(tcb_id).unwrap_or(0);
            for s in [object::TCB_CTABLE, object::TCB_VTABLE] {
                let sr = cspace::SlotRef { cnode_id: tb, index: s };
                if object::slot_cap_long_running_delete(0, sr) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
            }
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            let c_root_in = if c_root_data != 0 { cspace::update_cap_data(false, c_root_data, c_root_cap) } else { c_root_cap };
            let c_root = match cspace::derive_cap_checked(c_root_in, tid, extra.slots[1].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_cnode(&c_root) { return Err(SE_ILLEGAL_OPERATION); }
            let v_root_in = if v_root_data != 0 { cspace::update_cap_data(false, v_root_data, v_root_cap) } else { v_root_cap };
            let v_root = match cspace::derive_cap_checked(v_root_in, tid, extra.slots[2].unwrap_or(_slot)) {
                Some(c) => c,
                None => return Err(SE_ILLEGAL_OPERATION),
            };
            if !cspace::is_valid_vspace(&v_root) { return Err(SE_ILLEGAL_OPERATION); }
            let _ = object::tcb_install_cap(tcb_id, object::TCB_FAULT_HANDLER, fh_cap, tid, extra.slots[0]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_CTABLE, c_root, tid, extra.slots[1]);
            let _ = object::tcb_install_cap(tcb_id, object::TCB_VTABLE, v_root, tid, extra.slots[2]);
            if target_tid != 0 {
                let t = sched::task_mut(target_tid);
                t.fault_cap = fh_cap;
                t.root_cap = c_root;
                if let ObjKind::CNode(id) = c_root.kind() { t.cspace = id; t.cnode_tbl = crate::object::cnode_table(id).map(|tbl| tbl as *mut crate::cap::CapTable).unwrap_or(core::ptr::null_mut()); }
                if let ObjKind::VSpace(vs) = v_root.kind() {
                    if let Some(root) = object::vspace_root(vs) {
                        t.cr3 = root;
                        t.pcid = object::vspace_pcid(root);
                    }
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETIPCBUFFER => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let buffer_addr = get_arg(tid, 0);
            // seL4 decodeSetIPCBuffer: bufferAddr == 0 clears the IPC buffer
            // (bufferSlot = NULL) and does not derive or check the cap.
            let bcap = if buffer_addr == 0 {
                crate::cap::EMPTY_CAP
            } else {
                let raw = extra.caps[0];
                // seL4 checkValidIPCBuffer: Frame cap, not a device frame,
                // aligned to seL4_IPCBufferSizeBits.
                if !matches!(raw.kind(), ObjKind::Frame(_)) { return Err(SE_ILLEGAL_OPERATION); }
                if raw.frame_is_device() { return Err(SE_ILLEGAL_OPERATION); }
                if (buffer_addr & ((1u64 << IPC_BUF_SIZE_BITS) - 1)) != 0 { return Err(SE_ALIGNMENT_ERROR); }
                match cspace::derive_cap_checked(raw, tid, extra.slots[0].unwrap_or(_slot)) {
                    Some(c) => c,
                    None => return Err(SE_ILLEGAL_OPERATION),
                }
            };
            let _ = object::tcb_install_cap(tcb_id, object::TCB_BUFFER, bcap, tid,
                if buffer_addr == 0 { None } else { extra.slots[0] });
            object::tcb_set_ipcbuf_va(tcb_id, buffer_addr);
            let mut ipb_phys = 0u64;
            if let ObjKind::Frame(_) = bcap.kind() {
                ipb_phys = crate::arch::va_to_pa(bcap.frame_base()) + (buffer_addr & 0xfff);
            }
            object::tcb_set_ipcbuf_phys(tcb_id, ipb_phys);
            if target_tid != 0 {
                let t = sched::task_mut(target_tid);
                t.ipcbuf_cap = bcap;
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETPRIORITY => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_prio = get_arg(tid, 0);
            let auth = extra.caps[0];
            let auth_tcb = match auth.kind() { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_prio > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            object::tcb_set_prio(tcb_id, new_prio as u8);
            if target_tid != 0 { sched::set_priority(target_tid, new_prio as u8); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETMCPRIORITY => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_mcp = get_arg(tid, 0);
            let auth = extra.caps[0];
            let auth_tcb = match auth.kind() { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_mcp > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            object::tcb_set_mcp(tcb_id, new_mcp as u8);
            if target_tid != 0 { sched::set_mcp(target_tid, new_mcp as u8); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETSCHEDPARAMS => {
            if length < 2 || extra.n < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_mcp = get_arg(tid, 0);
            let new_prio = get_arg(tid, 1);
            let auth = extra.caps[0];
            let sc_cap = extra.caps[1];
            let fh_cap = extra.caps[2];
            let auth_tcb = match auth.kind() { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            // seL4 decodeSetSchedParams order: checkPrio(mcp), checkPrio(prio),
            // then scCap type/bind checks (incl. null-SC self check), then
            // validFaultHandler.
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_mcp > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            if new_prio > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            if let ObjKind::SchedContext(sc_id, _) = sc_cap.kind() {
                if object::tcb_sc(tcb_id) != 0 && object::tcb_sc(tcb_id) != sc_id {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if object::sc_bound_task(sc_id) >= 0 && object::sc_bound_task(sc_id) as usize != target_tid {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if target_tid != 0 && sched::task_ref(target_tid).state == sched::ST_BLOCKED {
                    // seL4: isBlocked(tcb) && !sc_released(sc) -> IllegalOperation.
                    // sc_released = the SC has a ready refill (budget > 0 and the
                    // current refill is not exhausted).
                    let released = object::sc_released_for_tcb(sc_id, target_tid);
                    if !released { return Err(SE_ILLEGAL_OPERATION); }
                }
                object::tcb_set_sc(tcb_id, sc_id);
                if target_tid != 0 {
                    if let Some((b, p)) = object::sc_config(sc_id) {
                        sched::bind_sc_refills_pub(target_tid, sc_id, b, p);
                    } else {
                        sched::task_mut(target_tid).set_sc(sc_id);
                    }
                }
                let _ = object::sc_bind(sc_id, target_tid);
                // seL4 invokeTCB_ThreadControlSched -> schedContext_bindTCB:
                // unblock a sporadic SC and enqueue a runnable target.
                if target_tid != 0 {
                    sched::sc_unblock_check(target_tid);
                    if sched::is_runnable_state(sched::task_ref(target_tid).state) {
                        sched::possible_switch_to_pub(target_tid);
                    }
                }
            } else if sc_cap.is_null() {
                // seL4: changing the sched_context of the current thread to
                // null is IllegalOperation; for another thread, unbind the old
                // SC (thread becomes passive / unschedulable).
                if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
                if object::tcb_sc(tcb_id) != 0 {
                    object::sc_unbind_tcb_by_sc(object::tcb_sc(tcb_id));
                    object::tcb_set_sc(tcb_id, 0);
                }
                let old_tid = object::tcb_bound_tid(tcb_id);
                let old_tid = if old_tid > 0 { old_tid as usize } else { target_tid };
                if old_tid != 0 && old_tid < sched::task_count() {
                    sched::unbind_sc_from_task(old_tid);
                    object::sc_unbind_task(old_tid);
                }
            } else {
                error::set_invalid_capability(2);
                return Err(SE_INVALID_CAPABILITY);
            }
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(3); return Err(SE_INVALID_CAPABILITY); }
            let _ = object::tcb_install_cap(tcb_id, object::TCB_FAULT_HANDLER, fh_cap, tid, extra.slots[2]);
            object::tcb_set_prio(tcb_id, new_prio as u8);
            object::tcb_set_mcp(tcb_id, new_mcp as u8);
            if target_tid != 0 {
                sched::set_priority(target_tid, new_prio as u8);
                sched::set_mcp(target_tid, new_mcp as u8);
                sched::task_mut(target_tid).fault_cap = fh_cap;
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETTIMEOUTENDPOINT => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let fh_cap = extra.caps[0];
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            let _ = object::tcb_install_cap(tcb_id, object::TCB_TIMEOUT_HANDLER, fh_cap, tid, extra.slots[0]);
            if target_tid != 0 { sched::task_mut(target_tid).timeout_cap = fh_cap; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSUSPEND => {
            if target_tid != 0 {
                sched::suspend_task(target_tid);
            } else {
                // Unbound TCB: seL4 suspend() marks the thread Inactive and
                // cancels any pending IPC state on the object.
                object::tcb_set_entry_stack(tcb_id, 0, 0);
                object::tcb_clear_ipc_state(tcb_id);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBRESUME => {
            if target_tid != 0 {
                let t = sched::task_ref(target_tid);
                if t.state == sched::ST_SUSPENDED {
                    sched::start_task(target_tid);
                } else {
                    sched::resume_task(target_tid);
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBBINDNOTIFICATION => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ncap = extra.caps[0];
            // seL4 decodeBindNotification: every failure is IllegalOperation
            // (wrong cap type, already bound, no receive right, ntfn busy).
            let ntfn_id = match ncap.kind() {
                ObjKind::Notification(id) => id,
                _ => return Err(SE_ILLEGAL_OPERATION),
            };
            if object::tcb_bound_ntfn(tcb_id) != 0 { return Err(SE_ILLEGAL_OPERATION); }
            if !ncap.can_receive() { return Err(SE_ILLEGAL_OPERATION); }
            if object::notification_bound_tcb(ntfn_id) >= 0 { return Err(SE_ILLEGAL_OPERATION); }
            if object::notification_has_waiters(ntfn_id) { return Err(SE_ILLEGAL_OPERATION); }
            object::tcb_set_bound_ntfn(tcb_id, ntfn_id);
            if !object::notification_bind_tcb(ntfn_id, if target_tid != 0 { target_tid as i32 } else { -1 }) {
                object::tcb_set_bound_ntfn(tcb_id, 0);
                return Err(SE_ILLEGAL_OPERATION);
            }
            if target_tid != 0 { sched::task_mut(target_tid).bound_ntfn = ntfn_id; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBUNBINDNOTIFICATION => {
            let old = object::tcb_bound_ntfn(tcb_id);
            if old == 0 { return Err(SE_ILLEGAL_OPERATION); }
            object::notification_unbind_tcb(old);
            object::tcb_set_bound_ntfn(tcb_id, 0);
            if target_tid != 0 { sched::task_mut(target_tid).bound_ntfn = 0; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETTLSBASE => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let tls = get_arg(tid, 0);
            // seL4 invokeSetTLSBase: setRegister(thread, TLS_BASE,
            // sanitiseRegister(TLS_BASE, tls_base, archInfo)); if target is the
            // current thread force a reschedule so the new TLS base is loaded.
            let arch_info = {
                #[cfg(target_arch = "aarch64")]
                { object::tcb_vcpu(tcb_id).is_some() }
                #[cfg(not(target_arch = "aarch64"))]
                { false }
            };
            let tls = crate::arch::sanitise_register_info(regs::TLS_BASE, tls, arch_info);
            if target_tid != 0 {
                sched::set_tls_base(target_tid, tls);
                sched::task_mut(target_tid).regs_valid = true;
                if target_tid == tid {
                    sched::set_user_fs_base(tls);
                    sched::request_resched();
                }
            } else {
                object::tcb_set_tls_base(tcb_id, tls);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETFLAGS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let clear = get_arg(tid, 0);
            let set = get_arg(tid, 1);
            // seL4: flags = (flags & ~clear) | (set & TCB_FLAG_MASK).
            // easyos extension P0-1: TCB_FLAG_SYSCALL_DELEGATE is an extension
            // flag outside seL4's TCB_FLAG_MASK; it is settable/clearable
            // through the same TCB_SetFlags invocation when the extension is
            // enabled (strict builds ignore it like any other unknown bit).
            let mut flag_mask = TCB_FLAG_MASK;
            if crate::extension::ENABLED {
                flag_mask |= crate::extension::syscall_delegate::TCB_FLAG_SYSCALL_DELEGATE;
            }
            let flags = (object::tcb_flags(tcb_id) & !clear) | (set & flag_mask);
            object::tcb_set_flags(tcb_id, flags);
            if target_tid != 0 { sched::task_mut(target_tid).fpu_disabled = (flags & TCB_FLAG_FPU_DISABLED) != 0; }
            // seL4 invokeSetFlags: fpuDisabled set -> fpuRelease(thread):
            // discard the target thread's saved FPU state and, if it is the
            // current thread, reset the hardware to the default state.
            if (flags & TCB_FLAG_FPU_DISABLED) != 0 {
                // seL4 invokeSetFlags: fpuRelease(thread) saves the live state
                // (if owned) and switches the owner away; the TCB's saved FPU
                // area stays as saved (not reset).
                if target_tid != 0 {
                    sched::fpu_release(target_tid);
                    if target_tid == tid { crate::arch::fpu_disable_hw(); }
                }
            } else if target_tid == tid {
                // clearing fpuDisabled on the running thread: lazyFPURestore
                sched::lazy_fpu_restore(tid);
            }
            if is_call {
                let ct = sched::task_mut(tid);
                regs::set_mr(&mut ct.regs, 0, flags);
                regs::set(&mut ct.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut ct.regs, regs::BADGE_REG, 0);
            }
            // seL4 invokeSetFlags sets the caller ThreadState_Running (not
            // Restart) in both call and non-call cases.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            Ok(())
        }
        _ => {
            // seL4 x86 TCB_SetEPTRoot (CONFIG_VTX only): extra cap must be an
            // EPT PML4 cap; install its root as the thread's VCPU EPT root.
            // aarch64 has no TCB_SetEPTRoot in seL4: that is an easyos
            // extension (extension::arm_stage2), rejected in strict mode.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if label == crate::abi::arch_labels::INV_TCBSETEPTROOT {
                #[cfg(target_arch = "aarch64")]
                if !crate::extension::arm_stage2::tcb_set_eptroot_enabled() {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let ecap = extra.caps[0];
                let ept_id = match ecap.kind() {
                    ObjKind::EptPml4(id) => id,
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                // seL4 decodeSetEPTRoot: the EPT PML4 must be mapped (assigned
                // an ASID via ASIDPoolAssign -> findEPTForASID finds it);
                // an unmapped EPT cap is IllegalOperation.
                if !ecap.mapped() || object::asid_map_type(ecap.mapped_asid()) != object::ASID_MAP_EPT {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                let pa = object::ept_pml4_pa(ept_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 performSetEPTRoot: store the EPT root on the TCB and apply
                // it to the bound VCPU if there is one (ordering-independent:
                // binding the VCPU later applies the stored root, A25).
                object::tcb_set_vcpu_ept(tcb_id, ept_id);
                if let Some(vc) = object::tcb_vcpu(tcb_id) {
                    if let Some(h) = object::vcpu_handle(vc) {
                        let _ = crate::vmm::set_ept_root(h, pa, ept_id);
                    }
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, is_call);
                return Ok(());
            }
            let _ = tcb_id;
            return Err(SE_ILLEGAL_OPERATION);
        }
    }
}

/// seL4 `setNextPC(thread, v)` (arch/<arch>/machine/hardware.c): write the
/// next-PC slot. seL4 keeps NextIP as a separate virtual register that the
/// return path loads; easyos's TrapFrame has a single PC word (FaultIP slot),
/// which is also the return PC, so setting NextIP = getRestartPC(thread)
/// leaves that PC unchanged (seL4 uses it to make sure a resumed thread
/// re-executes the faulting/syscall instruction rather than skipping it).
fn set_next_pc(regs: &mut [u64; crate::arch::TRAP_WORDS], v: u64) {
    regs[regs::FAULT_IP] = v;
}

fn valid_fault_handler(cap: &Cap) -> bool {
    match cap.kind() {
        ObjKind::Empty => true,
        ObjKind::Endpoint(_) => cap.can_send() && (cap.can_grant() || cap.can_grant_reply()),
        _ => false,
    }
}

fn apply_tcb_space_to_task(tid: usize, c_root: Cap, v_root: Cap, bcap: Cap, _buffer_addr: u64) {
    let t = sched::task_mut(tid);
    t.root_cap = c_root;
    if let ObjKind::CNode(id) = c_root.kind() { t.cspace = id; t.cnode_tbl = crate::object::cnode_table(id).map(|tbl| tbl as *mut crate::cap::CapTable).unwrap_or(core::ptr::null_mut()); }
    if let ObjKind::VSpace(vs) = v_root.kind() {
        if let Some(root) = object::vspace_root(vs) {
            t.cr3 = root;
            t.pcid = object::vspace_pcid(root);
            // seL4 decodeTCBConfigure/decodeSetSpace: the kernel never maps the
            // IPC buffer into the new VSpace on the thread's behalf. The IPC
            // buffer frame is mapped by ring 3 (Page_Map) or by the boot-time
            // root-task setup; a null buffer cap simply clears the reference.
        }
    }
    t.ipcbuf_cap = bcap;
}

// ---------------------------------------------------------------------------
// Domain
// ---------------------------------------------------------------------------

fn decode_domain_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    match a.label as u32 {
        INV_DOMAINSETSET => {
            // seL4 decodeDomainInvocation: truncated message, then domain range,
            // then the TCB extra cap (TruncatedMessage / InvalidArgument(1)).
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let domain = get_arg(tid, 0);
            if domain >= NUM_DOMAINS as u64 { error::set_invalid_argument(0); return Err(SE_INVALID_ARGUMENT); }
            // seL4 decodeDomainSetSet checks the domain range before looking
            // for the TCB extra cap (so a bad domain wins over a missing cap).
            if a.extra_caps_n() == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let tcap = a.extra_cap(tid, 0);
            let tcb_id = match tcap.kind() {
                ObjKind::Tcb(id) => id,
                _ => { error::set_invalid_argument(1); return Err(SE_INVALID_ARGUMENT); }
            };
            object::tcb_set_domain(tcb_id, domain as u8);
            let bound = object::tcb_bound_tid(tcb_id);
            if bound > 0 && (bound as usize) < sched::task_count() {
                sched::set_task_domain(bound as usize, domain as u8);
                if bound as usize == tid { sched::request_resched(); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_DOMAINSCHEDULECONFIGURE => {
            if length < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            // seL4 domain.c decodeDomainScheduleConfigure: error precedence is
            // index -> domain -> duration range -> end-marker consistency ->
            // starting schedule duration.
            let index = get_arg(tid, 0) as usize;
            let domain = get_arg(tid, 1);
            let duration = get_arg(tid, 2);
            if index >= sched::DOMAIN_SCHEDULE_LEN - 1 {
                error::set_range_error(0, (sched::DOMAIN_SCHEDULE_LEN - 2) as u64);
                return Err(SE_RANGE_ERROR);
            }
            if domain >= NUM_DOMAINS as u64 {
                error::set_range_error(0, (NUM_DOMAINS - 1) as u64);
                return Err(SE_RANGE_ERROR);
            }
            if duration > crate::abi::DSCHED_MAX_DURATION {
                error::set_invalid_argument(2);
                return Err(SE_INVALID_ARGUMENT);
            }
            if duration == 0 && domain != 0 {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            if index == sched::domain_schedule_start() && duration == 0 {
                error::set_invalid_argument(2);
                return Err(SE_INVALID_ARGUMENT);
            }
            sched::domain_schedule_configure(index, domain as u8, duration);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_DOMAINSCHEDULESETSTART => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let index = get_arg(tid, 0) as usize;
            if index >= sched::DOMAIN_SCHEDULE_LEN {
                error::set_range_error(0, (sched::DOMAIN_SCHEDULE_LEN - 1) as u64);
                return Err(SE_RANGE_ERROR);
            }
            // seL4 invokeDomainScheduleSetStart ends the current schedule and
            // forces an immediate switch to the new start index.
            if sched::domain_schedule_entry(index).map_or(true, sched::dsched_is_end_marker) {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            sched::domain_schedule_set_start(index);
            sched::request_resched();
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

// ---------------------------------------------------------------------------
// IRQ
// ---------------------------------------------------------------------------

/// seL4 IRQReserved lines (per platform): the kernel timer PPI, vGIC
/// maintenance/vtimer PPIs and the IPI SGIs cannot be issued to user space.
#[cfg(target_arch = "aarch64")]
fn is_reserved_irq(irq: u64) -> bool {
    // qemu-arm-virt: KERNEL_TIMER_IRQ = 30 (CNTP), VGIC_MAINTENANCE = 25,
    // VTIMER_EVENT = 27 (CNTV), CNTHP = 26, SGI 0..15 (IPIs 0/1 used by SMP).
    matches!(irq, 0 | 1 | 2 | 25 | 26 | 27 | 30) || irq < 16
}
#[cfg(target_arch = "riscv64")]
fn is_reserved_irq(irq: u64) -> bool {
    // seL4 riscv: KERNEL_TIMER_IRQ (+ IPIs in SMP builds) are kernel-owned.
    let timer = if cfg!(easyos_up) { 96u64 } else { 98u64 };
    if cfg!(easyos_up) { irq == timer } else { irq == timer || irq == 96 || irq == 97 }
}
#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
fn is_reserved_irq(_irq: u64) -> bool { false }

fn decode_irq_control_invocation(a: &Args, _slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    let label = a.label as u32;
    let extra = a.extra;
    let tid = a.tid;
    let _ = (&extra, tid);
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        // seL4 x86 reference config uses the IOAPIC controller: the legacy
        // IRQIssueIRQHandler invocation is not available (Arch_checkIRQ
        // returns IllegalOperation), only the IOAPIC/MSI variants.
        if label == INV_X86IRQISSUEIRQHANDLERIOAPIC || label == INV_X86IRQISSUEIRQHANDLERMSI {
            return decode_x86_irq_control_invocation(a, length, label);
        }
        let _ = INV_IRQISSUEIRQHANDLER;
        return Err(SE_ILLEGAL_OPERATION);
    }
    #[cfg(target_arch = "aarch64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_ARMIRQISSUEIRQHANDLERTRIGGER => {
                // seL4 Arch_decodeIRQControlInvocation (ARM Trigger):
                // (irq, trigger, index, depth) + destination CNode extra cap.
                if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let irq_w = get_arg(tid, 0);
                let trigger = get_arg(tid, 1) != 0;
                let index = get_arg(tid, 2);
                let depth = get_arg(tid, 3);
                // Arch_checkIRQ (ARM qemu-arm-virt): maxIRQ = 159 -> RangeError(0, 159).
                if irq_w > 159 { error::set_range_error(0, 159); return Err(SE_RANGE_ERROR); }
                let irq = irq_w as u8;
                // SMP: PPIs (hw irq < 32) must use IRQIssueIRQHandlerTriggerCore.
                if irq_w < 32 { return Err(SE_ILLEGAL_OPERATION); }
                // Reserved IRQs (seL4 arm boot.c setIRQState IRQReserved):
                // KERNEL_TIMER_IRQ, VGIC_MAINTENANCE, VTIMER_EVENT and the
                // IPIs/SGIs. A reserved line is not issueable to user space.
                if is_reserved_irq(irq_w) { return Err(SE_REVOKE_FIRST); }
                if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
                    return Err(SE_REVOKE_FIRST);
                }
                let dest = cspace::lookup_target_slot(tid, extra.caps[0], index, depth)?;
                if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
                let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
                object::set_irq_handler_trigger(hid, trigger);
                let _ = crate::arch::irq_trigger_arch(irq as u64, 0);
                dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            INV_ARMIRQISSUEIRQHANDLERTRIGGERCORE => {
                // (irq, trigger, index, depth, target) + CNode extra cap.
                if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let irq_w = get_arg(tid, 0);
                let trigger = get_arg(tid, 1) != 0;
                let index = get_arg(tid, 2);
                let depth = get_arg(tid, 3) & 0xff;
                let target = get_arg(tid, 4);
                if irq_w > 159 { error::set_range_error(0, 159); return Err(SE_RANGE_ERROR); }
                if target >= crate::sched::MAX_CORES as u64 {
                    error::set_invalid_argument(0);
                    return Err(SE_INVALID_ARGUMENT);
                }
                let irq = irq_w as u8;
                // Reserved PPIs/SGIs (k timer / VGIC maintenance / vtimer / IPI).
                if is_reserved_irq(irq_w) { return Err(SE_REVOKE_FIRST); }
                if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
                    return Err(SE_REVOKE_FIRST);
                }
                let dest = cspace::lookup_target_slot(tid, extra.caps[0], index, depth)?;
                if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
                let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
                object::set_irq_handler_trigger(hid, trigger);
                // seL4 TriggerCore: route the PPI/SGI to the target core.
                let _ = crate::arch::irq_trigger_core_arch(irq as u64, target as u64);
                dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            _ => Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        use crate::abi::arch_labels::*;
        if label != INV_RISCVIRQISSUEIRQHANDLERTRIGGER { return Err(SE_ILLEGAL_OPERATION); }
        // seL4 riscv Arch_decodeIRQControlInvocation:
        // (irq, trigger, index, depth) + destination CNode extra cap.
        if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let irq_w = get_arg(tid, 0);
        let trigger = get_arg(tid, 1) != 0;
        let index = get_arg(tid, 2);
        let depth = get_arg(tid, 3);
        // Arch_checkIRQ (riscv qemu-riscv-virt): PLIC_MAX_IRQ = 95, then the
        // kernel-owned interrupts follow (seL4 platform_gen.h): SMP builds add
        // INTERRUPT_IPI_0=96, INTERRUPT_IPI_1=97, KERNEL_TIMER_IRQ=98;
        // UP builds have KERNEL_TIMER_IRQ=96. maxIRQ = KERNEL_TIMER_IRQ.
        let kernel_timer_irq = if cfg!(easyos_up) { 96u64 } else { 98u64 };
        let max_irq = kernel_timer_irq;
        if irq_w == 0 || irq_w > max_irq {
            error::set_range_error(1, max_irq);
            return Err(SE_RANGE_ERROR);
        }
        let irq = irq_w as u8;
        // seL4: isIRQActive(irq) -> RevokeFirst. The timer/IPI lines are
        // reserved at boot (setIRQState(IRQTimer/IRQIPI)) so they are active
        // and cannot be issued as user IRQHandlers.
        if object::irq_is_reserved(irq)
            || object::irq_is_active(irq)
            || object::notification_for_irq(irq).is_some()
        {
            return Err(SE_REVOKE_FIRST);
        }
        let dest = cspace::lookup_target_slot(tid, extra.caps[0], index, depth)?;
        if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
        let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
        object::set_irq_handler_trigger(hid, trigger);
        // seL4 riscv: route the PLIC source to this hart when the handler is issued.
        let _ = crate::arch::irq_trigger_arch(irq as u64, 0);
        dest.set(tid, Cap::irq_handler_with_obj(irq as u64, hid));
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64")))]
    {
        let _ = (a, extra, length, tid, label);
        Err(SE_ILLEGAL_OPERATION)
    }
}

/// seL4 x86 `Arch_decodeIRQControlInvocation` for X86IRQIssueIRQHandlerIOAPIC
/// and X86IRQIssueIRQHandlerMSI (irq = syscall arg 6, range irq_user_min..max).
#[cfg(target_arch = "x86_64")]
fn decode_x86_irq_control_invocation(
    a: &Args, length: u64, label: u32,
) -> Result<(), u64> {
    use crate::abi::arch_labels::*;
    let extra = a.extra;
    let tid = a.tid;
    // seL4 pc99: IRQ_INT_OFFSET = 0x20, PIC_IRQ_LINES = 16 ->
    // irq_user_min = 16, irq_user_max = 123 (vectors 0x30..0x9b); the user
    // irq argument is relative to irq_user_min (0..=107). IRQ 8..15 are ISA
    // lines and are not issuable to user space (seL4 rejects them with
    // RangeError(0, 107)).
    const IRQ_INT_OFFSET: u64 = 0x20;
    const IRQ_USER_MIN: u64 = 16;
    const IRQ_USER_MAX: u64 = 123;
    if length < 7 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    // seL4 reads index/depth from args 0/1 and the extra cap from slot 0;
    // easyrt's irq_control_get passes [irq, index, depth] for the PIC variant,
    // while libsel4's x86 GetIOAPIC/GetMSI pass [index, depth, ..., irq] (arg 6).
    // Accept libsel4's exact layout for these two invocations.
    let index = get_arg(tid, 0);
    let depth = get_arg(tid, 1);
    let irq_w = get_arg(tid, 6);
    if irq_w > IRQ_USER_MAX - IRQ_USER_MIN {
        error::set_range_error(0, IRQ_USER_MAX - IRQ_USER_MIN);
        return Err(SE_RANGE_ERROR);
    }
    let irq = (irq_w + IRQ_USER_MIN) as u8;
    if object::irq_is_active(irq) || object::notification_for_irq(irq).is_some() {
        return Err(SE_REVOKE_FIRST);
    }
    let vector = (irq_w + IRQ_USER_MIN + IRQ_INT_OFFSET) as u8;
    let cnode_cap = extra.caps[0];
    let dest = cspace::lookup_target_slot(tid, cnode_cap, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    if label == INV_X86IRQISSUEIRQHANDLERIOAPIC {
        let ioapic = get_arg(tid, 2);
        let pin = get_arg(tid, 3);
        let level = get_arg(tid, 4);
        let polarity = get_arg(tid, 5);
        crate::arch::ioapic_decode_map_pin(ioapic, pin, level, polarity)?;
        if !crate::arch::ioapic_map_pin(ioapic as u32, pin as u32, level as u32, polarity as u32, vector) {
            error::set_range_error(0, 1);
            return Err(SE_RANGE_ERROR);
        }
        let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
        object::set_irq_handler_pin(hid, ioapic as u8, pin as u8);
        let cap = Cap::irq_handler_with_obj(irq as u64, hid);
        dest.set(tid, cap);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        return Ok(());
    } else {
        // X86IRQIssueIRQHandlerMSI: pci_bus, pci_dev, pci_func, handle. seL4
        // validates the bus/dev/func ranges; the vector is trusted from user.
        const PCI_BUS_MAX: u64 = 255;
        const PCI_DEV_MAX: u64 = 31;
        const PCI_FUNC_MAX: u64 = 7;
        let pci_bus = get_arg(tid, 2);
        let pci_dev = get_arg(tid, 3);
        let pci_func = get_arg(tid, 4);
        if pci_bus > PCI_BUS_MAX { error::set_range_error(0, PCI_BUS_MAX); return Err(SE_RANGE_ERROR); }
        if pci_dev > PCI_DEV_MAX { error::set_range_error(0, PCI_DEV_MAX); return Err(SE_RANGE_ERROR); }
        if pci_func > PCI_FUNC_MAX { error::set_range_error(0, PCI_FUNC_MAX); return Err(SE_RANGE_ERROR); }
        let handle = get_arg(tid, 5);
        let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
        object::set_irq_handler_msi(hid, pci_bus as u8, pci_dev as u8, pci_func as u8, handle as u8);
        let cap = Cap::irq_handler_with_obj(irq as u64, hid);
        dest.set(tid, cap);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
}

fn decode_irq_handler_invocation(a: &Args, irq_id: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    match a.label as u32 {
        INV_IRQACKIRQ => {
            // seL4 invokeIRQHandler_AckIRQ: maskInterrupt(false, irq) unmasks
            // the line (it was masked on delivery, seL4 handleInterrupt
            // IRQSignal). Never writes vector 0.
            object::set_irq_handler_active(irq_id, false);
            #[cfg(target_arch = "x86_64")]
            if let Some((io, pin)) = object::irq_handler_pin(irq_id) {
                let _ = crate::arch::ioapic_mask_pin(io as u32, pin as u32, false);
            }
            #[cfg(target_arch = "aarch64")]
            {
                let irq = object::irq_of_handler(irq_id);
                if irq != 255 { crate::arch::irq_ack_arch(irq as u64); }
            }
            #[cfg(target_arch = "riscv64")]
            {
                // seL4 riscv PLIC: AckIRQ completes the claimed source
                // (QEMU PLIC needs complete after the handler acked).
                let irq = object::irq_of_handler(irq_id);
                if irq != 255 { crate::arch::irq_ack_arch(irq as u64); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_IRQSETIRQHANDLER => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ncap = extra.caps[0];
            let nid = match ncap.kind() {
                ObjKind::Notification(id) if ncap.can_send() => id,
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            };
            if !object::bind_irq_via_handler(irq_id, nid) { return Err(SE_ILLEGAL_OPERATION); }
            // IOAPIC pins for user GSIs are programmed by the
            // X86IRQIssueIRQHandlerIOAPIC invocation itself (seL4
            // invokeIssueIRQHandlerIOAPIC); there is no legacy ISA-number
            // IRQIssueIRQHandler path on x86.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_IRQCLEARIRQHANDLER => {
            let irq = object::irq_of_handler(irq_id);
            if let Some(nid) = object::notification_for_irq(irq) {
                object::unbind_notification_irq(nid);
            }
            // seL4 invokeIRQHandler_ClearIRQHandler = cteDeleteOne(irqSlot):
            // it removes the notification cap reference but does NOT change
            // the IRQ's state (AckIRQ/destroy handle masking and inactive
            // transitions). Keep the line active/unchanged here.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

// ---------------------------------------------------------------------------
// SchedControl / SchedContext
// ---------------------------------------------------------------------------

fn decode_sched_control_invocation(a: &Args, core: u64, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if a.label as u32 != INV_SCHEDCONTROLCONFIGUREFLAGS { return Err(SE_ILLEGAL_OPERATION); }
    if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
    // seL4 schedcontrol.c decodeSchedControl_ConfigureFlags: the budget and
    // period arguments are in microseconds; convert with usToTicks. Error
    // checks follow seL4's order: budget range, period range, MIN_BUDGET,
    // budget <= period, target cap type, extra_refills range.
    let budget_us = get_arg(tid, 0);
    let period_us = get_arg(tid, 1);
    let extra_refills = get_arg(tid, 2);
    let badge = get_arg(tid, 3);
    let flags = get_arg(tid, 4);
    // seL4 RangeError fields: rangeErrorMin = MIN_BUDGET_US (easyos WCET is
    // 1 tick, converted to microseconds like seL4's getKernelWcetUs-derived
    // MIN_BUDGET_US), rangeErrorMax = MAX_PERIOD_US / period_us.
    let min_budget_us = crate::clock::ticks_to_us(MIN_BUDGET_TICKS).max(1);
    if budget_us > MAX_PERIOD_US {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    let budget_ticks = crate::clock::us_to_ticks(budget_us);
    if period_us > MAX_PERIOD_US {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    let period_ticks = crate::clock::us_to_ticks(period_us);
    if budget_ticks < MIN_BUDGET_TICKS {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    if period_ticks < MIN_BUDGET_TICKS {
        error::set_range_error(min_budget_us, MAX_PERIOD_US);
        return Err(SE_RANGE_ERROR);
    }
    if budget_ticks > period_ticks {
        error::set_range_error(min_budget_us, period_us);
        return Err(SE_RANGE_ERROR);
    }
    let target = extra.caps[0];
    let (sc_id, size_bits) = match target.kind() {
        ObjKind::SchedContext(id, sb) => (id, sb),
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    // seL4 refill_absolute_max(targetCap): depends on the SC object size.
    // extra_refills + MIN_REFILLS(2) is the refill capacity.
    let max_refills = object::sc_absolute_max_refills(size_bits);
    if max_refills < 2 || extra_refills > max_refills - 2 {
        error::set_range_error(0, max_refills.saturating_sub(2));
        return Err(SE_RANGE_ERROR);
    }
    let refill_cap = (extra_refills + 2) as u8;
    // seL4 round-robin hack: budget == period is stored with period 0 (the
    // budget is always ready to be refilled and the thread stays runnable).
    let (budget, period) = if budget_ticks == period_ticks {
        (budget_ticks, 0u64)
    } else {
        (budget_ticks, period_ticks)
    };
    let bound = object::sc_bound_task(sc_id);
    let bound_tid = if bound > 0 && (bound as usize) < sched::task_count() { bound as usize } else { 0 };
    // seL4 invokeSchedControl_ConfigureFlags:
    //   * budget == period           -> refill_new(..., period 0)
    //   * active SC + runnable bound -> refill_update(period, budget, max_refills)
    //                                   (preserve the current refill/bandwidth)
    //   * otherwise                  -> refill_new(max_refills, budget, period)
    // and set scCore = core, migrating the bound TCB.
    let active_and_runnable = bound_tid != 0 && {
        let t = sched::task_ref(bound_tid);
        t.sc_obj == sc_id && sched::is_runnable_state(t.state)
            && object::sc_core(sc_id) == core
    };
    if budget_ticks == period_ticks {
        // seL4: budget == period -> refill_new(target, MIN_REFILLS, budget, 0)
        // (round robin always uses exactly the minimum two refills).
        let _ = object::sc_configure_refills(sc_id, budget_ticks, 0, 2);
    } else if active_and_runnable {
        // refill_update: keep the remaining budget/refill phase of the active SC
        // and only replace the period and maximum refill count.
        let _ = object::sc_update_refill_params(sc_id, budget_ticks, period_ticks, refill_cap);
    } else {
        let _ = object::sc_configure_refills(sc_id, budget_ticks, period_ticks, refill_cap);
    }
    object::sc_set_badge(sc_id, badge);
    object::sc_set_sporadic(sc_id, (flags & SCHEDCONTEXT_SPORADIC) != 0);
    object::sc_set_core(sc_id, core);
    // If bound to a task, propagate the new budget/period and migrate it to
    // the SC's core (seL4 migrateTCB).
    if bound_tid != 0 {
        sched::set_pref_cpu_pub(bound_tid, core as u8);
        if !active_and_runnable {
            sched::bind_sc_refills_pub(bound_tid, sc_id, budget, period);
        }
        if bound_tid != tid { sched::possible_switch_to_pub(bound_tid); }
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

fn decode_sched_context_invocation(a: &Args, sc_id: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    match a.label as u32 {
        INV_SCHEDCONTEXTCONSUMED => {
            // seL4 schedContext_updateConsumed: fold in the current thread's
            // uncharged tick counter, return the total, and clear scConsumed.
            // seL4 schedContext_updateConsumed: current thread folds in its
            // uncharged ticks, returns time_t microseconds and clears scConsumed.
            let cur_is_bound = {
                let t = sched::task_ref(tid);
                t.sc_obj == sc_id
            };
            // seL4 schedContext_updateConsumed only converts the already
            // accumulated scConsumed; do not add an extra tick (D13).
            let _ = cur_is_bound;
            let consumed_ticks = object::sc_take_consumed(sc_id);
            let consumed = crate::clock::ticks_to_us(consumed_ticks);
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, consumed);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
            }
            // seL4 invokeSchedContext_Consumed sets the caller Running.
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            Ok(())
        }
        INV_SCHEDCONTEXTBIND => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let c = extra.caps[0];
            match c.kind() {
                ObjKind::Tcb(tcb_id) => {
                    if object::sc_bound_task(sc_id) >= 0 || object::tcb_sc(tcb_id) != 0 { return Err(SE_ILLEGAL_OPERATION); }
                    // seL4 decodeSchedContext_Bind: a blocked target TCB requires
                    // a schedulable (released) SC.
                    let btid = object::tcb_bound_tid(tcb_id);
                    if btid > 0 && (btid as usize) < sched::task_count() {
                        let bt = sched::task_ref(btid as usize);
                        let blocked = bt.state == sched::ST_BLOCKED;
                        if blocked && !object::sc_released(sc_id) { return Err(SE_ILLEGAL_OPERATION); }
                    }
                    object::sc_bind(sc_id, object::tcb_bound_tid(tcb_id) as usize);
                    object::tcb_set_sc(tcb_id, sc_id);
                    let bound = object::tcb_bound_tid(tcb_id);
                    if bound > 0 && (bound as usize) < sched::task_count() {
                        if let Some((b, p)) = object::sc_config(sc_id) {
                            sched::bind_sc_refills_pub(bound as usize, sc_id, b, p);
                        }
                        // seL4 schedContext_bindTCB: refill_unblock_check for an
                        // active sporadic SC and enqueue the runnable thread.
                        sched::sc_unblock_check(bound as usize);
                        if sched::is_runnable_state(sched::task_ref(bound as usize).state) {
                            sched::possible_switch_to_pub(bound as usize);
                        }
                    }
                }
                ObjKind::Notification(nid) => {
                    if !object::sc_bind_ntfn(sc_id, nid) { return Err(SE_ILLEGAL_OPERATION); }
                }
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTUNBINDOBJECT => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let c = extra.caps[0];
            match c.kind() {
                ObjKind::Tcb(tcb_id) => {
                    let bound = object::tcb_bound_tid(tcb_id);
                    if object::sc_bound_task(sc_id) != bound { return Err(SE_ILLEGAL_OPERATION); }
                    if bound > 0 && bound as usize == tid { return Err(SE_ILLEGAL_OPERATION); }
                    object::tcb_set_sc(tcb_id, 0);
                    if bound > 0 && (bound as usize) < sched::task_count() { sched::unbind_sc_from_task(bound as usize); }
                    object::sc_unbind_task(if bound > 0 { bound as usize } else { 0 });
                    object::sc_unbind_replies(sc_id);
                    object::sc_complete_yield_to(sc_id);
                }
                ObjKind::Notification(nid) => {
                    if object::notification_sc(nid) != sc_id { return Err(SE_ILLEGAL_OPERATION); }
                    object::sc_unbind_ntfn(sc_id);
                    object::sc_unbind_replies(sc_id);
                    object::sc_complete_yield_to(sc_id);
                }
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTUNBIND => {
            let bound = object::sc_bound_task(sc_id);
            if bound > 0 && bound as usize == tid { return Err(SE_ILLEGAL_OPERATION); }
            if bound > 0 && (bound as usize) < sched::task_count() {
                sched::unbind_sc_from_task(bound as usize);
                object::tcb_set_sc(object::tcb_of_task(bound as usize), 0);
            }
            object::sc_unbind_task(if bound > 0 { bound as usize } else { 0 });
            object::sc_unbind_ntfn(sc_id);
            // seL4 invokeSchedContext_Unbind also detaches pending reply objects.
            object::sc_unbind_replies(sc_id);
            object::sc_complete_yield_to(sc_id);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTYIELDTO => {
            // seL4 decodeSchedContext_YieldTo: the target SC must be bound to a
            // TCB that is not the current thread and whose priority is within
            // the caller's MCP.
            let bound = object::sc_bound_task(sc_id);
            if bound <= 0 || (bound as usize) >= sched::task_count() {
                return Err(SE_ILLEGAL_OPERATION); // inactive SC
            }
            let target = bound as usize;
            if target == tid { return Err(SE_ILLEGAL_OPERATION); } // yield to self
            let cur_mcp = sched::task_ref(tid).mcp as u64;
            let tprio = sched::task_ref(target).prio as u64;
            if tprio > cur_mcp { return Err(SE_ILLEGAL_OPERATION); }
            // invokeSchedContext_YieldTo: make target ready, move it to the
            // front of the ready queue if its priority is lower than ours;
            // otherwise put the caller and target in the queue and resched
            // (the target runs next because we yield to it).
            let cur_prio = sched::task_ref(tid).prio;
            sched::yield_to(tid, target, tprio < cur_prio as u64);
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, 0);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
                t.state = sched::ST_RUNNABLE;
            }
            Ok(())
        }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

// ---------------------------------------------------------------------------
// ASID control / pool
// ---------------------------------------------------------------------------

fn decode_asid_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    #[cfg(target_arch = "x86_64")]
    let label = crate::abi::arch_labels::INV_X86ASIDCONTROLMAKEPOOL;
    #[cfg(target_arch = "aarch64")]
    let label = crate::abi::arch_labels::INV_ARMASIDCONTROLMAKEPOOL;
    #[cfg(target_arch = "riscv64")]
    let label = crate::abi::arch_labels::INV_RISCVASIDCONTROLMAKEPOOL;
    if a.label as u32 != label { return Err(SE_ILLEGAL_OPERATION); }
    if length < 2 || extra.n < 2 { return Err(SE_TRUNCATED_MESSAGE); }
    let index = get_arg(tid, 0);
    let depth = get_arg(tid, 1);
    let untyped_cap = extra.caps[0];
    let root_cap = extra.caps[1];
    let (untyped_id, block_size, is_device) = match untyped_cap.kind() {
        ObjKind::Untyped(id) => (id, untyped_cap.block_size(), untyped_cap.is_device()),
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    // seL4 decodeX86ASIDControlInvocation: first find a free pool (no
    // unallocated pool -> DeleteFirst), then validate the untyped / children.
    let pool_cap = object::asid_pool_find_free_slot();
    let Some(base) = pool_cap else { return Err(SE_DELETE_FIRST); };
    if block_size as u32 != ASID_POOL_BITS || is_device {
        error::set_invalid_capability(1);
        return Err(SE_INVALID_CAPABILITY);
    }
    // seL4 ensureNoChildren only; a non-zero free_index with no children is
    // legal (it is reset when the untyped is retyped as a pool).
    let parent_slot = match extra.slots[0] { Some(s) => s, None => return Err(SE_INVALID_CAPABILITY) };
    if cspace::cte_has_children(tid, parent_slot) { return Err(SE_REVOKE_FIRST); }
    let dest = cspace::lookup_target_slot(tid, root_cap, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    // seL4 decodeASIDControlInvocation: the untyped extent is the cap's own
    // blockSize (a child untyped at offset 0 shares the parent's base).
    let (phys, len) = (untyped_cap.untyped_ptr(), 1u64 << block_size);
    if len < (1u64 << ASID_POOL_BITS) { return Err(SE_INVALID_CAPABILITY); }
    let pid = object::create_asid_pool_from_untyped(base << ASID_POOL_INDEX_BITS, phys).ok_or(SE_NOT_ENOUGH_MEMORY)?;
    object::asid_pool_register_slot(pid, base);
    // seL4 createObject(ASIDPool): the whole 4 KiB untyped becomes the pool's
    // backing store, so the untyped cap is marked full (freeIndex = max) and
    // cannot be retyped again. Write the updated cap back into its slot.
    let full_len = 1u64 << block_size;
    if let Some(uslot) = extra.slots[0] {
        let uc_full = untyped_cap.set_free_index(full_len);
        uslot.set(tid, uc_full);
    }
    let ncap = Cap::asid_pool(base, pid);
    // seL4 performASIDControlInvocation: cteInsert under the parent untyped
    // cap so the pool cap is part of its MDB derivation subtree.
    cspace::cte_insert_new(tid, parent_slot, dest, ncap);
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

fn decode_asid_pool_invocation(a: &Args, pool_id: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    #[cfg(target_arch = "x86_64")]
    let label = crate::abi::arch_labels::INV_X86ASIDPOOLASSIGN;
    #[cfg(target_arch = "aarch64")]
    let label = crate::abi::arch_labels::INV_ARMASIDPOOLASSIGN;
    #[cfg(target_arch = "riscv64")]
    let label = crate::abi::arch_labels::INV_RISCVASIDPOOLASSIGN;
    if a.label as u32 != label { return Err(SE_ILLEGAL_OPERATION); }
    if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    let vcap = extra.caps[0];
    // seL4: the VSpace root cap must be invalid/unmapped (not yet assigned an
    // ASID). x86 also accepts an EPT PML4 cap (asid_map_ept).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let is_ept = matches!(vcap.kind(), ObjKind::EptPml4(_));
    #[cfg(target_arch = "riscv64")]
    let is_ept = false;
    let vs_id = match vcap.kind() {
        ObjKind::VSpace(id) => id,
        ObjKind::EptPml4(id) if is_ept => id,
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    if vcap.mapped() {
        error::set_invalid_capability(1);
        return Err(SE_INVALID_CAPABILITY);
    }
    // seL4: an empty ASID-table slot is FailedLookup(invalid_root); a pool cap
    // that does not match the registered pool is InvalidCapability(0).
    if !object::asid_pool_registered(pool_id) {
        let entry = object::asid_pool_base_of(pool_id)
            .map(|b| object::asid_pool_at_base(b >> crate::abi::ASID_POOL_INDEX_BITS))
            .unwrap_or(0);
        if entry != 0 {
            error::set_invalid_capability(0);
            return Err(SE_INVALID_CAPABILITY);
        }
        error::set_failed_lookup(false, error::LookupFault::invalid_root());
        return Err(SE_FAILED_LOOKUP);
    }
    // seL4 performASIDPoolInvocation: the ASID map stores the root pointer
    // (capPML4BasePtr / capVSpaceBasePtr) — a kernel pointer, not a paddr.
    let _root = if is_ept {
        vs_id
    } else {
        object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?
    };
    // First free ASID in the pool (bit 0 is never handed out: ASID 0 means invalid).
    let asid = match object::asid_pool_alloc(pool_id) { Some(a) => a, None => return Err(SE_DELETE_FIRST) };
    if is_ept {
        object::asid_map_set(asid, object::ASID_MAP_EPT, _root);
    } else {
        object::vspace_set_asid(vs_id, asid);
        object::vspace_assign_pool(_root, pool_id, asid);
        object::asid_map_set(asid, object::ASID_MAP_VSPACE, _root);
    }
    // seL4 performASIDPoolInvocation: write the updated (mapped, ASID-bearing)
    // VSpace/EPT cap back into the slot the extra cap was looked up from.
    let mut nc = vcap;
    nc = nc.set_mapped(true, if is_ept { crate::cap::MAP_EPT } else { crate::cap::MAP_VSPACE }, asid, 0);
    match extra.slots[0] {
        Some(slot) => { slot.set(tid, nc); }
        None => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

// ---------------------------------------------------------------------------
// Frame / PageTable / VSpace
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
fn page_map_label() -> u32 { crate::abi::arch_labels::INV_X86PAGEMAP }
#[cfg(target_arch = "aarch64")]
fn page_map_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGEMAP }
#[cfg(target_arch = "riscv64")]
fn page_map_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGEMAP }

#[cfg(target_arch = "x86_64")]
fn page_unmap_label() -> u32 { crate::abi::arch_labels::INV_X86PAGEUNMAP }
#[cfg(target_arch = "aarch64")]
fn page_unmap_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGEUNMAP }
#[cfg(target_arch = "riscv64")]
fn page_unmap_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGEUNMAP }

#[cfg(target_arch = "x86_64")]
fn page_getaddr_label() -> u32 { crate::abi::arch_labels::INV_X86PAGEGETADDRESS }
#[cfg(target_arch = "aarch64")]
fn page_getaddr_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGEGETADDRESS }
#[cfg(target_arch = "riscv64")]
fn page_getaddr_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGEGETADDRESS }

/// seL4 `ensureNoChildren(slot)` / RevokeFirst check on the invoking slot.
fn cap_has_children(tid: usize, slot: cspace::SlotRef) -> bool {
    cspace::cte_has_children(tid, slot)
}

fn mapped_vs_id(cap: Cap) -> u64 { object::mapped_vs_id(&cap) }

fn decode_frame_invocation(
    a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64, is_call: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    // seL4: a Frame capability carries its base pointer, size and device flag
    // (capFBasePtr / capFSize / capFIsDevice); every frame invocation reads
    // them from the cap — there is no kernel-global frame registry.
    let frame_id = cap.frame_base();
    let frame_sz = 1u64 << crate::cap::frame_size_bits(cap.frame_size() as u8);
    let frame_dev = cap.frame_is_device();
    if label == page_map_label() {
        if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let vaddr = get_arg(tid, 0);
        let rights = Rights::from_word(get_arg(tid, 1));
        let attr = get_arg(tid, 2);
        let vspace_cap = extra.caps[0];
        // aarch64 stage-2 guest mapping: an EPT PML4 cap (OT_ARM_STAGE2, the
        // stage-2 root object) maps a Frame at a guest-physical address IPA.
        #[cfg(target_arch = "aarch64")]
        if crate::extension::arm_stage2::object_enabled() {
        if let ObjKind::EptPml4(s2_id) = vspace_cap.kind() {
            if !vspace_cap.mapped() || vspace_cap.map_type() != crate::cap::MAP_EPT {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            let gpa = vaddr;
            let size = frame_sz;
            let phys = crate::arch::va_to_pa(frame_id);
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            if gpa & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
            let root = object::ept_pml4_pa(s2_id).ok_or(SE_INVALID_CAPABILITY)?;
            let cap_rights = cur.rights();
            // seL4 vm rights bits: READ=1, WRITE=2, EXEC=4.
            let mut perms = 0u64;
            if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { perms |= 2; }
            if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { perms |= 1; }
            if !crate::arch::stage2_map_attr(root, gpa, phys, size, perms, attr) {
                return Err(SE_DELETE_FIRST);
            }
            let s2_asid = vspace_cap.mapped_asid();
            cur = cur.set_mapped(true, crate::cap::MAP_EPT, s2_asid, gpa);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        }
        // seL4 decodeX86FrameInvocation / decodeARMFrameInvocation:
        // isValidNativeRoot(vspaceCap) — the VSpace root must have an ASID
        // (mapped) before a frame can be mapped into it.
        if !cspace::is_valid_vspace(&vspace_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vspace_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let size = frame_sz;
        let phys = crate::arch::va_to_pa(frame_id);
        let cap_rights = cap.rights();
        let cur = cap;
        // seL4 X86Frame/X86Page_Map: a mapped frame cap can only be remapped
        // into the same VSpace (else InvalidCapability(1)) at the same VA
        // (else InvalidArgument(0)).
        if cur.mapped() {
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            if cur.map_type() != crate::cap::MAP_VSPACE || cur.mapped_asid() != vs_asid {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            if cur.mapped_vaddr() != vaddr {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
        }
        // seL4 `vaddr > USER_TOP || vtop > USER_TOP`.
        let top = vaddr.checked_add(size);
        if vaddr > crate::arch::user_top() || top.is_none() || top.unwrap() > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        // Restrict mapping rights by both the frame cap rights and the request.
        let mut vm = Rights::NONE;
        if rights.contains(Rights::READ) && cap_rights.contains(Rights::READ) { vm = vm | Rights::READ; }
        if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) { vm = vm | Rights::WRITE; }
        let mut perms = crate::arch::map::USER;
        if vm.contains(Rights::READ) { perms |= crate::arch::map::READ; }
        if vm.contains(Rights::WRITE) { perms |= crate::arch::map::WRITE; }
        // seL4 makeUserPTE: nonexecutable = ExecuteNever attr || !cap_read.
        let exec_never = {
            #[cfg(target_arch = "x86_64")]
            { false } // x86 user PTEs have no execute-never attribute (xd=0)
            #[cfg(not(target_arch = "x86_64"))]
            { (attr & VM_ATTR_EXECUTE_NEVER) != 0 }
        };
        if vm.contains(Rights::READ) && !exec_never { perms |= crate::arch::map::EXEC; }
        if vaddr & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        // seL4 decodeX86FrameInvocation / decodeARMFrameInvocation /
        // decodeRISCVFrameInvocation: lookupPTSlot must reach a leaf slot at
        // the frame's own page size. Missing intermediate page tables are a
        // FailedLookup (ring 3 creates PageTable objects and maps them); the
        // kernel never allocates page tables implicitly on Page_Map.
        if let Some(bits) = crate::arch::missing_leaf_bits(root, vaddr, size) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        let device_frame = frame_dev;
        if cur.mapped() {
            // Remap: regenerate the leaf with the new rights/attributes; the
            // existing leaf must have been mapped with the same frame size.
            if crate::arch::probe_mapped_size(root, vaddr) != size {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let ok = if device_frame {
                crate::arch::protect_va(root, vaddr, perms, 0)
            } else {
                crate::arch::protect_va(root, vaddr, perms, attr)
            };
            if !ok { return Err(SE_ALIGNMENT_ERROR); }
            object::note_vspace_mutation(root);
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            let nc = cur.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
            slot.set(tid, nc);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        // seL4 Page_Map overwrite semantics: x86/ARM overwrite an existing
        // leaf at the same VA (flush old mapping, then install); riscv returns
        // DeleteFirst when the VA is already mapped (RISCVPageMap).
        let prev_sz = crate::arch::probe_mapped_size(root, vaddr);
        #[cfg(target_arch = "riscv64")]
        { if prev_sz != 0 { return Err(SE_DELETE_FIRST); } }
        #[cfg(not(target_arch = "riscv64"))]
        {
            if prev_sz != 0 {
                if prev_sz != size { return Err(SE_DELETE_FIRST); }
                // seL4 frame caps carry no mapping refcount: replacing a leaf
                // just overwrites the PTE (the old frame cap keeps its own
                // mapping fields; finaliseCap(frame) unmaps by its own VA).
                if !crate::arch::unmap_va(root, vaddr) { return Err(SE_DELETE_FIRST); }
            }
        }
        // seL4 Page_Map: a Frame retyped from a device untyped is mapped with
        // device memory attributes (uncached, device-ordered) and is never
        // treated as normal RAM.
        if device_frame {
            if size != crate::arch::page_size() { return Err(SE_INVALID_ARGUMENT); }
            if !crate::arch::map_device_page(root, vaddr, phys, perms, attr) { return Err(SE_ALIGNMENT_ERROR); }
        } else if !crate::arch::map_page_size(root, vaddr, phys, perms, attr, size) {
            return Err(SE_ALIGNMENT_ERROR);
        }
        if prev_sz != 0 { object::note_vspace_mutation(root); } else { object::note_vspace_fresh_map(root); }
        // Record mapping on the frame cap.
        let mut nc = cap;
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, nc);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if {
        #[cfg(target_arch = "x86_64")]
        { label == crate::abi::arch_labels::INV_X86PAGEMAPIO }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    } {
        // seL4 decodeX86IOMapInvocation (X86PageMapIO): map a 4 KiB Frame into
        // an IOSpace's I/O page table at `ioaddr` with DMA rights.
        #[cfg(target_arch = "x86_64")]
        {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ioaddr = get_arg(tid, 1);
            let io_cap = extra.caps[0];
            let size = frame_sz;
            // seL4: X86PageMapIO: Invalid page size (SmallPage only).
            if size != crate::arch::page_size() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            // seL4 decodeX86IOMapInvocation: the extra cap must be a
            // cap_io_space_cap (InvalidCapability(0)), and its CapData
            // pci_request_id must not be asidInvalid (0).
            match io_cap.kind() {
                ObjKind::IOSpace(_) => {
                    if io_cap.io_space_pci_device() == 0 {
                        error::set_invalid_capability(0);
                        return Err(SE_INVALID_CAPABILITY);
                    }
                }
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            }
            let rid = io_cap.io_space_pci_device() as u16;
            // seL4: ioaddr is masked to the page size (no AlignmentError).
            let ioaddr = ioaddr & !0xfff;
            let phys = crate::arch::va_to_pa(frame_id);
            // seL4: write = dmaAllowWrite && vmRights == VMReadWrite;
            // read = dmaAllowRead && vmRights != VMKernelOnly.
            let dma_rights = Rights::from_word(get_arg(tid, 0));
            let vm = cur.frame_vm_rights();
            let write = dma_rights.contains(Rights::WRITE) && vm == crate::cap::VM_RIGHTS_RW;
            let read = dma_rights.contains(Rights::READ) && vm != crate::cap::VM_RIGHTS_NONE;
            if !(write || read) {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            // seL4: context entry must be present (set by IOPageTable_Map),
            // the walk must reach an empty leaf slot; else FailedLookup /
            // DeleteFirst.
            if let Err(e) = crate::vmm::iommu_map_iopage(rid, ioaddr, phys, write, read) {
                match e {
                    SE_FAILED_LOOKUP => error::set_failed_lookup(false,
                        error::LookupFault::missing_capability(0)),
                    _ => {}
                }
                return Err(e);
            }
            cur = cur.set_mapped(true, crate::cap::MAP_IOSPACE, rid as u64, ioaddr);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        #[cfg(not(target_arch = "x86_64"))]
        { return Err(SE_ILLEGAL_OPERATION); }
    } else if label == page_unmap_label() {
        // seL4 Page_Unmap (performX86FrameInvocationUnmap -> unmapPage): remove
        // only this cap's mapping (mapped VSpace + VA), sized to the frame.
        let mut cap = cap;
        let size = frame_sz;
        let phys = Some(crate::arch::va_to_pa(frame_id));
        if cap.mapped() {
            let mut done = false;
            #[cfg(target_arch = "x86_64")]
            match cap.map_type() {
                crate::cap::MAP_IOSPACE => {
                    // seL4 unmapIOPage(cap): clear the leaf at the cap's
                    // mapped ASID (PCI rid) / mapped address when it still
                    // points at capFBasePtr.
                    crate::vmm::iommu_unmap_iopage(cap.mapped_asid() as u16,
                        cap.mapped_vaddr(), frame_id);
                    done = true;
                }
                crate::cap::MAP_EPT => {
                    let root = object::ept_pml4_by_ref(cap.mapped_asid());
                    if root != 0 {
                        if crate::arch::ept_unmap(root, cap.mapped_vaddr()) { done = true; }
                    }
                }
                _ => {}
            }
            #[cfg(target_arch = "aarch64")]
            if cap.map_type() == crate::cap::MAP_EPT {
                if let Some(root) = object::ept_pml4_pa(object::ept_pml4_by_ref(cap.mapped_asid())) {
                    if crate::arch::stage2_unmap(root, cap.mapped_vaddr()) { done = true; }
                }
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            let _ = &mut done;
            if !done && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                    let va = cap.mapped_vaddr();
                    // Only clear the leaf when it really maps this frame at the
                    // frame's own size (a huge/small mix must not drop a leaf
                    // belonging to another cap).
                    let leaf_sz = crate::arch::probe_mapped_size(root, va);
                    let pa = crate::arch::probe_paddr(root, va).map(|p| p & !(size - 1));
                    if leaf_sz == size && (phys.is_none() || pa == phys) {
                        let _ = crate::arch::unmap_va(root, va);
                    }
                    object::note_vspace_mutation(root);
                }
            }
            cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if {
        #[cfg(target_arch = "x86_64")]
        { label == crate::abi::arch_labels::INV_X86PAGEMAPEPT }
        #[cfg(not(target_arch = "x86_64"))]
        { false }
    } {
        // seL4 decodeX86EPTPageMap: map a Frame into an EPT PML4 at guest
        // physical address `vaddr` with EPT R/W/X permissions (attr 6 =
        // Uncached, 0 = Uncacheable per seL4_X86_EPT_VMAttributes).
        #[cfg(target_arch = "x86_64")]
        {
            if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let gpa = get_arg(tid, 0);
            let rights = Rights::from_word(get_arg(tid, 1));
            let attr = get_arg(tid, 2);
            let ept_id = match extra.caps[0].kind() {
                ObjKind::EptPml4(id) => id,
                _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            };
            // seL4 decodeX86EPTPageMap: the EPT PML4 cap must be mapped (ASID
            // assigned) and findEPTForASID(asid) must resolve to this root.
            if !extra.caps[0].mapped() || extra.caps[0].map_type() != crate::cap::MAP_EPT {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let ept_asid = extra.caps[0].ept_mapped_asid();
            if ept_asid == 0 || object::ept_pml4_by_asid(ept_asid) != ept_id {
                error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
            }
            let root = ept_id;
            let size = frame_sz;
            let phys = crate::arch::va_to_pa(frame_id);
            let mut cur = cap;
            if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            // seL4 ept.c: gpa is masked down to the EPT page size (no AlignmentError).
            let gpa = gpa & !(size - 1);
            let cap_rights = cur.rights();
            // seL4 makeEPTPTE/makeEPTPDELargePage: VMKernelOnly (no read with
            // rights mask/intersection) yields an invalid PTE, i.e. no guest
            // access; otherwise read=1, write per WritableFromVMRights,
            // execute=1 independent of the read right.
            let can_read = (rights.contains(Rights::READ) || rights.contains(Rights::WRITE))
                && (cap_rights.contains(Rights::READ) || cap_rights.contains(Rights::WRITE));
            if !can_read { return Err(SE_INVALID_CAPABILITY); }
            // seL4 VM rights bits: READ=1, WRITE=2, EXEC=4.
            let mut perms = 1u64 | 4u64;
            if rights.contains(Rights::WRITE) && cap_rights.contains(Rights::WRITE) {
                perms |= 2u64;
            }
            if !crate::arch::ept_map_attr(root, gpa, phys, size, perms, attr) { return Err(SE_DELETE_FIRST); }
            cur = cur.set_mapped(true, crate::cap::MAP_EPT, ept_asid, gpa);
            slot.set(tid, cur);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        #[cfg(not(target_arch = "x86_64"))]
        { return Err(SE_ILLEGAL_OPERATION); }
    } else if {
        #[cfg(target_arch = "aarch64")]
        { matches!(label, crate::abi::arch_labels::INV_ARMPAGECLEAN_DATA
            | crate::abi::arch_labels::INV_ARMPAGEINVALIDATE_DATA
            | crate::abi::arch_labels::INV_ARMPAGECLEANINVALIDATE_DATA
            | crate::abi::arch_labels::INV_ARMPAGEUNIFY_INSTRUCTION) }
        #[cfg(not(target_arch = "aarch64"))]
        { false }
    } {
        #[cfg(target_arch = "aarch64")]
        {
            #[allow(unused_imports)]
            use crate::abi::arch_labels::*;
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let cap = slot.cap(tid);
            if !cap.mapped() || cap.map_type() != crate::cap::MAP_VSPACE {
                return Err(SE_ILLEGAL_OPERATION);
            }
            let root = object::vspace_root(mapped_vs_id(cap)).ok_or_else(|| {
                error::set_failed_lookup(false, error::LookupFault::invalid_root());
                SE_FAILED_LOOKUP
            })?;
            let start = get_arg(tid, 0);
            let end = get_arg(tid, 1);
            if end <= start {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            let page_size = frame_sz;
            if start >= page_size || end > page_size {
                error::set_range_error(0, page_size - 1);
                return Err(SE_RANGE_ERROR);
            }
            let phys = crate::arch::va_to_pa(frame_id);
            let pstart = phys + start;
            let base = cap.mapped_vaddr();
            let _ = arm_cache_flush(label, root, base + start, base + end, pstart);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        #[cfg(not(target_arch = "aarch64"))]
        { return Err(SE_ILLEGAL_OPERATION); }
    } else if label == page_getaddr_label() {
        let phys = crate::arch::va_to_pa(frame_id);
        if is_call {
            let t = sched::task_mut(tid);
            regs::set_mr(&mut t.regs, 0, phys);
            regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
            regs::set(&mut t.regs, regs::BADGE_REG, 0);
            t.state = sched::ST_RUNNABLE;
        }
        Ok(())
    } else {
        Err(SE_ILLEGAL_OPERATION)
    }
}

#[cfg(target_arch = "x86_64")]
fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_X86PAGETABLEMAP }
#[cfg(target_arch = "x86_64")]
fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_X86PAGETABLEUNMAP }
#[cfg(target_arch = "aarch64")]
fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGETABLEMAP }
#[cfg(target_arch = "aarch64")]
fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_ARMPAGETABLEUNMAP }
#[cfg(target_arch = "riscv64")]
fn pt_map_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGETABLEMAP }
#[cfg(target_arch = "riscv64")]
fn pt_unmap_label() -> u32 { crate::abi::arch_labels::INV_RISCVPAGETABLEUNMAP }

/// seL4 x86_64 X86PDPTMap/Unmap (level 1) and X86PageDirectoryMap/Unmap
/// (level 2); `decode_pagetable_invocation` handles PageTable (level 3).
/// Map checks: cap unmapped, vspace valid, vaddr aligned to the level's table
/// size and <= USER_TOP, parent table present, target entry empty; the cap is
/// written back mapped with the VSpace id + vaddr. Unmap requires a final cap
/// (RevokeFirst otherwise), detaches from the parent and zeroes the table page.
#[cfg(target_arch = "x86_64")]
fn x86_table_invoke(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64, level: u64, map: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if map {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let cap = slot.cap(tid);
        if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        // seL4 decodeX86PageDirectoryInvocation / decodeX64PDPTInvocation:
        // vaddr is masked down to the table's own span (no AlignmentError).
        let align = 1u64 << (12 + 9 * (4 - level));
        let vaddr = get_arg(tid, 0) & !(align - 1);
        let vs_cap = extra.caps[0];
        if !cspace::is_valid_vspace(&vs_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        if vaddr > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        if let Some(bits) = crate::arch::table_parent_missing_bits(root, level, vaddr) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        // seL4 lookupPDPTSlot/lookupPDSlot: only the parent slot at this
        // level must be free; a leaf mapping at a different lower index does
        // not conflict.
        if crate::arch::slot_present_at(root, level, vaddr) { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        let mut nc = cap;
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, nc);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else {
        let cap = slot.cap(tid);
        if cap_has_children(tid, slot) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
            if let Some(table_pa) = object::pagetable_pa(pt_id) {
                let vaddr = cap.mapped_vaddr();
                let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                // seL4 clearMemory: zero the detached table page.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
            }
            let mut nc = cap;
            nc = nc.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, nc);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
}

fn decode_pagetable_invocation(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    // x86_64 seL4 decodeX86MMUInvocation: PDPT (39/40), PageDirectory (41/42)
    // and PageTable (43/44) each have their own Map/Unmap labels; a cap of
    // the wrong level rejects the invocation as IllegalOperation.
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        // seL4 decodeX86MMUInvocation: the capability type selects the level
        // (page_table_cap=PT=3, page_directory_cap=PD=2, pdpt_cap=1); a cap
        // invoked with another level's label is IllegalOperation.
        let cap = slot.cap(tid);
        let cap_level = object::pagetable_level_from_cap(&cap);
        if label == INV_X86PDPTMAP || label == INV_X86PDPTUNMAP {
            if cap_level != Some(1) { return Err(SE_ILLEGAL_OPERATION); }
            return x86_table_invoke(a, pt_id, slot, length, 1, label == INV_X86PDPTMAP);
        }
        if label == INV_X86PAGEDIRECTORYMAP || label == INV_X86PAGEDIRECTORYUNMAP {
            if cap_level != Some(2) { return Err(SE_ILLEGAL_OPERATION); }
            return x86_table_invoke(a, pt_id, slot, length, 2, label == INV_X86PAGEDIRECTORYMAP);
        }
        if label == INV_X86PAGETABLEMAP || label == INV_X86PAGETABLEUNMAP {
            // X86PageTableMap/Unmap are only valid on a level-3 PageTable cap;
            // a PDPT/PD cap invoked with these labels is IllegalOperation.
            if cap_level != Some(3) { return Err(SE_ILLEGAL_OPERATION); }
        }
    }
    #[cfg(target_arch = "aarch64")]
    if label == pt_map_label() || label == pt_unmap_label() {
        // seL4 decodeARMPageTableInvocation: lookupPTSlot auto-level — the
        // table is installed at the first free level along the walk (L1 in the
        // root, L2 in an L1, L3 in an L2); no intermediate allocation.
        if label == pt_map_label() {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let cap = slot.cap(tid);
            if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let vaddr = get_arg(tid, 0);
            if vaddr > crate::arch::user_top() {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let vs_cap = extra.caps[0];
            if !cspace::is_valid_vspace(&vs_cap) {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
            let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
            let level = match crate::arch::attach_table_auto(root, vaddr, table_pa) {
                Some(l) => l,
                None => return Err(SE_DELETE_FIRST),
            };
            let bits = match level { 1 => 39u32, 2 => 30, _ => 21 };
            let mapped_vaddr = vaddr & !((1u64 << bits) - 1);
            let mut nc = cap;
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            nc = nc.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, mapped_vaddr);
            slot.set(tid, nc);
                object::note_vspace_mutation(root);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        } else {
            let cap = slot.cap(tid);
            if cap_has_children(tid, slot) {
                error::set_revoke_first(0);
                return Err(SE_REVOKE_FIRST);
            }
            let mut cap = cap;
            if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(table_pa) = object::pagetable_pa(pt_id) {
                    let vaddr = cap.mapped_vaddr();
                    if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                        let _ = crate::arch::detach_table_auto(root, vaddr, table_pa);
                        unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                        object::note_vspace_mutation(root);
                    }
                    }
                cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
                slot.set(tid, cap);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    #[cfg(target_arch = "riscv64")]
    if label == pt_map_label() || label == pt_unmap_label() {
        // seL4 decodeRISCVPageTableInvocation: lookupPTSlot decides the level
        // (L1 table in the root or L0 table in an existing L1); no fixed
        // level is carried by the capability.
        if label == pt_map_label() {
            if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let mut cap = slot.cap(tid);
            if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            let vaddr = get_arg(tid, 0);
            if vaddr >= crate::arch::user_top() {
                error::set_invalid_argument(0);
                return Err(SE_INVALID_ARGUMENT);
            }
            let vs_cap = extra.caps[0];
            if !cspace::is_valid_vspace(&vs_cap) {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
            let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
            let level = match crate::arch::attach_table_auto(root, vaddr, table_pa) {
                Some(l) => l,
                None => return Err(SE_DELETE_FIRST),
            };
            let mapped_vaddr = vaddr & !((1u64 << (12 + 9 * (2 - level + 1) as u32)) - 1);
            let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
            cap = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, mapped_vaddr);
            slot.set(tid, cap);
                object::note_vspace_mutation(root);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        } else {
            let cap = slot.cap(tid);
            if cap_has_children(tid, slot) {
                error::set_revoke_first(0);
                return Err(SE_REVOKE_FIRST);
            }
            let mut cap = cap;
            if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
                if let Some(table_pa) = object::pagetable_pa(pt_id) {
                    let vaddr = cap.mapped_vaddr();
                    if let Some(root) = object::vspace_root(mapped_vs_id(cap)) {
                        let _ = crate::arch::detach_table_auto(root, vaddr, table_pa);
                        unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                        object::note_vspace_mutation(root);
                    }
                    }
                cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
                slot.set(tid, cap);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    if label == pt_map_label() {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let mut cap = slot.cap(tid);
        if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        // seL4 decodeX86PageTableInvocation / decodeARMPageTableInvocation:
        // vaddr is masked down to the PT span (no AlignmentError); USER_TOP
        // is checked below.
        let vaddr = get_arg(tid, 0) & !0xfff;
        if vaddr > crate::arch::user_top() {
            error::set_invalid_argument(0);
            return Err(SE_INVALID_ARGUMENT);
        }
        let vs_cap = extra.caps[0];
        if !cspace::is_valid_vspace(&vs_cap) {
            error::set_invalid_capability(1);
            return Err(SE_INVALID_CAPABILITY);
        }
        let vs_id = match vs_cap.kind() { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
        // seL4 lookupPDSlot/lookupPDPTSlot: the parent table must exist; a
        // missing parent is FailedLookup with the missing bits left.
        if let Some(bits) = crate::arch::table_parent_missing_bits(root, level, vaddr) {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(bits));
            return Err(SE_FAILED_LOOKUP);
        }
        // seL4 DeleteFirst when the target slot is occupied (leaf or table).
        if crate::arch::probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST); }
        if crate::arch::pt_table_at(root, level, vaddr).is_some() { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        let vs_asid = object::vspace_get_asid(vs_id).unwrap_or(0);
        cap = cap.set_mapped(true, crate::cap::MAP_VSPACE, vs_asid, vaddr);
        slot.set(tid, cap);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else if label == pt_unmap_label() {
        // seL4 decodeX86PageTableInvocation(Unmap): the cap must be the final
        // capability and mapped; then unmapPageTable + clearMemory.
        let cap = slot.cap(tid);
        if cap_has_children(tid, slot) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        let mut cap = cap;
        if cap.mapped() && cap.map_type() == crate::cap::MAP_VSPACE {
            if let Some(table_pa) = object::pagetable_pa(pt_id) {
                let vaddr = cap.mapped_vaddr();
                let level = object::pagetable_level_from_cap(&cap).unwrap_or(3);
                let _ = object::vspace_detach_table(mapped_vs_id(cap), level, vaddr, table_pa);
                // seL4 clearMemory: zero the detached table page so stale
                // entries cannot resurface.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, crate::arch::page_size() as usize) };
                if let Some(root) = object::vspace_root(mapped_vs_id(cap)) { object::note_vspace_mutation(root); }
            }
            cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0);
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else {
        Err(SE_ILLEGAL_OPERATION)
    }
}

#[cfg(target_arch = "aarch64")]
fn vspace_clean_label() -> u32 { crate::abi::arch_labels::INV_ARMVSPACECLEAN_DATA }

#[cfg(target_arch = "aarch64")]
fn arm_cache_flush(label: u32, root: u64, start: u64, end: u64, pstart: u64) -> bool {
    // seL4 doFlush: clean/invalidate by PA over the exact [pstart, pstart+(end-start))
    // range; Unify = clean PoU + invalidate I by VA over [start, end).
    use crate::abi::arch_labels::*;
    let pa_start = pstart & !63;
    let pa_end = pstart + (end - start);
    unsafe {
        match label {
            INV_ARMVSPACECLEAN_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACEINVALIDATE_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc ivac, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACECLEANINVALIDATE_DATA => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc civac, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb sy", options(nostack));
            }
            INV_ARMVSPACEUNIFY_INSTRUCTION => {
                let mut p = pa_start;
                while p < pa_end { core::arch::asm!("dc cvau, {}", in(reg) p, options(nostack)); p += 64; }
                core::arch::asm!("dsb ish", options(nostack));
                let mut va = start & !63;
                while va < end { core::arch::asm!("ic ivau, {}", in(reg) va, options(nostack)); va += 64; }
                core::arch::asm!("dsb ish", "isb", options(nostack));
            }
            _ => { let _ = (root, pa_start); return false; }
        }
    }
    true
}

#[cfg(not(target_arch = "aarch64"))]
fn arm_cache_flush(_label: u32, _root: u64, _start: u64, _end: u64, _pstart: u64) -> bool { false }

fn decode_vspace_invocation(a: &Args, vs_id: u64, length: u64, slot: cspace::SlotRef) -> Result<(), u64> {
    let _ = a;
    #[cfg(target_arch = "aarch64")]
    let tid = a.tid;
    #[cfg(target_arch = "aarch64")]
    {
        use crate::abi::arch_labels::*;
        let label = a.label as u32;
        if label == INV_ARMVSPACECLEAN_DATA
            || label == INV_ARMVSPACEINVALIDATE_DATA
            || label == INV_ARMVSPACECLEANINVALIDATE_DATA
            || label == INV_ARMVSPACEUNIFY_INSTRUCTION
        {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let start = get_arg(tid, 0);
            let end = get_arg(tid, 1);
            // seL4 decodeARMVSpaceRootInvocation: sanity check the range first.
            if end <= start {
                error::set_invalid_argument(1);
                return Err(SE_INVALID_ARGUMENT);
            }
            if end > crate::arch::user_top() {
                return Err(SE_ILLEGAL_OPERATION);
            }
            // seL4 decodeARMVSpaceRootInvocation: isValidNativeRoot(cap)
            // (VSpace cap mapped) is checked before findVSpaceForASID, so an
            // unmapped VSpace cap is InvalidCapability(0) (not FailedLookup).
            if !slot.cap(tid).vspace_is_mapped() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            let root = match object::vspace_root(vs_id) {
                Some(r) => r,
                None => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            };
            let asid = match object::vspace_get_asid(vs_id) {
                Some(a) if a != 0 && object::asid_map_type(a) == object::ASID_MAP_VSPACE => a,
                _ => {
                    error::set_failed_lookup(false, error::LookupFault::invalid_root());
                    return Err(SE_FAILED_LOOKUP);
                }
            };
            let _ = asid;
            // lookupPTSlot(vspaceRoot, start): resolve the leaf page containing
            // start. If it is not mapped, succeed silently (no stale data).
            let (pa, leaf_size, writable) = match crate::arch::resolve_leaf(root, start) {
                Some(v) => v,
                None => {
                    sched::task_mut(tid).state = sched::ST_RUNNABLE;
                    complete_invocation_success(tid, a.is_call);
                    return Ok(());
                }
            };
            // Refuse to cross a page boundary (the resolved leaf's size, so a
            // 2 MiB/1 GiB huge page allows the whole frame range).
            let leaf_base = start & !(leaf_size - 1);
            if leaf_base != ((end - 1) & !(leaf_size - 1)) {
                error::set_range_error(start, leaf_base + leaf_size - 1);
                return Err(SE_RANGE_ERROR);
            }
            // Invalidate_Data on a read-only mapping requires write rights.
            if label == INV_ARMVSPACEINVALIDATE_DATA && !writable {
                return Err(SE_ILLEGAL_OPERATION);
            }
            let pstart = (pa & !(leaf_size - 1)) + (start & (leaf_size - 1));
            let _ = arm_cache_flush(label, root, start, end, pstart);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    let _ = (vs_id, length, slot);
    Err(SE_ILLEGAL_OPERATION)
}

fn decode_vcpu_invocation(a: &Args, vcpu_id: u64, length: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_X86VCPUSETTCB => {
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let tcb_id = match extra.caps[0].kind() {
                    ObjKind::Tcb(id) => id,
                    _ => return Err(SE_ILLEGAL_OPERATION), // seL4: wrong type -> IllegalOperation
                };
                // seL4 invokeSetTCB: overwrite any previous binding in both the
                // TCB (tcbVCPU) and the VCPU (vcpuTCB); unbind the old pair.
                let prev_tcb = object::vcpu_tcb(vcpu_id);
                if prev_tcb != 0 && prev_tcb != tcb_id {
                    object::tcb_set_vcpu(prev_tcb, 0);
                    let ptid = object::tcb_bound_tid(prev_tcb);
                    if ptid > 0 && (ptid as usize) < sched::task_count() {
                        let t = sched::task_mut(ptid as usize);
                        if t.vcpu_obj == vcpu_id { t.vcpu_obj = 0; }
                    }
                }
                let prev_vcpu = object::tcb_vcpu(tcb_id).unwrap_or(0);
                if prev_vcpu != 0 && prev_vcpu != vcpu_id {
                    let _ = object::vcpu_set_tcb(prev_vcpu, 0);
                    if let Some(pt) = object::task_of_vcpu(prev_vcpu) {
                        let t = sched::task_mut(pt);
                        if t.vcpu_obj == prev_vcpu { t.vcpu_obj = 0; }
                    }
                }
                let bound = object::tcb_bound_tid(tcb_id);
                if bound >= 0 && (bound as usize) < sched::task_count() {
                    sched::task_mut(bound as usize).vcpu_obj = vcpu_id;
                }
                object::tcb_set_vcpu(tcb_id, vcpu_id);
                let _ = object::vcpu_set_tcb(vcpu_id, tcb_id);
                // Apply any EPT root already set on this TCB (TCB_SetEPTRoot
                // may have run before the VCPU was bound).
                let ept_id = object::tcb_vcpu_ept(tcb_id);
                if ept_id != 0 {
                    if let (Some(pa), Some(h)) = (object::ept_pml4_pa(ept_id), object::vcpu_handle(vcpu_id)) {
                        let _ = crate::vmm::set_ept_root(h, pa, ept_id);
                    }
                }
            }
            INV_X86VCPUREADVMCS => {
                // seL4 decodeReadVMCS: missing length is IllegalOperation.
                if length < 1 { return Err(SE_ILLEGAL_OPERATION); }
                let field = get_arg(tid, 0) as u32;
                let val = object::vcpu_vmread(vcpu_id, field as u64).ok_or(SE_ILLEGAL_OPERATION)?;
                if is_call {
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                }
                // seL4 invokeReadVMCS leaves the thread Running (not Restart):
                // the 1-word reply is not overwritten by an empty kernel reply.
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                return Ok(());
            }
            INV_X86VCPUWRITEVMCS => {
                // seL4 decodeWriteVMCS: missing length is IllegalOperation.
                if length < 2 { return Err(SE_ILLEGAL_OPERATION); }
                let field = get_arg(tid, 0) as u32;
                let val = get_arg(tid, 1);
                if !object::vcpu_vmwrite(vcpu_id, field as u64, val) { return Err(SE_ILLEGAL_OPERATION); }
                if is_call {
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                }
                // seL4 invokeWriteVMCS sets ThreadState_Running; keep the reply.
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                return Ok(());
            }
            INV_X86VCPUENABLEIOPORT | INV_X86VCPUDISABLEIOPORT => {
                if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
                if label == INV_X86VCPUENABLEIOPORT && extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let low = get_arg(tid, 0);
                let high = get_arg(tid, 1);
                if high > 0xffff || low > high { return Err(SE_INVALID_ARGUMENT); }
                if label == INV_X86VCPUENABLEIOPORT {
                    // seL4: the range must be within the supplied I/O port cap.
                    // seL4 io_port_cap carries the [first, last] range.
                    let (first, last) = match extra.caps[0].kind() {
                        ObjKind::IoPort(_) => (extra.caps[0].io_port_first(), extra.caps[0].io_port_last()),
                        _ => return Err(SE_ILLEGAL_OPERATION),
                    };
                    if low < first || high > last {
                        error::set_invalid_argument(0);
                        return Err(SE_INVALID_ARGUMENT);
                    }
                    // seL4 invokeEnableIOPort: clear the port range from the
                    // previously assigned VCPU (clearVPIDIOPortMappings) before
                    // recording this VCPU id on the IOPort cap (capIOPortVPID).
                    let mut iocap = extra.caps[0];
                    let prev_vcpu = iocap.mapped_asid();
                    if prev_vcpu != 0 && prev_vcpu != vcpu_id {
                        if let Some(ph) = object::vcpu_handle(prev_vcpu) {
                            let _ = crate::vmm::set_io_bitmap(ph, first as u16, last as u16, true);
                        }
                    }
                    iocap = iocap.set_mapped(false, crate::cap::MAP_NONE, vcpu_id, 0);
                    if let Some(slot) = extra.slots[0] { slot.set(tid, iocap); }
                }
                let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
                // seL4 invokeEnableIOPort: setIOPortMask(vcpu->io, low, high,
                // false) clears the trap bits (pass-through); Disable sets them.
                let trap = label == INV_X86VCPUDISABLEIOPORT;
                if !crate::vmm::set_io_bitmap(h, low as u16, high as u16, trap) {
                    return Err(SE_ILLEGAL_OPERATION);
                }
            }
            INV_X86VCPUWRITEREGISTERS => {
                if length < 15 { return Err(SE_TRUNCATED_MESSAGE); }
                let mut regs15 = [0u64; 15];
                for i in 0..15 { regs15[i] = get_arg(tid, i); }
                let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
                if !crate::vmm::write_registers(h, &regs15) { return Err(SE_ILLEGAL_OPERATION); }
            }
            // CONFIG_X86_64_VTX_64BIT_GUESTS MSR virtualization invocations.
            // seL4 only virtualizes LSTAR, STAR, CSTAR and FMASK.
            INV_X86VCPUWRITEMSRS | INV_X86VCPUREADMSR => {
                if length < 1 { return Err(SE_ILLEGAL_OPERATION); }
                let field = get_arg(tid, 0);
                let is_write = label == INV_X86VCPUWRITEMSRS;
                if is_write && length < 2 { return Err(SE_ILLEGAL_OPERATION); }
                let val = if is_write { get_arg(tid, 1) } else { 0 };
                // MSR numbers (Intel SDM): STAR 0xc0000081, LSTAR 0xc0000082,
                // CSTAR 0xc0000083, FMASK 0xc0000084.
                let which = match field {
                    0xc000_0082 => 4u32, // LSTAR
                    0xc000_0081 => 3u32, // STAR
                    0xc000_0083 => 5u32, // CSTAR
                    0xc000_0084 => 6u32, // FMASK
                    // seL4 decodeVCPUReadMSR allows IA32_VMX_MISC (0x485).
                    0x485 if !is_write => {
                        let v = crate::vmm::msr_read(0x485);
                        // seL4 invokeReadMSR always sets MR0 and msgInfo, and
                        // leaves the thread Running (not Restart, which would
                        // overwrite the 1-word reply with the empty success).
                        let t = sched::task_mut(tid);
                        regs::set_mr(&mut t.regs, 0, v);
                        regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                        regs::set(&mut t.regs, regs::BADGE_REG, 0);
                        t.state = sched::ST_RUNNABLE;
                        return Ok(());
                    }
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
                if !crate::vmm::vcpu_valid(h) { return Err(SE_ILLEGAL_OPERATION); }
                if is_write {
                    crate::vmm::set_guest_msr_shadow(h, which, val);
                    // seL4 invokeWriteMSR sets MR0 = value and ThreadState_Restart
                    // (the common completion sends the empty success reply).
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                } else {
                    let v = crate::vmm::get_guest_msr_shadow(h, which).unwrap_or(0);
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, v);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                    // seL4 invokeReadMSR sets ThreadState_Running: the 1-word
                    // reply survives (no empty success overwrite).
                    t.state = sched::ST_RUNNABLE;
                    return Ok(());
                }
            }
            _ => return Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_ARMVCPUSETTCB => {
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let tcb_id = match extra.caps[0].kind() {
                    ObjKind::Tcb(id) => id,
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                // seL4 decodeVCPUSetTCB: overwrite any previous binding in both
                // the TCB and the VCPU (dissociateVcpuTcb).
                let prev_tcb = object::vcpu_tcb(vcpu_id);
                if prev_tcb != 0 && prev_tcb != tcb_id {
                    object::tcb_set_vcpu(prev_tcb, 0);
                    let ptid = object::tcb_bound_tid(prev_tcb);
                    if ptid > 0 && (ptid as usize) < sched::task_count() {
                        let t = sched::task_mut(ptid as usize);
                        if t.vcpu_obj == vcpu_id { t.vcpu_obj = 0; }
                    }
                }
                let prev_vcpu = object::tcb_vcpu(tcb_id).unwrap_or(0);
                if prev_vcpu != 0 && prev_vcpu != vcpu_id {
                    let _ = object::vcpu_set_tcb(prev_vcpu, 0);
                    let pvtid = object::task_of_vcpu(prev_vcpu);
                    if let Some(pt) = pvtid {
                        let t = sched::task_mut(pt);
                        if t.vcpu_obj == prev_vcpu { t.vcpu_obj = 0; }
                    }
                }
                let bound = object::tcb_bound_tid(tcb_id);
                if bound >= 0 && (bound as usize) < sched::task_count() {
                    sched::task_mut(bound as usize).vcpu_obj = vcpu_id;
                }
                object::tcb_set_vcpu(tcb_id, vcpu_id);
                let _ = object::vcpu_set_tcb(vcpu_id, tcb_id);
                let ept_id = object::tcb_vcpu_ept(tcb_id);
                if ept_id != 0 {
                    if let (Some(pa), Some(h)) = (object::ept_pml4_pa(ept_id), object::vcpu_handle(vcpu_id)) {
                        let _ = crate::vmm::set_ept_root(h, pa, ept_id);
                    }
                }
            }
            INV_ARMVCPUREADREG => {
                // seL4 decodeVCPUReadReg: field >= seL4_VCPUReg_Num ->
                // InvalidArgument(1); length < 1 -> TruncatedMessage.
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let field = get_arg(tid, 0);
                if field >= 25 {
                    error::set_invalid_argument(1);
                    return Err(SE_INVALID_ARGUMENT);
                }
                let val = object::vcpu_read_reg(vcpu_id, field).ok_or(SE_ILLEGAL_OPERATION)?;
                if is_call {
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                }
                // seL4 invokeVCPUReadReg sets ThreadState_Running; the 1-word
                // reply (MR0 + msgInfo length 1) must survive the syscall.
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                return Ok(());
            }
            INV_ARMVCPUWRITEREG => {
                if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
                let field = get_arg(tid, 0);
                let val = get_arg(tid, 1);
                if field >= 25 {
                    error::set_invalid_argument(1);
                    return Err(SE_INVALID_ARGUMENT);
                }
                if !object::vcpu_write_reg(vcpu_id, field, val) { return Err(SE_ILLEGAL_OPERATION); }
            }
            INV_ARMVCPUINJECTIRQ => {
                // seL4 aarch64: MR0 = vid | priority<<16 | group<<24 | index<<32
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let mr0 = get_arg(tid, 0);
                let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
                crate::vmm::inject_irq_mr0(h, mr0)?;
            }
            INV_ARMVCPUACKVPPI => {
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let irq = get_arg(tid, 0);
                let h = object::vcpu_handle(vcpu_id).ok_or(SE_ILLEGAL_OPERATION)?;
                crate::vmm::ack_vppi(h, irq)?;
            }
            _ => return Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        let _ = (vcpu_id, extra, length, is_call, label, tid);
        Err(SE_ILLEGAL_OPERATION)
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    }
}

/// seL4 EPT page-table invocations (X86EPTPDPT/PD/PT Map/Unmap): attach a
/// lower EPT table object under an EPT PML4 at `gpa`, writing the mapped cap
/// back into its slot; Unmap detaches it from the parent EPT and clears the
/// table page (seL4 unmapEPTPageTable).
fn decode_ept_invocation(a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        match label {
            INV_X86EPTPDPTMAP | INV_X86EPTPDMAP | INV_X86EPTPTMAP => {
                if length < 2 || a.extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let gpa = get_arg(tid, 0);
                let _attr = get_arg(tid, 1);
                let mut cur = slot.cap(tid);
                // seL4: the table cap must not already be mapped.
                if cur.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                let pml4_id = match a.extra.caps[0].kind() {
                    ObjKind::EptPml4(id) => id,
                    _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
                };
                // seL4 decodeX86EPTPDPT/PD/PTInvocation: the parent EPT PML4
                // cap must be mapped (ASID assigned) and resolve via the ASID map.
                if !a.extra.caps[0].mapped() || a.extra.caps[0].map_type() != crate::cap::MAP_EPT {
                    error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
                }
                let ept_asid = a.extra.caps[0].ept_mapped_asid();
                if ept_asid == 0 || object::ept_pml4_by_asid(ept_asid) != pml4_id {
                    error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY);
                }
                let root = pml4_id;
                // seL4 decodeX86EPTInvocation dispatches on the invocation
                // label; a label/table kind mismatch is IllegalOperation.
                let (table_id, level) = match (label, cap.kind()) {
                    (INV_X86EPTPDPTMAP, ObjKind::EptPdpt(id)) => (id, 1u64),
                    (INV_X86EPTPDMAP, ObjKind::EptPd(id)) => (id, 2u64),
                    (INV_X86EPTPTMAP, ObjKind::EptPt(id)) => (id, 3u64),
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                let table_pa = object::ept_table_pa(table_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 masks the GPA down to the table's own span (no AlignmentError).
                let align = 1u64 << (12 + 9 * (3 - level + 1));
                let gpa = gpa & !(align - 1);
                if crate::arch::ept_table_at(root, level as u32, gpa).is_some() {
                    return Err(SE_DELETE_FIRST);
                }
                if !crate::arch::ept_attach_table(root, level as u32, gpa, table_pa) {
                    return Err(SE_DELETE_FIRST);
                }
                cur = cur.set_mapped(true, crate::cap::MAP_EPT, ept_asid, gpa);
                slot.set(tid, cur);
            }
            INV_X86EPTPDPTUNMAP | INV_X86EPTPDUNMAP | INV_X86EPTPTUNMAP => {
                let cur = slot.cap(tid);
                // seL4 unmapEPT*: the cap must be the final capability
                // (RevokeFirst otherwise), and the label must match the table.
                if cap_has_children(tid, slot) {
                    error::set_revoke_first(0);
                    return Err(SE_REVOKE_FIRST);
                }
                let (table_id, level) = match (label, cur.kind()) {
                    (INV_X86EPTPDPTUNMAP, ObjKind::EptPdpt(id)) => (id, 1u64),
                    (INV_X86EPTPDUNMAP, ObjKind::EptPd(id)) => (id, 2u64),
                    (INV_X86EPTPTUNMAP, ObjKind::EptPt(id)) => (id, 3u64),
                    _ => return Err(SE_ILLEGAL_OPERATION),
                };
                if !cur.mapped() || cur.map_type() != crate::cap::MAP_EPT {
                    return Err(SE_INVALID_CAPABILITY);
                }
                let table_pa = object::ept_table_pa(table_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 unmapEPT*: the parent EPT and GPA come from the
                // capability's mappedASID/mappedAddress (no object side copy).
                let pml4_id = object::ept_pml4_by_ref(cur.ept_mapped_asid());
                let root = pml4_id;
                let _ = crate::arch::ept_detach_table(root, level as u32, cur.ept_mapped_addr(), table_pa);
                // seL4 clearMemory: zero the detached table page.
                unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(table_pa) as *mut u8, 0, 4096) };
                let nc = cur.clear_ept_mapping();
                slot.set(tid, nc);
            }
            _ => return Err(SE_ILLEGAL_OPERATION),
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, cap, slot, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

fn decode_iopagetable_invocation(
    a: &Args, io_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        let mut cap = slot.cap(tid);
        match label {
            INV_X86IOPAGETABLEMAP => {
                // seL4 decodeX86IOPTInvocation (Map): needs an IOSpace extra
                // cap and an I/O address; that IOSpace must be assigned to a PCI
                // device (rid != asidInvalid == 0) via its CapData.
                if length < 1 || a.extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                // seL4: io_address = arg & ~MASK(VTD_PT_INDEX_BITS + PageBits)
                let ioaddr = get_arg(tid, 0) & !0x1f_ffff;
                if cap.mapped() { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                let io_cap = a.extra.caps[0];
                match io_cap.kind() {
                    ObjKind::IOSpace(_) => {}
                    _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
                }
                // seL4 master_iospace_cap has capPCIDevice == 0 (invalid) until
                // CapData is applied (CNode_Mint/Mutate with IOSpace CapData:
                // domainID in bits 32..47, bus/dev/fun in bits 48..63).
                let rid = io_cap.io_space_pci_device() as u16;
                let domain_id = io_cap.io_space_domain_id() as u16;
                if rid == 0 {
                    error::set_invalid_capability(0);
                    return Err(SE_INVALID_CAPABILITY);
                }
                let table_pa = object::iopt_pa(io_id).ok_or(SE_INVALID_CAPABILITY)?;
                // seL4 decodeX86IOPTInvocation: a context root needs a valid
                // DomainID (0 is invalid); map its 128-bit vtd_cte.
                let (lo, _) = {
                    // only the context-root case requires a non-zero domain ID
                    // when the entry is not yet present; let the kernel helper
                    // decide, but validate the DomainID here like seL4.
                    (0u64, 0u64)
                };
                let _ = (lo, domain_id);
                match crate::vmm::iommu_map_iopt(rid, domain_id, ioaddr, table_pa) {
                    Ok(level) => {
                        cap = cap.set_mapped(true, crate::cap::MAP_IOSPACE, rid as u64, ioaddr)
                            .set_iopt_ios(io_id, level);
                        slot.set(tid, cap);
                    }
                    Err(e) => {
                        match e {
                            SE_FAILED_LOOKUP => error::set_failed_lookup(false,
                                error::LookupFault::missing_capability(0)),
                            SE_DELETE_FIRST => error::set_revoke_first(0),
                            SE_INVALID_CAPABILITY => error::set_invalid_capability(0),
                            _ => {}
                        }
                        return Err(e);
                    }
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            INV_X86IOPAGETABLEUNMAP => {
                // seL4: only the final capability may unmap (RevokeFirst);
                // then deleteIOPageTable and clearMemory the table page.
                if cap_has_children(tid, slot) {
                    error::set_revoke_first(0);
                    return Err(SE_REVOKE_FIRST);
                }
                let table_pa = object::iopt_pa(io_id);
                if cap.mapped() {
                    let rid = cap.mapped_asid() as u16;
                    let ioaddr = cap.mapped_vaddr();
                    let level = cap.io_page_table_level();
                    crate::vmm::iommu_delete_iopt(rid, ioaddr, level, table_pa.unwrap_or(0));
                    if let Some(pa) = table_pa {
                        unsafe { core::ptr::write_bytes(crate::arch::pa_to_va(pa) as *mut u8, 0, 4096) };
                    }
                    cap = cap.set_mapped(false, crate::cap::MAP_NONE, 0, 0).set_iopt_ios(0, 0);
                    slot.set(tid, cap);
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            _ => Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, io_id, slot, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

fn decode_ioport_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    #[cfg(target_arch = "x86_64")]
    {
        if a.label as u32 != crate::abi::arch_labels::INV_X86IOPORTCONTROLISSUE { return Err(SE_ILLEGAL_OPERATION); }
        if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let tid = a.tid;
        // seL4 decodeX86PortControlInvocation: ports are masked to 16 bits.
        let first_port = get_arg(tid, 0) & 0xffff;
        let last_port = get_arg(tid, 1) & 0xffff;
        let index = get_arg(tid, 2);
        let depth = get_arg(tid, 3);
        if last_port < first_port {
            error::set_invalid_argument(1);
            return Err(SE_INVALID_ARGUMENT);
        }
        if !object::ioport_range_free(first_port, last_port) {
            error::set_revoke_first(0);
            return Err(SE_REVOKE_FIRST);
        }
        let root = extra.caps[0];
        let dest = cspace::lookup_target_slot(tid, root, index, depth)?;
        if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
        // seL4 invokeX86PortControl: setIOPortMask + cteInsert(cap_io_port_cap
        // carrying the range). No kernel object/registry: the cap is the object.
        object::ioport_set_range(first_port, last_port, true);
        dest.set(tid, Cap::io_port(first_port, last_port));
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, extra, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

fn decode_ioport_invocation(a: &Args, io_id: u64, cap: Cap, length: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        let _ = io_id;
        // seL4 ensurePortOperationAllowed: every operation width must lie in
        // the IOPort capability's [first, last] range (IllegalOperation).
        let (first, last) = (cap.io_port_first(), cap.io_port_last());
        let allowed = |port: u64, size: u64| -> Result<(), u64> {
            if size >= 1 && port >= first && port + size - 1 <= last {
                Ok(())
            } else {
                Err(SE_ILLEGAL_OPERATION)
            }
        };
        match label {
            INV_X86IOPORTIN8 | INV_X86IOPORTIN16 | INV_X86IOPORTIN32 => {
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let port = (get_arg(tid, 0) & 0xffff) as u16;
                let size = match label {
                    INV_X86IOPORTIN8 => 1u64,
                    INV_X86IOPORTIN16 => 2,
                    _ => 4,
                };
                allowed(port as u64, size)?;
                let val = unsafe {
                    match label {
                        INV_X86IOPORTIN8 => { let v: u8; core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack)); v as u64 }
                        INV_X86IOPORTIN16 => { let v: u16; core::arch::asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack)); v as u64 }
                        _ => { let v: u32; core::arch::asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack)); v as u64 }
                    }
                };
                if a.is_call {
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                    t.state = sched::ST_RESTART;
                }
                Ok(())
            }
            INV_X86IOPORTOUT8 | INV_X86IOPORTOUT16 | INV_X86IOPORTOUT32 => {
                if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
                let port = (get_arg(tid, 0) & 0xffff) as u16;
                let data = get_arg(tid, 1);
                let size = match label {
                    INV_X86IOPORTOUT8 => 1u64,
                    INV_X86IOPORTOUT16 => 2,
                    _ => 4,
                };
                allowed(port as u64, size)?;
                unsafe {
                    match label {
                        INV_X86IOPORTOUT8 => core::arch::asm!("out dx, al", in("dx") port, in("al") data as u8, options(nomem, nostack)),
                        INV_X86IOPORTOUT16 => core::arch::asm!("out dx, ax", in("dx") port, in("ax") data as u16, options(nomem, nostack)),
                        _ => core::arch::asm!("out dx, eax", in("dx") port, in("eax") data as u32, options(nomem, nostack)),
                    }
                }
                sched::task_mut(tid).state = sched::ST_RUNNABLE;
                complete_invocation_success(tid, a.is_call);
                Ok(())
            }
            _ => Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (a, io_id, cap, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

pub fn handle_fault_pub(tid: usize) { handle_fault(tid); sched::sync_blk_to_tcb(tid); }

/// seL4 `handleTimeout`: deliver a `seL4_Fault_Timeout` fault (badge = SC badge)
/// to the thread's timeout endpoint (MCS).
pub fn timeout_fault_pub(tid: usize, badge: u64) {
    // seL4: the Timeout fault carries the SC consumed time (microseconds,
    // schedContext_updateConsumed) in MR1.
    let sc_obj = sched::task_ref(tid).sc_obj;
    let consumed_ticks = if sc_obj != 0 { object::sc_take_consumed(sc_obj) } else { 0 };
    let consumed = crate::clock::ticks_to_us(consumed_ticks);
    let t = sched::task_mut(tid);
    t.fault = object::FaultInfo { ty: FAULT_TIMEOUT, badge, consumed, ..object::FaultInfo::null() };
    t.lookup_fault = error::LookupFault::none();
    let cap = sched::task_timeout_cap(tid);
    if let ObjKind::Endpoint(ep_id) = cap.kind() {
        if cap.can_send() && (cap.can_grant() || cap.can_grant_reply()) {
            // seL4 handleTimeout -> sendFaultIPC(..., can_donate=false) with
            // the same do_call=false fault path (A31).
            let can_donate = false;
            sched::send_ipc(true, false, cap.badge(), cap.can_grant(), cap.can_grant_reply(),
                            can_donate, tid, ep_id);
            return;
        }
    }
    // No valid timeout handler: let the scheduler postpone the thread.
}
