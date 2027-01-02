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

// Per-object invocation decoders (seL4 src/object/*.c + src/arch/*/kernel/vspace.c).
pub(crate) mod asid;
pub(crate) mod cnode;
pub(crate) mod domain;
pub(crate) mod ept;
pub(crate) mod ioport;
pub(crate) mod irq;
pub(crate) mod schedctx;
pub(crate) mod tcb;
pub(crate) mod untyped;
pub(crate) mod vcpu;
pub(crate) mod vspace;

pub(crate) use cnode::{delete_slot, empty_slot_and_finalise, finalise_cap, finalise_cap_value, insert_cap_with_mdb};
use asid::{decode_asid_control_invocation, decode_asid_pool_invocation};
use cnode::decode_cnode_invocation;
use domain::decode_domain_invocation;
use ept::{decode_ept_invocation, decode_iopagetable_invocation};
use ioport::{decode_ioport_control_invocation, decode_ioport_invocation};
use irq::{decode_irq_control_invocation, decode_irq_handler_invocation};
use schedctx::{decode_sched_context_invocation, decode_sched_control_invocation};
use tcb::decode_tcb_invocation;
use untyped::decode_untyped_invocation;
use vcpu::decode_vcpu_invocation;
use vspace::{decode_frame_invocation, decode_pagetable_invocation, decode_vspace_invocation};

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
