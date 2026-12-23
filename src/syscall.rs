//! seL4 syscall dispatch (architecture independent).
//!
//! Mirrors `src/api/syscall.c` (`handleSyscall`, `handleInvocation`, `handleRecv`,
//! `handleReply`, `handleYield`) and `src/object/objecttype.c`
//! (`decodeInvocation`). The arch entry code extracts the registers from the
//! caller's trap frame, calls [`dispatch`], and writes the resulting registers
//! back into the trap frame.

use crate::abi::*;
use crate::cap::{Cap, ObjKind, Rights};
use crate::cspace;
use crate::error;
use crate::ipc_buf;
use crate::object;
use crate::regs;
use crate::sched;
use crate::serial;

/// Per-CPU syscall counts.
pub static SYSCALLS_PERCPU: [core::sync::atomic::AtomicU64; crate::smp::MAX_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; crate::smp::MAX_CPUS];
#[inline]
pub fn bump_syscall() {
    let me = crate::smp::this_cpu() & (crate::smp::MAX_CPUS - 1);
    SYSCALLS_PERCPU[me].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// Decoded syscall arguments.
struct Args {
    tid: usize,
    info: u64,
    length: u64,
    label: u64,
    cptr: u64,
    reply_cptr: u64,
    nbsend_recv_dest: u64,
    extra: sched::CapXfer,
    is_call: bool,
}
impl Args {
    fn extra_caps_n(&self) -> usize { self.extra.n }
    fn extra_cap(&self, tid: usize, i: usize) -> Cap {
        let _ = tid;
        if i < self.extra.n { self.extra.caps[i] } else { crate::cap::EMPTY_CAP }
    }
}

/// Read a syscall argument: MR0..MR3 in registers, the rest from the IPC buffer.
fn get_arg(tid: usize, i: usize) -> u64 {
    let t = sched::task_ref(tid);
    if i < 4 {
        regs::get_mr(&t.regs, i)
    } else if ipc_buf::has(t) {
        ipc_buf::read(t, IPC_W_MSG + i)
    } else {
        0
    }
}

/// Entry point called by the arch trap handler. Returns the syscall number so
/// the arch can advance the program counter where needed.
pub fn dispatch(tid: usize, scno: u64) -> u64 {
    bump_syscall();
    error::reset();
    let t = sched::task_ref(tid);
    let info = regs::get(&t.regs, regs::MSGINFO_REG);
    let cptr = regs::get(&t.regs, regs::CAP_REG);
    let reply_cptr = regs::get(&t.regs, regs::REPLY_REG);
    let nbsend_recv_dest = regs::get(&t.regs, regs::NBSEND_RECV_DEST);
    let a = Args {
        tid, info, length: mi_length(info), label: mi_label(info), cptr, reply_cptr, nbsend_recv_dest,
        extra: sched::CapXfer::empty(), is_call: false,
    };
    let sys = scno as i64;
    // Debug / extension syscalls (seL4 handleUnknownSyscall path).
    match sys {
        SYS_DEBUG_PUT_CHAR => {
            serial::write_byte(cptr as u8);
            return scno;
        }
        SYS_DEBUG_HALT => {
            serial::write_str("[mk] DebugHalt\n");
            loop { crate::arch::idle_halt(); }
        }
        SYS_DEBUG_CAP_IDENTIFY => {
            let out = match cspace::lookup_cap(tid, cptr) {
                Ok((cap, _)) => cap_type_word(cap.kind),
                Err(_) => 0,
            };
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, out);
            return scno;
        }
        SYS_DEBUG_GET_THREAD_AFFINITY => {
            let out = match cspace::lookup_cap(tid, cptr) {
                Ok((cap, _)) => match cap.kind {
                    ObjKind::Tcb(id) => {
                        let bound = object::tcb_bound_tid(id);
                        if bound > 0 && (bound as usize) < sched::task_count() {
                            sched::task_ref(bound as usize).pref_cpu as u64
                        } else { 0 }
                    }
                    _ => 0,
                },
                Err(_) => 0,
            };
            let t = sched::task_mut(tid);
            regs::set(&mut t.regs, regs::CAP_REG, out);
            return scno;
        }
        SYS_DEBUG_NAME_THREAD | SYS_DEBUG_DUMP_SCHEDULER | SYS_DEBUG_SNAPSHOT => { return scno; }
        SYS_SET_TLS_BASE => {
            let t = sched::task_mut(tid);
            t.tls_base = cptr;
            return scno;
        }
        _ => {}
    }
    if sys < SYSCALL_MIN || sys > SYSCALL_MAX {
        handle_unknown_syscall(tid, scno);
        sched::schedule();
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
            let ra = Args { cptr: reply_cptr, ..a };
            handle_invocation(&ra, false, false, true, true);
            if sched::task_ref(tid).fault.ty == FAULT_NULL {
                handle_recv(tid, true, true);
            }
        }
        SYS_NBSEND_RECV => {
            let da = Args { cptr: nbsend_recv_dest, ..a };
            handle_invocation(&da, false, false, true, true);
            if sched::task_ref(tid).fault.ty == FAULT_NULL {
                handle_recv(tid, true, true);
            }
        }
        SYS_NBSEND_WAIT => {
            let ra = Args { cptr: reply_cptr, ..a };
            handle_invocation(&ra, false, false, true, true);
            if sched::task_ref(tid).fault.ty == FAULT_NULL {
                handle_recv(tid, true, false);
            }
        }
        SYS_YIELD => { handle_yield(tid); }
        _ => { handle_unknown_syscall(tid, scno); }
    }
    if sched::task_ref(tid).state == sched::ST_BLOCKED {
        sched::schedule();
    }
    scno
}

/// seL4 `cap_tag_t` (bitfield-generated `tagged_union cap capType`).
/// Arch-independent tags are even; arch tags are odd and differ per arch:
///   x86_64: frame_cap=1, page_table_cap=3, page_directory_cap=5, pdpt_cap=7,
///           pml4_cap=9, asid_control_cap=11, asid_pool_cap=13,
///           io_space_cap=15, io_page_table_cap=17, io_port_cap=19,
///           vcpu_cap=21, irq_control_cap=14? -> see below (MCS tags 22/24).
fn cap_type_word(k: ObjKind) -> u64 {
    match k {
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
        ObjKind::PageTable(_) => 3,             // page_table_cap
        #[cfg(target_arch = "x86_64")]
        ObjKind::VSpace(_) => 9,                // pml4_cap
        #[cfg(target_arch = "aarch64")]
        ObjKind::VSpace(_) => 9,                // vspace_cap
        #[cfg(target_arch = "riscv64")]
        ObjKind::VSpace(_) => 3,                // riscv has no separate vspace cap
        ObjKind::Vcpu(_) => 21,                 // vcpu_cap (VTX on x86)
        _ => 0,
    }
}

fn handle_yield(tid: usize) {
    // seL4 MCS handleYield: record what was consumed and yield the rest of the
    // timeslice (chargeBudget), so a yielding SC thread is not scheduled again
    // until its next refill.
    sched::yield_budget(tid);
    sched::schedule();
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
        (t.fault_cap, t.sc_period != 0)
    };
    if let ObjKind::Endpoint(ep_id) = cap.kind {
        if cap.can_send() && (cap.can_grant() || cap.can_grant_reply()) {
            // seL4 faulthandler.c: fault delivery is a Call; the faulted
            // thread blocks in BlockedOnReply until the handler replies.
            sched::send_ipc(true, true, cap.badge, cap.can_grant(), cap.can_grant_reply(),
                            can_donate, tid, ep_id);
            return;
        }
    }
    // No valid fault handler: the thread becomes inactive.
    sched::task_mut(tid).state = sched::ST_SUSPENDED;
}

/// seL4 `handleInvocation`.
fn handle_invocation(a: &Args, is_call: bool, is_blocking: bool, can_donate: bool, first_phase: bool) {
    let tid = a.tid;
    let (cap, slot) = match cspace::lookup_cap(tid, a.cptr) {
        Ok(v) => v,
        Err(lf) => {
            let t = sched::task_mut(tid);
            t.fault = object::FaultInfo { ty: FAULT_CAP, addr: a.cptr, ..object::FaultInfo::null() };
            t.lookup_fault = lf;
            if is_blocking { handle_fault(tid); }
            return;
        }
    };
    // seL4 handleInvocation: extra CPtrs are always resolved (a bad CPtr is a
    // CapFault); only the transfer phase checks `canGrant` before sending them.
    let extra = match sched::lookup_extra_caps(tid, a.info) {
        Ok(x) => x,
        Err(_) => {
            let t = sched::task_mut(tid);
            t.fault = object::FaultInfo { ty: FAULT_CAP, addr: a.cptr, ..object::FaultInfo::null() };
            t.lookup_fault = error::get_lookup_fault();
            if is_blocking { handle_fault(tid); }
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
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
        }
    }
    if sched::task_ref(tid).state == sched::ST_BLOCKED {
        sched::schedule();
    }
}

/// Send the empty success reply for an invocation that returned without an
/// explicit reply (called by decoders through `complete_invocation`).
pub(crate) fn complete_invocation_success(tid: usize, is_call: bool) {
    if is_call {
        sched::reply_from_kernel_success_empty(tid);
    }
    if sched::task_ref(tid).state == sched::ST_BLOCKED && sched::task_ref(tid).blk_kind == sched::BLK_NONE {
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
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
    match cap.kind {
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
                        if let ObjKind::Reply(rid) = rcap.kind { reply_obj = rid; }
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
            sched::receive_ipc(tid, ep_id, is_blocking, reply_obj);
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
    let extra = a.extra;
    match cap.kind {
        ObjKind::Empty => {
            error::set_invalid_capability(0);
            Err(SE_INVALID_CAPABILITY)
        }
        ObjKind::Endpoint(ep_id) => {
            if !cap.can_send() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            sched::send_ipc(is_blocking, is_call, cap.badge, cap.can_grant(), cap.can_grant_reply(),
                            can_donate, tid, ep_id);
            Ok(())
        }
        ObjKind::Notification(ntfn_id) => {
            if !cap.can_send() {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            object::notify_signal(ntfn_id, cap.badge);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            if is_call { sched::reply_from_kernel_success_empty(tid); }
            Ok(())
        }
        ObjKind::Reply(reply_id) => {
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            if let Some(w) = sched::do_reply_transfer(tid, reply_id, cap.can_grant()) {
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
        ObjKind::Frame(frame_id) => {
            decode_frame_invocation(a, frame_id, slot, length, is_call)
        }
        ObjKind::PageTable(pt_id) => {
            decode_pagetable_invocation(a, pt_id, slot, length)
        }
        ObjKind::VSpace(vs_id) => {
            decode_vspace_invocation(a, vs_id, length)
        }
        ObjKind::Vcpu(vcpu_id) => {
            decode_vcpu_invocation(a, vcpu_id, length, is_call)
        }
        ObjKind::IoPortControl => {
            decode_ioport_control_invocation(a, length)
        }
        ObjKind::IoPort(_) => {
            decode_ioport_invocation(a, length)
        }
        ObjKind::EptPml4(_) | ObjKind::EptPdpt(_) | ObjKind::EptPd(_) | ObjKind::EptPt(_) => {
            Err(SE_ILLEGAL_OPERATION)
        }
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
    let object_size = match object::object_size_bits(new_type, user_obj_size) {
        Some(b) => b,
        None => { error::set_invalid_argument(0); return Err(SE_INVALID_ARGUMENT); }
    };
    if user_obj_size >= 64 || object_size > MAX_UNTYPED_BITS {
        error::set_range_error(0, MAX_UNTYPED_BITS as u64);
        return Err(SE_RANGE_ERROR);
    }
    if new_type == OT_CAP_TABLE && user_obj_size == 0 {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if new_type == OT_CAP_TABLE && user_obj_size > 20 {
        error::set_range_error(0, 20);
        return Err(SE_RANGE_ERROR);
    }
    if new_type == OT_TCB && object_size > 12 {
        error::set_range_error(0, 12);
        return Err(SE_RANGE_ERROR);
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
    let node_id = match node_cap.kind {
        ObjKind::CNode(id) => id,
        _ => {
            error::set_failed_lookup(false, error::LookupFault::missing_capability(node_depth));
            return Err(SE_FAILED_LOOKUP);
        }
    };
    let node_radix = node_cap.radix as u64;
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
    let untyped_id = match cap.kind { ObjKind::Untyped(id) => id, _ => return Err(SE_INVALID_CAPABILITY) };
    let (base, len) = object::untyped_info(untyped_id).ok_or(SE_INVALID_CAPABILITY)?;
    let device = cap.is_device;
    let block_size = cap.block_size as u32;
    let has_children = object::untyped_has_children(untyped_id);
    let free_index = if has_children { cap.free_index } else { 0 };
    let reset = !has_children;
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
    // seL4: a device untyped may only be retyped into frames.
    if device && !is_frame_type {
        error::set_invalid_argument(1);
        return Err(SE_INVALID_ARGUMENT);
    }
    if reset && !device {
        // Reset untyped cap: zero the already-used prefix and restart at 0.
        // Device memory (MMIO) must never be touched by the kernel.
        let used = (1u64 << block_size).saturating_sub(untyped_free);
        if used > 0 {
            let bytes = (used as usize).min(len as usize);
            unsafe { core::ptr::write_bytes(base as *mut u8, 0, bytes) };
        }
    }
    let obj_size_bytes = 1u64 << object_size;
    let aligned = (free_index + obj_size_bytes - 1) & !(obj_size_bytes - 1);
    let mut cur = aligned;
    for i in 0..num_objects {
        let addr = base + cur;
        if cur + obj_size_bytes > len { break; }
        // Zero the object memory (seL4 clears on retype) — never for device
        // untypeds: MMIO must not be written by the kernel.
        if !device {
            unsafe { core::ptr::write_bytes(addr as *mut u8, 0, obj_size_bytes as usize) };
        }
        let (oid, kind) = match object::retype_one(new_type, addr, user_obj_size, device) {
            Some(v) => v,
            None => return Err(SE_NOT_ENOUGH_MEMORY),
        };
        if new_type != OT_UNTYPED {
            object::untyped_add_child(untyped_id, oid);
        }
        let mut new_cap = Cap::new(kind, Rights::ALL, 0);
        if let ObjKind::SchedContext(_, ref mut sz) = new_cap.kind { *sz = user_obj_size as u32; }
        if let ObjKind::Untyped(_) = new_cap.kind {
            new_cap.block_size = user_obj_size as u8;
            new_cap.free_index = 0;
            new_cap.is_device = device;
        }
        if let ObjKind::CNode(_) = new_cap.kind {
            new_cap.radix = user_obj_size as u8;
            new_cap.guard = 0;
            new_cap.guard_size = 0;
        }
        new_cap.parent_id = cap.id;
        let dest = cspace::SlotRef { cnode_id: node_id, index: (node_offset + i) as usize };
        if !dest.is_empty(tid) || !dest.set(tid, new_cap) {
            let _ = object::destroy(oid);
            return Err(SE_DELETE_FIRST);
        }
        cur += obj_size_bytes;
    }
    // Update the untyped capability's free index in the invoking slot.
    let mut uc = cap;
    uc.free_index = cur;
    slot.set(tid, uc);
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
            let n = object::revoke_cap_subtree(c.id);
            let _ = n;
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_CNODEDELETE => {
            delete_slot(tid, dest_slot);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_CNODECANCELBADGEDSENDS => {
            let c = dest_slot.cap(tid);
            if let ObjKind::Endpoint(ep_id) = c.kind {
                if c.badge != 0 { sched::cancel_badged_sends(ep_id, c.badge); }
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
            let mut new_cap;
            let mut is_move = false;
            match label {
                INV_CNODECOPY => {
                    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
                    let rights = Rights::from_word(get_arg(tid, 4));
                    let masked = cspace::mask_cap_rights(rights, src_cap);
                    new_cap = match cspace::derive_cap_checked(masked, masked.rights, None, src_cap.id) {
                        Some(c) => c,
                        None => {
                            if matches!(src_cap.kind, ObjKind::Untyped(_)) {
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
                    new_cap = match cspace::derive_cap_checked(updated, updated.rights, None, src_cap.id) {
                        Some(c) => c,
                        None => {
                            if matches!(src_cap.kind, ObjKind::Untyped(_)) {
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
                let _ = src_slot.take(tid);
                dest_slot.set(tid, new_cap);
            } else {
                dest_slot.set(tid, new_cap);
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
                // Swap dest (== src) and pivot.
                dest_slot.set(tid, new_pivot);
                pivot_slot.set(tid, new_src);
            } else {
                pivot_slot.set(tid, new_src);
                src_slot.set(tid, crate::cap::EMPTY_CAP);
                dest_slot.set(tid, new_pivot);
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
pub fn delete_slot(tid: usize, slot: cspace::SlotRef) {
    let cap = slot.take(tid);
    if cap.is_null() { return; }
    finalise_cap(cap);
}

/// Finalise an object when its last capability is removed.
pub fn finalise_cap(cap: Cap) {
    let id = crate::cap::obj_id_of(cap.kind);
    if id == 0 { return; }
    match cap.kind {
        ObjKind::Untyped(_) => { /* untyped memory is not freed; revoke clears children */ }
        _ => {
            if !object::any_cap_to(cap.kind) {
                let _ = object::destroy(id);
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
    let mut bound = object::tcb_bound_tid(tcb_id);
    let mut target_tid = if bound > 0 && (bound as usize) < sched::task_count() { bound as usize } else { 0 };
    match label {
        INV_TCBCONFIGURE | INV_TCBSETSPACE | INV_TCBSETIPCBUFFER | INV_TCBWRITEREGISTERS
        | INV_TCBSETSCHEDPARAMS | INV_TCBSETPRIORITY | INV_TCBSETMCPRIORITY
        | INV_TCBSETTLSBASE | INV_TCBSETFLAGS | INV_TCBBINDNOTIFICATION
        | INV_TCBRESUME | INV_TCBSUSPEND | INV_TCBCOPYREGISTERS | INV_TCBSETTIMEOUTENDPOINT => {
            if target_tid == 0 {
                if let Some(t) = sched::ensure_task_for_tcb(tcb_id) { target_tid = t; bound = t as i32; }
            }
        }
        _ => {}
    }
    match label {
        INV_TCBREADREGISTERS => {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let n = get_arg(tid, 1) as usize;
            let max = regs::FRAME_REGS.len() + regs::GP_REGS.len();
            if n < 1 || n > max { error::set_range_error(1, max as u64); return Err(SE_RANGE_ERROR); }
            if target_tid == tid { return Err(SE_ILLEGAL_OPERATION); }
            if (flags & 1) != 0 && target_tid != 0 { sched::suspend_task(target_tid); }
            let (src_regs, src_tls) = if target_tid != 0 {
                (sched::task_ref(target_tid).regs, sched::task_ref(target_tid).tls_base)
            } else {
                (object::tcb_regs(tcb_id), object::tcb_tls_base(tcb_id))
            };
            if is_call {
                let ct = sched::task_mut(tid);
                for i in 0..n.min(4) {
                    let v = regs::ctx_get(&src_regs, src_tls, i);
                    regs::set_mr(&mut ct.regs, i, v);
                }
                if ipc_buf::has(ct) {
                    for i in 4..n {
                        let v = regs::ctx_get(&src_regs, src_tls, i);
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
            if target_tid != 0 {
                let tt = sched::task_mut(target_tid);
                for i in 0..n { regs::ctx_set(&mut tt.regs, &mut tt.tls_base, i, vals[i]); }
                tt.regs_valid = true;
            } else {
                let mut r = object::tcb_regs(tcb_id);
                let mut tls = object::tcb_tls_base(tcb_id);
                for i in 0..n { regs::ctx_set(&mut r, &mut tls, i, vals[i]); }
                object::tcb_set_regs(tcb_id, &r);
                object::tcb_set_tls_base(tcb_id, tls);
            }
            if (flags & 1) != 0 && target_tid != 0 { sched::resume_task(target_tid); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBCOPYREGISTERS => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let flags = get_arg(tid, 0);
            let src_tcb = match extra.caps[0].kind {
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
            let (src_regs, src_tls) = if src_tid != 0 {
                (sched::task_ref(src_tid).regs, sched::task_ref(src_tid).tls_base)
            } else {
                (object::tcb_regs(src_tcb), object::tcb_tls_base(src_tcb))
            };
            let nf = regs::FRAME_REGS.len();
            let ntotal = nf + regs::GP_REGS.len();
            let start = if transfer_frame { 0 } else if transfer_integer { nf } else { ntotal };
            let end = if transfer_integer { ntotal } else if transfer_frame { nf } else { 0 };
            if target_tid != 0 {
                let tt = sched::task_mut(target_tid);
                for i in start..end {
                    let v = regs::ctx_get(&src_regs, src_tls, i);
                    regs::ctx_set(&mut tt.regs, &mut tt.tls_base, i, v);
                }
                tt.regs_valid = true;
            } else {
                let mut r = object::tcb_regs(tcb_id);
                let mut tls = object::tcb_tls_base(tcb_id);
                for i in start..end {
                    let v = regs::ctx_get(&src_regs, src_tls, i);
                    regs::ctx_set(&mut r, &mut tls, i, v);
                }
                object::tcb_set_regs(tcb_id, &r);
                object::tcb_set_tls_base(tcb_id, tls);
            }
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
            let mut c_root = if c_root_data != 0 { cspace::update_cap_data(false, c_root_data, c_root_cap) } else { c_root_cap };
            if !cspace::is_valid_cnode(&c_root) { return Err(SE_ILLEGAL_OPERATION); }
            let mut v_root = if v_root_data != 0 { cspace::update_cap_data(false, v_root_data, v_root_cap) } else { v_root_cap };
            if !cspace::is_valid_vspace(&v_root) { return Err(SE_ILLEGAL_OPERATION); }
            let mut bcap = buffer_cap;
            if buffer_addr != 0 {
                if !matches!(bcap.kind, ObjKind::Frame(_)) || (buffer_addr & ((1u64 << IPC_BUF_SIZE_BITS) - 1)) != 0 {
                    error::set_type(if matches!(bcap.kind, ObjKind::Frame(_)) { SE_ALIGNMENT_ERROR } else { SE_ILLEGAL_OPERATION });
                    return Err(error::get().ty);
                }
            } else {
                bcap = crate::cap::EMPTY_CAP;
            }
            // Update the TCB's embedded CNode slots and, if bound, the task.
            object::tcb_set_slot(tcb_id, object::TCB_CTABLE, c_root);
            object::tcb_set_slot(tcb_id, object::TCB_VTABLE, v_root);
            object::tcb_set_slot(tcb_id, object::TCB_BUFFER, bcap);
            object::tcb_set_ipcbuf_va(tcb_id, buffer_addr);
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
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            let c_root = if c_root_data != 0 { cspace::update_cap_data(false, c_root_data, c_root_cap) } else { c_root_cap };
            if !cspace::is_valid_cnode(&c_root) { return Err(SE_ILLEGAL_OPERATION); }
            let v_root = if v_root_data != 0 { cspace::update_cap_data(false, v_root_data, v_root_cap) } else { v_root_cap };
            if !cspace::is_valid_vspace(&v_root) { return Err(SE_ILLEGAL_OPERATION); }
            object::tcb_set_slot(tcb_id, object::TCB_FAULT_HANDLER, fh_cap);
            object::tcb_set_slot(tcb_id, object::TCB_CTABLE, c_root);
            object::tcb_set_slot(tcb_id, object::TCB_VTABLE, v_root);
            if target_tid != 0 {
                let t = sched::task_mut(target_tid);
                t.fault_cap = fh_cap;
                t.root_cap = c_root;
                if let ObjKind::CNode(id) = c_root.kind { t.cspace = id; }
                if let ObjKind::VSpace(vs) = v_root.kind {
                    if let Some(root) = object::vspace_root(vs) { t.cr3 = root; t.pcid = object::vspace_pcid(root); }
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETIPCBUFFER => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let buffer_addr = get_arg(tid, 0);
            let bcap = extra.caps[0];
            if !matches!(bcap.kind, ObjKind::Frame(_)) { return Err(SE_ILLEGAL_OPERATION); }
            if (buffer_addr & ((1u64 << IPC_BUF_SIZE_BITS) - 1)) != 0 { return Err(SE_ALIGNMENT_ERROR); }
            object::tcb_set_slot(tcb_id, object::TCB_BUFFER, bcap);
            object::tcb_set_ipcbuf_va(tcb_id, buffer_addr);
            if target_tid != 0 {
                let t = sched::task_mut(target_tid);
                t.ipcbuf_cap = bcap;
                t.ipcbuf_va = buffer_addr;
                if let ObjKind::Frame(fid) = bcap.kind {
                    if let Some(phys) = object::frame_info(fid) {
                        t.ipcbuf_phys = phys + (buffer_addr & 0xfff);
                    }
                }
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSETPRIORITY => {
            if length < 1 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let new_prio = get_arg(tid, 0);
            let auth = extra.caps[0];
            let auth_tcb = match auth.kind { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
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
            let auth_tcb = match auth.kind { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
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
            let auth_tcb = match auth.kind { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            let mcp = object::tcb_mcp(auth_tcb) as u64;
            if new_mcp > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            if new_prio > mcp { error::set_range_error(0, mcp); return Err(SE_RANGE_ERROR); }
            if !valid_fault_handler(&fh_cap) { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
            if let ObjKind::SchedContext(sc_id, _) = sc_cap.kind {
                if object::tcb_sc(tcb_id) != 0 && object::tcb_sc(tcb_id) != sc_id {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                if object::sc_bound_task(sc_id) >= 0 && object::sc_bound_task(sc_id) as usize != target_tid {
                    return Err(SE_ILLEGAL_OPERATION);
                }
                object::tcb_set_sc(tcb_id, sc_id);
                if target_tid != 0 {
                    if let Some((b, p)) = object::sc_config(sc_id) {
                        sched::bind_sc_refills_pub(target_tid, sc_id, b, p);
                    }
                    sched::task_mut(target_tid).sc_obj = sc_id;
                }
                let _ = object::sc_bind(sc_id, target_tid);
            } else if !sc_cap.is_null() {
                error::set_invalid_capability(1);
                return Err(SE_INVALID_CAPABILITY);
            }
            object::tcb_set_slot(tcb_id, object::TCB_FAULT_HANDLER, fh_cap);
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
            object::tcb_set_slot(tcb_id, object::TCB_TIMEOUT_HANDLER, fh_cap);
            if target_tid != 0 { sched::task_mut(target_tid).timeout_cap = fh_cap; }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            Ok(())
        }
        INV_TCBSUSPEND => {
            if target_tid != 0 { sched::suspend_task(target_tid); }
            else { object::tcb_set_entry_stack(tcb_id, 0, 0); }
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
            let ntfn_id = match ncap.kind { ObjKind::Notification(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            // seL4 decodeBindNotification: the TCB must not already be bound,
            // the notification cap must have receive rights, and the
            // notification must not be bound to another TCB or have waiters.
            if object::tcb_bound_ntfn(tcb_id) != 0 { return Err(SE_ILLEGAL_OPERATION); }
            if !ncap.can_receive() { return Err(SE_ILLEGAL_OPERATION); }
            if object::notification_bound_tcb(ntfn_id) >= 0 { return Err(SE_ILLEGAL_OPERATION); }
            if object::notification_has_waiters(ntfn_id) { return Err(SE_ILLEGAL_OPERATION); }
            object::tcb_set_bound_ntfn(tcb_id, ntfn_id);
            object::notification_bind_tcb(ntfn_id, if target_tid != 0 { target_tid as i32 } else { -1 });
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
            if target_tid != 0 {
                sched::set_tls_base(target_tid, tls);
                sched::task_mut(target_tid).regs_valid = true;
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
            let flags = (object::tcb_flags(tcb_id) & !clear) | (set & TCB_FLAG_MASK);
            object::tcb_set_flags(tcb_id, flags);
            if target_tid != 0 { sched::task_mut(target_tid).fpu_disabled = (flags & TCB_FLAG_FPU_DISABLED) != 0; }
            if is_call {
                let ct = sched::task_mut(tid);
                regs::set_mr(&mut ct.regs, 0, flags);
                regs::set(&mut ct.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut ct.regs, regs::BADGE_REG, 0);
                ct.state = sched::ST_RUNNABLE;
            }
            Ok(())
        }
        INV_TCBSETEPTROOT => { Err(SE_ILLEGAL_OPERATION) }
        _ => Err(SE_ILLEGAL_OPERATION),
    }
}

fn valid_fault_handler(cap: &Cap) -> bool {
    match cap.kind {
        ObjKind::Empty => true,
        ObjKind::Endpoint(_) => cap.can_send() && (cap.can_grant() || cap.can_grant_reply()),
        _ => false,
    }
}

fn apply_tcb_space_to_task(tid: usize, c_root: Cap, v_root: Cap, bcap: Cap, buffer_addr: u64) {
    let t = sched::task_mut(tid);
    t.root_cap = c_root;
    if let ObjKind::CNode(id) = c_root.kind { t.cspace = id; }
    if let ObjKind::VSpace(vs) = v_root.kind {
        if let Some(root) = object::vspace_root(vs) {
            t.cr3 = root;
            t.pcid = object::vspace_pcid(root);
            crate::clock::map_into(root);
            if bcap.is_null() && t.ipcbuf_phys != 0 && t.ipcbuf_va != 0 {
                crate::arch::map_page(root, t.ipcbuf_va, t.ipcbuf_phys,
                    crate::arch::map::READ | crate::arch::map::WRITE | crate::arch::map::USER);
            }
        }
    }
    t.ipcbuf_cap = bcap;
    t.ipcbuf_va = buffer_addr;
    if let ObjKind::Frame(fid) = bcap.kind {
        if let Some(phys) = object::frame_info(fid) {
            t.ipcbuf_phys = phys + (buffer_addr & 0xfff);
        }
    }
}

// ---------------------------------------------------------------------------
// Domain
// ---------------------------------------------------------------------------

fn decode_domain_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    match a.label as u32 {
        INV_DOMAINSETSET => {
            if length < 1 || a.extra_caps_n() == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let domain = get_arg(tid, 0);
            if domain >= NUM_DOMAINS as u64 { error::set_invalid_argument(0); return Err(SE_INVALID_ARGUMENT); }
            let tcap = a.extra_cap(tid, 0);
            let tcb_id = match tcap.kind { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
            object::tcb_set_domain(tcb_id, domain as u8);
            let bound = object::tcb_bound_tid(tcb_id);
            if bound > 0 && (bound as usize) < sched::task_count() { sched::set_task_domain(bound as usize, domain as u8); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_DOMAINSCHEDULECONFIGURE => {
            if length < 3 { return Err(SE_TRUNCATED_MESSAGE); }
            let index = get_arg(tid, 0) as usize;
            let domain = get_arg(tid, 1);
            let duration = get_arg(tid, 2);
            if domain >= NUM_DOMAINS as u64 { error::set_invalid_argument(1); return Err(SE_INVALID_ARGUMENT); }
            if duration == 0 && domain != 0 { error::set_invalid_argument(2); return Err(SE_INVALID_ARGUMENT); }
            if !sched::domain_schedule_configure(index, domain as u8, duration) {
                error::set_range_error(0, (NUM_DOMAIN_SCHEDULES - 1) as u64);
                return Err(SE_RANGE_ERROR);
            }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_DOMAINSCHEDULESETSTART => {
            if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
            let index = get_arg(tid, 0) as usize;
            if !sched::domain_schedule_set_start(index) {
                error::set_range_error(0, (NUM_DOMAIN_SCHEDULES - 1) as u64);
                return Err(SE_RANGE_ERROR);
            }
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

fn decode_irq_control_invocation(a: &Args, _slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if a.label as u32 != INV_IRQISSUEIRQHANDLER { return Err(SE_ILLEGAL_OPERATION); }
    if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    let irq_w = get_arg(tid, 0);
    let index = get_arg(tid, 1);
    let depth = get_arg(tid, 2);
    if irq_w > 255 { error::set_range_error(0, 255); return Err(SE_RANGE_ERROR); }
    let irq = irq_w as u8;
    // Reject if already active.
    if let Some(nid) = object::notification_for_irq(irq) {
        let _ = nid;
        return Err(SE_REVOKE_FIRST);
    }
    let cnode_cap = extra.caps[0];
    let dest = cspace::lookup_target_slot(tid, cnode_cap, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    let hid = object::create_irq_handler(irq).ok_or(SE_NOT_ENOUGH_MEMORY)?;
    let cap = Cap::new(ObjKind::IrqHandler(hid), Rights::ALL, 0);
    dest.set(tid, cap);
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, a.is_call);
    Ok(())
}

fn decode_irq_handler_invocation(a: &Args, irq_id: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    match a.label as u32 {
        INV_IRQACKIRQ => {
            object::set_irq_handler_active(irq_id, false);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_IRQSETIRQHANDLER => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let ncap = extra.caps[0];
            let nid = match ncap.kind {
                ObjKind::Notification(id) if ncap.can_send() => id,
                _ => { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
            };
            if !object::bind_irq_via_handler(irq_id, nid) { return Err(SE_ILLEGAL_OPERATION); }
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_IRQCLEARIRQHANDLER => {
            let irq = object::irq_of_handler(irq_id);
            if let Some(nid) = object::notification_for_irq(irq) {
                object::unbind_notification_irq(nid);
            }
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

fn decode_sched_control_invocation(a: &Args, _core: u64, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    if a.label as u32 != INV_SCHEDCONTROLCONFIGUREFLAGS { return Err(SE_ILLEGAL_OPERATION); }
    if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
    if length < 5 { return Err(SE_TRUNCATED_MESSAGE); }
    let budget = get_arg(tid, 0);
    let period = get_arg(tid, 1);
    let extra_refills = get_arg(tid, 2);
    let badge = get_arg(tid, 3);
    let flags = get_arg(tid, 4);
    if budget > period { error::set_range_error(0, period); return Err(SE_RANGE_ERROR); }
    let target = extra.caps[0];
    let (sc_id, size_bits) = match target.kind {
        ObjKind::SchedContext(id, sb) => (id, sb),
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    let max_refills = object::sc_max_refills(sc_id) as u64;
    if extra_refills > max_refills.saturating_sub(2) {
        error::set_range_error(0, max_refills.saturating_sub(2));
        return Err(SE_RANGE_ERROR);
    }
    let _ = size_bits;
    if !object::sc_configure(sc_id, budget, period) {
        // Already bound: update the config directly.
        if let Some(i) = object::idx(sc_id) {
            if (*object::objs())[i].live {
                (*object::objs())[i].sc_budget = budget;
                (*object::objs())[i].sc_period = period;
                (*object::objs())[i].sc_refill[0] = (budget, period);
                (*object::objs())[i].sc_refill_n = 1;
            }
        }
    }
    object::sc_set_badge(sc_id, badge);
    object::sc_set_sporadic(sc_id, (flags & SCHEDCONTEXT_SPORADIC) != 0);
    // If bound to a task, propagate the new budget/period.
    let bound = object::sc_bound_task(sc_id);
    if bound > 0 && (bound as usize) < sched::task_count() {
        sched::bind_sc_refills_pub(bound as usize, sc_id, budget, period);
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
            let consumed = object::sc_take_consumed(sc_id);
            if is_call {
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, consumed);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
                t.state = sched::ST_RUNNABLE;
            }
            Ok(())
        }
        INV_SCHEDCONTEXTBIND => {
            if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
            let c = extra.caps[0];
            match c.kind {
                ObjKind::Tcb(tcb_id) => {
                    if object::sc_bound_task(sc_id) >= 0 || object::tcb_sc(tcb_id) != 0 { return Err(SE_ILLEGAL_OPERATION); }
                    object::sc_bind(sc_id, object::tcb_bound_tid(tcb_id) as usize);
                    object::tcb_set_sc(tcb_id, sc_id);
                    let bound = object::tcb_bound_tid(tcb_id);
                    if bound > 0 && (bound as usize) < sched::task_count() {
                        if let Some((b, p)) = object::sc_config(sc_id) {
                            sched::bind_sc_refills_pub(bound as usize, sc_id, b, p);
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
            match c.kind {
                ObjKind::Tcb(tcb_id) => {
                    let bound = object::tcb_bound_tid(tcb_id);
                    if object::sc_bound_task(sc_id) != bound { return Err(SE_ILLEGAL_OPERATION); }
                    if bound > 0 && bound as usize == tid { return Err(SE_ILLEGAL_OPERATION); }
                    object::tcb_set_sc(tcb_id, 0);
                    if bound > 0 && (bound as usize) < sched::task_count() { sched::unbind_sc_from_task(bound as usize); }
                    object::sc_unbind_task(if bound > 0 { bound as usize } else { 0 });
                }
                ObjKind::Notification(nid) => {
                    if object::notification_sc(nid) != sc_id { return Err(SE_ILLEGAL_OPERATION); }
                    object::sc_unbind_ntfn(sc_id);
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
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            Ok(())
        }
        INV_SCHEDCONTEXTYIELDTO => {
            let bound = object::sc_bound_task(sc_id);
            if bound > 0 && (bound as usize) < sched::task_count() {
                let woken = bound as usize;
                sched::wake_task(woken);
                sched::yield_now();
            }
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
    let (untyped_id, block_size, is_device) = match untyped_cap.kind {
        ObjKind::Untyped(id) => (id, untyped_cap.block_size, untyped_cap.is_device),
        _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); }
    };
    if block_size as u32 != ASID_POOL_BITS || is_device {
        error::set_invalid_capability(1);
        return Err(SE_INVALID_CAPABILITY);
    }
    let dest = cspace::lookup_target_slot(tid, root_cap, index, depth)?;
    if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
    // Find a free pool base (monotonic allocator).
    static NEXT_POOL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    let base = NEXT_POOL.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    if base >= (1u64 << NUM_ASID_POOLS_BITS) { return Err(SE_DELETE_FIRST); }
    let (phys, len) = object::untyped_info(untyped_id).ok_or(SE_INVALID_CAPABILITY)?;
    if len < (1u64 << ASID_POOL_BITS) { return Err(SE_INVALID_CAPABILITY); }
    let pid = object::create_asid_pool(base << ASID_POOL_INDEX_BITS, phys).ok_or(SE_NOT_ENOUGH_MEMORY)?;
    object::untyped_add_child(untyped_id, pid);
    dest.set(tid, Cap::new(ObjKind::AsidPool(pid), Rights::ALL, 0));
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
    let vs_id = match vcap.kind { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
    let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
    let asid = object::asid_pool_alloc(pool_id).ok_or(SE_DELETE_FIRST)?;
    object::vspace_set_asid(vs_id, asid);
    object::vspace_assign_pool(root, pool_id, asid);
    // Update the VSpace capability's mapped ASID.
    let mut nc = vcap;
    nc.mapped = true;
    nc.mapped_asid = asid;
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

fn decode_frame_invocation(
    a: &Args, frame_id: u64, slot: cspace::SlotRef, length: u64, is_call: bool,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    if label == page_map_label() {
        if length < 3 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let vaddr = get_arg(tid, 0);
        let rights = Rights::from_word(get_arg(tid, 1));
        let attr = get_arg(tid, 2);
        let vspace_cap = extra.caps[0];
        let vs_id = match vspace_cap.kind { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let size = object::frame_size(frame_id);
        let phys = object::frame_info(frame_id).ok_or(SE_INVALID_CAPABILITY)?;
        let cap_rights = slot.cap(tid).rights;
        // seL4 Page_Map address range check: the whole mapping must stay inside
        // the user VA range (audit 6.1).
        let top = vaddr.checked_add(size);
        if top.is_none() || top.unwrap() > crate::arch::user_top() {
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
        if vm.contains(Rights::READ) && (attr & VM_ATTR_EXECUTE_NEVER) == 0 { perms |= crate::arch::map::EXEC; }
        if vaddr & (size - 1) != 0 { return Err(SE_ALIGNMENT_ERROR); }
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        // seL4 Page_Map: mapping a frame that is already mapped is only allowed
        // on the same VSpace at the same VA (re-map with new rights); any other
        // placement is an error (audit 6.2).
        let cur = slot.cap(tid);
        if cur.mapped {
            let same_vs = cur.mapped_asid == vs_id + 1;
            if !same_vs || cur.mapped_vaddr != vaddr {
                error::set_invalid_capability(0);
                return Err(SE_INVALID_CAPABILITY);
            }
            // Replace the existing leaf's permissions in place.
            let ok = crate::arch::protect_va(root, vaddr, perms);
            if !ok { return Err(SE_ALIGNMENT_ERROR); }
            object::note_vspace_mutation(root);
            let mut nc = cur;
            nc.mapped = true; nc.mapped_asid = vs_id + 1; nc.mapped_vaddr = vaddr;
            slot.set(tid, nc);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, is_call);
            return Ok(());
        }
        if crate::arch::probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST); }
        // seL4 Page_Map: a Frame retyped from a device untyped is mapped with
        // device memory attributes (uncached, device-ordered) and is never
        // treated as normal RAM.
        let device_frame = object::frame_is_device(frame_id);
        if device_frame {
            if size != crate::arch::page_size() { return Err(SE_INVALID_ARGUMENT); }
            if !crate::arch::map_device_page(root, vaddr, phys, perms) { return Err(SE_ALIGNMENT_ERROR); }
        } else if !crate::arch::map_page_size(root, vaddr, phys, perms, size) {
            return Err(SE_ALIGNMENT_ERROR);
        }
        object::bump_frame_refs(frame_id, 1);
        object::note_vspace_fresh_map(root);
        // Record mapping on the frame cap.
        let mut nc = slot.cap(tid);
        nc.mapped = true;
        nc.mapped_asid = vs_id + 1;
        nc.mapped_vaddr = vaddr;
        slot.set(tid, nc);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if label == page_unmap_label() {
        // seL4 Page_Unmap removes only the mapping recorded on this cap
        // (mapped VSpace + VA), not every mapping of the physical frame (6.4).
        let mut cap = slot.cap(tid);
        if cap.mapped {
            if let Some(vs_id) = cap.mapped_asid.checked_sub(1) {
                if let Some(root) = object::vspace_root(vs_id) {
                    let _ = crate::arch::unmap_va(root, cap.mapped_vaddr);
                    object::bump_frame_refs(frame_id, -1);
                    object::note_vspace_mutation(root);
                }
            }
            cap.mapped = false;
            cap.mapped_asid = 0;
            cap.mapped_vaddr = 0;
            slot.set(tid, cap);
        }
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, is_call);
        Ok(())
    } else if label == page_getaddr_label() {
        let phys = object::frame_info(frame_id).ok_or(SE_INVALID_CAPABILITY)?;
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

fn decode_pagetable_invocation(
    a: &Args, pt_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    if label == pt_map_label() {
        if length < 2 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let mut cap = slot.cap(tid);
        if cap.mapped { error::set_invalid_capability(0); return Err(SE_INVALID_CAPABILITY); }
        let vaddr = get_arg(tid, 0);
        if vaddr & 0xfff != 0 { return Err(SE_ALIGNMENT_ERROR); }
        let vs_cap = extra.caps[0];
        let vs_id = match vs_cap.kind { ObjKind::VSpace(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
        let root = object::vspace_root(vs_id).ok_or(SE_INVALID_CAPABILITY)?;
        let table_pa = object::pagetable_pa(pt_id).ok_or(SE_INVALID_CAPABILITY)?;
        let level = object::pagetable_level(pt_id).unwrap_or(3);
        if crate::arch::probe_mapped_size(root, vaddr) != 0 { return Err(SE_DELETE_FIRST); }
        if crate::arch::pt_table_at(root, level, vaddr).is_some() { return Err(SE_DELETE_FIRST); }
        if !crate::arch::attach_table(root, level, vaddr, table_pa) { return Err(SE_DELETE_FIRST); }
        cap.mapped = true;
        cap.mapped_asid = vs_id + 1;
        cap.mapped_vaddr = vaddr;
        slot.set(tid, cap);
        object::note_vspace_mutation(root);
        sched::task_mut(tid).state = sched::ST_RUNNABLE;
        complete_invocation_success(tid, a.is_call);
        Ok(())
    } else if label == pt_unmap_label() {
        let mut cap = slot.cap(tid);
        if cap.mapped {
            if let Some(vs_id) = cap.mapped_asid.checked_sub(1) {
                if let Some(root) = object::vspace_root(vs_id) {
                    let vaddr = cap.mapped_vaddr;
                    let level = object::pagetable_level(pt_id).unwrap_or(3);
                    let _ = crate::arch::unmap_va(root, vaddr);
                    object::note_vspace_mutation(root);
                    let _ = (level, vaddr);
                }
            }
            cap.mapped = false;
            cap.mapped_asid = 0;
            cap.mapped_vaddr = 0;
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

fn decode_vspace_invocation(a: &Args, vs_id: u64, length: u64) -> Result<(), u64> {
    let tid = a.tid;
    #[cfg(target_arch = "aarch64")]
    {
        let label = a.label as u32;
        if label == crate::abi::arch_labels::INV_ARMVSPACECLEAN_DATA
            || label == crate::abi::arch_labels::INV_ARMVSPACEINVALIDATE_DATA
            || label == crate::abi::arch_labels::INV_ARMVSPACECLEANINVALIDATE_DATA
            || label == crate::abi::arch_labels::INV_ARMVSPACEUNIFY_INSTRUCTION
        {
            if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
            let _ = vs_id;
            let _start = get_arg(tid, 0);
            let _end = get_arg(tid, 1);
            sched::task_mut(tid).state = sched::ST_RUNNABLE;
            complete_invocation_success(tid, a.is_call);
            return Ok(());
        }
    }
    let _ = (vs_id, length);
    Err(SE_ILLEGAL_OPERATION)
}

fn decode_vcpu_invocation(a: &Args, vcpu_id: u64, length: u64, is_call: bool) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    let label = a.label as u32;
    // Common seL4 VCPU invocations across architectures.
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        match label {
            INV_X86VCPUSETTCB => {
                if extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
                let tcb = match extra.caps[0].kind { ObjKind::Tcb(id) => id, _ => { error::set_invalid_capability(1); return Err(SE_INVALID_CAPABILITY); } };
                object::vcpu_set_tcb(vcpu_id, tcb);
            }
            INV_X86VCPUREADVMCS => {
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let field = get_arg(tid, 0);
                let val = object::vcpu_vmread(vcpu_id, field).unwrap_or(0);
                if is_call {
                    let t = sched::task_mut(tid);
                    regs::set_mr(&mut t.regs, 0, val);
                    regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                    regs::set(&mut t.regs, regs::BADGE_REG, 0);
                }
            }
            INV_X86VCPUWRITEVMCS => {
                if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
                let field = get_arg(tid, 0);
                let val = get_arg(tid, 1);
                let _ = object::vcpu_vmwrite(vcpu_id, field, val);
            }
            _ => return Err(SE_ILLEGAL_OPERATION),
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (vcpu_id, extra, length, is_call, label);
        return Err(SE_ILLEGAL_OPERATION);
    }
    sched::task_mut(tid).state = sched::ST_RUNNABLE;
    complete_invocation_success(tid, is_call);
    Ok(())
}

fn decode_ioport_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    let extra = a.extra;
    #[cfg(target_arch = "x86_64")]
    {
        if a.label as u32 != crate::abi::arch_labels::INV_X86IOPORTCONTROLISSUE { return Err(SE_ILLEGAL_OPERATION); }
        if length < 4 || extra.n == 0 { return Err(SE_TRUNCATED_MESSAGE); }
        let tid = a.tid;
        let first_port = get_arg(tid, 0);
        let last_port = get_arg(tid, 1);
        let index = get_arg(tid, 2);
        let depth = get_arg(tid, 3);
        if first_port > last_port { error::set_range_error(first_port, last_port); return Err(SE_RANGE_ERROR); }
        let root = extra.caps[0];
        let dest = cspace::lookup_target_slot(tid, root, index, depth)?;
        if !dest.is_empty(tid) { return Err(SE_DELETE_FIRST); }
        let pid = object::create_ioport(first_port, last_port).ok_or(SE_NOT_ENOUGH_MEMORY)?;
        dest.set(tid, Cap::new(ObjKind::IoPort(pid), Rights::ALL, 0));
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

fn decode_ioport_invocation(a: &Args, length: u64) -> Result<(), u64> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::abi::arch_labels::*;
        let tid = a.tid;
        let label = a.label as u32;
        match label {
            INV_X86IOPORTIN8 | INV_X86IOPORTIN16 | INV_X86IOPORTIN32 => {
                if length < 1 { return Err(SE_TRUNCATED_MESSAGE); }
                let port = (get_arg(tid, 0) & 0xffff) as u16;
                let val = unsafe {
                    match label {
                        INV_X86IOPORTIN8 => { let v: u8; core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack)); v as u64 }
                        INV_X86IOPORTIN16 => { let v: u16; core::arch::asm!("in ax, dx", out("ax") v, in("dx") port, options(nomem, nostack)); v as u64 }
                        _ => { let v: u32; core::arch::asm!("in eax, dx", out("eax") v, in("dx") port, options(nomem, nostack)); v as u64 }
                    }
                };
                let t = sched::task_mut(tid);
                regs::set_mr(&mut t.regs, 0, val);
                regs::set(&mut t.regs, regs::MSGINFO_REG, mi_new(0, 0, 0, 1));
                regs::set(&mut t.regs, regs::BADGE_REG, 0);
                t.state = sched::ST_RUNNABLE;
                Ok(())
            }
            INV_X86IOPORTOUT8 | INV_X86IOPORTOUT16 | INV_X86IOPORTOUT32 => {
                if length < 2 { return Err(SE_TRUNCATED_MESSAGE); }
                let port = (get_arg(tid, 0) & 0xffff) as u16;
                let data = get_arg(tid, 1);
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
        let _ = (a, length);
        Err(SE_ILLEGAL_OPERATION)
    }
}

pub fn handle_fault_pub(tid: usize) { handle_fault(tid); }
