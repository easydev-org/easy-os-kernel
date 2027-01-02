//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;

// ---------------------------------------------------------------------------
// IRQ
// ---------------------------------------------------------------------------

/// seL4 IRQReserved lines (per platform): the kernel timer PPI, vGIC
/// maintenance/vtimer PPIs and the IPI SGIs cannot be issued to user space.
fn is_reserved_irq(irq: u64) -> bool { crate::arch::arch_syscall::is_reserved_irq(irq) }

pub(super) fn decode_irq_control_invocation(a: &Args, _slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    let label = a.label as u32;
    if let Some(r) = crate::arch::arch_syscall::decode_irq_control_arch(a, label, length) {
        return r;
    }
    if label == INV_IRQISSUEIRQHANDLER {
        // seL4 x86 reference configuration uses the IOAPIC controller: the
        // legacy IRQIssueIRQHandler invocation is not available.
        return Err(SE_ILLEGAL_OPERATION);
    }
    Err(SE_ILLEGAL_OPERATION)
}

pub(super) fn decode_irq_handler_invocation(a: &Args, irq_id: u64) -> Result<(), u64> {
    let extra = a.extra;
    let tid = a.tid;
    match a.label as u32 {
        INV_IRQACKIRQ => {
            object::set_irq_handler_active(irq_id, false);
            crate::arch::arch_syscall::irq_ack_extra(irq_id);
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
