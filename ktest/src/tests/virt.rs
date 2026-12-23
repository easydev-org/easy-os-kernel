//! ktest: IRQ handling / Domain / SchedControl (seL4).

use crate::*;

pub(crate) unsafe fn run() {
    // IRQControl_Get: create an IRQHandler for an unused IRQ line.
    let dest = free_slot_from(64);
    let r = invoke_caps(IRQCONTROL_SLOT, INV_IRQISSUEIRQHANDLER,
        &[5, dest, ROOT_DEPTH], &[SELF_CNODE]);
    check(r == 0, "virt_irq_get");
    mark_slot(dest);
    // Set / clear the IRQ handler's notification.
    let nf = make_notification();
    check(!is_err(nf), "virt_irq_ntfn_create");
    let r = invoke_caps(dest, INV_IRQSETIRQHANDLER, &[], &[nf]);
    check(r == 0, "virt_irq_set_handler");
    let r = invoke0(dest, INV_IRQCLEARIRQHANDLER);
    check(r == 0, "virt_irq_clear_handler");
    let r = invoke0(dest, INV_IRQACKIRQ);
    check(r == 0, "virt_irq_ack");

    // DomainSet_Set.
    let tcb = make_tcb();
    check(!is_err(tcb), "virt_domain_tcb");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSETSET, &[1], &[tcb]);
    check(r == 0, "virt_domain_set");

    // SchedControl_ConfigureFlags.
    let sc = make_sched_context(7);
    check(!is_err(sc), "virt_sc_create");
    let sc_ctrl = bi(BI_SCHEDCONTROL);
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[10, 100, 0, 0, 0], &[sc]);
    check(r == 0, "virt_sched_control_configure");
}
