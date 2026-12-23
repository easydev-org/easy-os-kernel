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

    // DomainScheduleConfigure: seL4 domain.c validation.
    // Default boot schedule is { dschedule_make(0, DSCHED_MAX_DURATION) }; the
    // last entry is reserved as the end marker.
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[0, 1, 100], &[]);
    check(r == 0, "virt_domain_sched_configure");
    // index >= len-1 -> RangeError(0, len-2)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[15, 0, 10], &[]);
    check(r == SE_RANGE_ERROR, "virt_domain_sched_index_range");
    // domain >= NUM_DOMAINS -> RangeError(0, NUM_DOMAINS-1)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[1, 16, 10], &[]);
    check(r == SE_RANGE_ERROR, "virt_domain_sched_domain_range");
    // duration > 56-bit max -> InvalidArgument(2)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[1, 0, 1u64 << 56], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_duration_range");
    // duration == 0 && domain != 0 -> InvalidArgument(1)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[1, 1, 0], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_end_marker_bad_domain");
    // starting schedule's duration must not be zero -> InvalidArgument(2)
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[0, 0, 0], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_start_zero_duration");
    // end marker can be configured as {0, 0}
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[2, 0, 0], &[]);
    check(r == 0, "virt_domain_sched_end_marker");
    // SetStart: index 2 is an end marker -> InvalidArgument(0); index 15 is in
    // range -> RangeError(0, len-1); index 0 ok.
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[2], &[]);
    check(r == SE_INVALID_ARGUMENT, "virt_domain_sched_start_end_marker");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[16], &[]);
    check(r == SE_RANGE_ERROR, "virt_domain_sched_start_range");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[0], &[]);
    check(r == 0, "virt_domain_sched_start_ok");

    // Restore the boot default (domain 0, very long duration) so later tests
    // (whose threads are all in domain 0) remain schedulable.
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULECONFIGURE, &[0, 0, 1_000_000], &[]);
    check(r == 0, "virt_domain_sched_restore");
    let r = invoke_caps(DOMAIN_SLOT, INV_DOMAINSCHEDULESETSTART, &[0], &[]);
    check(r == 0, "virt_domain_sched_restore_start");

    // TCB_BindNotification: wrong cap type is IllegalOperation (not InvalidCapability).
    let tcb2 = make_tcb();
    check(!is_err(tcb2), "virt_bind_ntfn_tcb");
    let r = invoke_caps(tcb2, INV_TCBBINDNOTIFICATION, &[], &[ep_dummy()]);
    check(r == SE_ILLEGAL_OPERATION, "virt_bind_ntfn_wrong_type_illegal");
}

unsafe fn ep_dummy() -> u64 { make_endpoint() }
