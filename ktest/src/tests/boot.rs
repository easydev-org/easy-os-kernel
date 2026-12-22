//! ktest sections: boot.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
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
        check(!is_err(invoke1(inv(SELF_TCB, CAP_COUNT), 0)), "root_cap_cap_count_ok");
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
    // 3a2) Notification badge: a badged Notification cap delivers its badge on
    //      Wait (seL4 Notification badge, OR-accumulated until consumed).
    {
        let me = sys0(SYS_SELF);
        let nfb = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nfb), "notif_badge_create");
        let badged = cap_copy(nfb, R_WRITE | R_RECV, 0xABCD, 230);
        check(badged == 230, "notif_badge_mint");
        check(sys2(SYS_NOTIFY, badged, 0x5) == 0, "notif_badge_notify");
        let mut b = [0u64; 1];
        let bits = sys3(SYS_WAIT_NOTIFY, nfb, b.as_mut_ptr() as u64, 0);
        check(bits == 0x5 && b[0] == 0xABCD, "notif_badge_wait_delivers_badge");
        check(sys2(SYS_NOTIFY, nfb, 0x3) == 0, "notif_badge_clear_notify");
        let bits2 = sys3(SYS_WAIT_NOTIFY, nfb, b.as_mut_ptr() as u64, 0);
        check(bits2 == 0x3 && b[0] == 0, "notif_badge_cleared_after_consume");
    }
    // Bind a notification to an IRQ (GSI 5, a valid device line).
    let nf_irq = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
    check(!is_err(nf_irq), "notif_irq_create");
    // seL4 IRQHandler model: mint a handler capability for GSI 5 and bind the
    // Notification to it (no direct Notification->IRQ method).
    let h_irq5 = invoke1(inv(IRQCONTROL_SLOT, IRQCONTROL_M_GET), 5);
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
        let h_tmr = invoke1(inv(IRQCONTROL_SLOT, IRQCONTROL_M_GET), 0);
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
        let c = cap_copy_to(tw, nf_ab, R_RECV, 0, u64::MAX);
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
        let _ = invoke0(inv(tcb_slot(tw), TCB_TASK_KILL));
    }

}
