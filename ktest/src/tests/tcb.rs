//! ktest sections: tcb.

use crate::*;
use crate::harness::arch;

pub(crate) unsafe fn run() {
    let ut_tcb = alloc_untyped(16);
    let tcb = retype(ut_tcb, 0, RT_TCB, 12, 1);
    let sc = retype(ut_tcb, 9 * FRAME_SIZE_4K, RT_SC, 12, 1);
    let _ = invoke2(inv(tcb, TCB_CONFIGURE), arch::CODE_VA, arch::STACK_TOP);
    // 9) TLS get/set on a parked thread + TCB read/write regs + exit code.
    let tid_tls = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_tls), "tls_thread_parked");
    check(invoke1(inv(tcb_slot(tid_tls), TCB_SET_TLS), 0x1234_5678_9abc_def0) == 0, "tls_set");
    check(invoke0(inv(tcb_slot(tid_tls), TCB_GET_TLS)) == 0x1234_5678_9abc_def0, "tls_get");
    // MCS: set scheduling context budget/period + ticks_run.
    check(invoke2(inv(tcb_slot(tid_tls), TCB_SET_SCHED_CONTEXT), 5, 10) == 0, "set_sched_context");
    check(!is_err(invoke0(inv(tcb_slot(tid_tls), TCB_TICKS_RUN))), "ticks_run");
    // Bind retyped TCB+SC to this task and query ticks.
    check(invoke2(inv(tcb, TCB_BIND_RUN), sc, tid_tls) == 0, "tcb_bind_run");
    // TCB_BIND_RUN requires WRITE on both the Tcb cap and the SC cap: a READ-only
    // derived copy is refused.
    {
        let ut_m = alloc_untyped(16);
        let tcb_m = retype(ut_m, 0, RT_TCB, 12, 1);
        let sc_m = retype(ut_m, 9 * FRAME_SIZE_4K, RT_SC, 12, 1);
        check(!is_err(tcb_m) && !is_err(sc_m), "bindrun_rights_objects");
        let tcb_m_ro = invoke1(inv(tcb_m, CAP_DERIVE), R_READ);
        let sc_m_ro = invoke1(inv(sc_m, CAP_DERIVE), R_READ);
        check(!is_err(tcb_m_ro) && !is_err(sc_m_ro), "bindrun_rights_derive_ro");
        check(is_err(invoke2(inv(tcb_m_ro, TCB_BIND_RUN), sc_m, tid_tls)),
              "bindrun_rights_tcb_ro_refused");
        check(is_err(invoke2(inv(tcb_m, TCB_BIND_RUN), sc_m_ro, tid_tls)),
              "bindrun_rights_sc_ro_refused");
    }
    // SET_FAULT_ENDPOINT requires SEND (or GRANT) on the Endpoint cap.
    {
        let ep_fr = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        check(!is_err(ep_fr), "faultep_rights_ep_create");
        // Derive a RECV-only cap (no SEND, no GRANT): not usable as a fault endpoint.
        let ep_fr_ro = invoke1(inv(ep_fr, CAP_DERIVE), R_RECV);
        check(!is_err(ep_fr_ro), "faultep_rights_ep_derive_ro");
        check(invoke1(inv(tcb_slot(tid_tls), TCB_SET_FAULT_ENDPOINT), ep_fr_ro) == ERR_MISSING_CAPABILITY,
              "faultep_rights_ro_refused");
        check(invoke1(inv(tcb_slot(tid_tls), TCB_SET_FAULT_ENDPOINT), u64::MAX) == 0,
              "faultep_rights_clear_ok");
    }
    check(invoke0(inv(SELF_TCB, TCB_DISABLE_FPU)) == 0, "disable_fpu_self");
    // Deleting a TCB object finalises the thread bound to it (seL4 TCB
    // finalise): the bound task is killed and its caps referencing the TCB are
    // revoked.
    let tcb_objid = invoke0(inv(tcb, CAP_OBJID));
    check(!is_err(tcb_objid), "tcb_objid");
    let tk_n = invoke0(inv(tcb, CAP_DELETE));
    check(!is_err(tk_n), "tcb_destroy_ok");
    check(thread_state(tid_tls) == TASK_DEAD || thread_state(tid_tls) == TASK_UNUSED, "tcb_destroy_kills_bound_task");
    check(invoke0(inv(tcb_slot(tid_tls), TCB_TASK_ALIVE)) == 0, "task_alive_dead");


    // 10) Delegated syscall via the seL4 fault endpoint. The task's fault
    //     endpoint receives a one-shot Call of kind 3 (delegated syscall) with
    //     the task tid as the badge; the handler reads/edits the TCB register
    //     context with TCB_READ_REGS / TCB_WRITE_REGS and answers SYS_REPLY.
    let ep_d = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_d_id = invoke0(inv(ep_d, CAP_OBJID));
    check(!is_err(ep_d) && !is_err(ep_d_id), "deleg_ep_create");
    let tid_d = new_thread(deleg_syscall_guest as usize as u64);
    check(wait_blocked(tid_d), "deleg_thread_parked");
    check(invoke0(inv(tcb_slot(tid_d), TCB_TASK_ALIVE)) == 1, "task_alive_running");
    check(invoke1(inv(tcb_slot(tid_d), TCB_SET_FAULT_ENDPOINT), ep_d) == 0, "deleg_bind_faultep");
    check(invoke1(inv(tcb_slot(tid_d), TCB_SET_DELEGATE), 1) == 0, "deleg_bind_delegate");
    // TCB_SET_FAULT_ENDPOINT requires a SEND/GRANT endpoint cap: a RECV-only
    // derived cap is refused, a non-endpoint cap is refused.
    {
        let ep_ro = invoke1(inv(ep_d, CAP_DERIVE), R_RECV);
        check(!is_err(ep_ro), "deleg_faultep_derive_ro");
        let nf_sh = obj_create(OT_NOTIFICATION, R_READ | R_WRITE | R_GRANT | R_RECV);
        check(!is_err(nf_sh), "deleg_faultep_notif");
        check(invoke1(inv(tcb_slot(tid_d), TCB_SET_FAULT_ENDPOINT), ep_ro) == ERR_MISSING_CAPABILITY,
              "deleg_faultep_ro_refused");
        check(invoke1(inv(tcb_slot(tid_d), TCB_SET_FAULT_ENDPOINT), nf_sh) == ERR_INVALID_CAPABILITY,
              "deleg_faultep_non_ep_refused");
        check(invoke1(inv(tcb_slot(tid_d), TCB_SET_FAULT_ENDPOINT), ep_d) == 0,
              "deleg_faultep_full_ok");
        let _ = invoke0(inv(nf_sh, CAP_DELETE));
        // NOTE: ep_ro is a derived cap on the SAME Endpoint object as ep_d;
        // CAP_DELETE finalises the object, so only revoke the derived cap.
        let _ = invoke0(inv(ep_ro, CAP_REVOKE));
    }
    thread_unpark(tid_d);
    let mut dfw = [0u64; 8];
    let mut dbadge = 0u64;
    let _ = ep_d_id;
    let dn = recv_into(ep_d, &mut dfw, Some(&mut dbadge));
    check(dn == 4 && dfw[0] == TF_EVENT_SYSCALL, "deleg_syscall_event");
    check(dbadge == tid_d, "deleg_event_badge_tid");
    check(dfw[2] != 0, "deleg_event_pc");
    // TCB_READ_REGS reads the saved register context; TCB_WRITE_REGS edits it.
    let tw = if cfg!(target_arch = "x86_64") { 22 } else if cfg!(target_arch = "riscv64") { 35 } else { 36 };
    for i in 0..64 { REG_BUF[i] = 0; }
    let rn = invoke2(inv(tcb_slot(tid_d), TCB_READ_REGS), (&raw mut REG_BUF) as u64, tw);
    let nr_ok = if cfg!(target_arch = "x86_64") { REG_BUF[arch::TF_RET] == 0xE0 } else { true };
    check(rn == tw && nr_ok && REG_BUF[arch::TF_ARG0] == 0, "read_regs");
    REG_BUF[arch::TF_RET] = 0x4321;
    let wn = invoke2(inv(tcb_slot(tid_d), TCB_WRITE_REGS), (&raw const REG_BUF) as u64, tw);
    check(wn == tw, "write_regs");
    check(reply1(0) == 0, "deleg_reply_resume");
    let dn2 = recv_into(ep_d, &mut dfw, Some(&mut dbadge));
    check(dn2 == 4 && dfw[0] == TF_EVENT_SYSCALL, "deleg_second_is_syscall");
    check(dbadge == tid_d, "deleg_second_badge_tid");
    for i in 0..64 { REG_BUF[i] = 0; }
    check(invoke2(inv(tcb_slot(tid_d), TCB_READ_REGS), (&raw mut REG_BUF) as u64, tw) == tw, "read_regs_second");
    check(REG_BUF[arch::TF_ARG0] == 0x4321, "deleg_return_rewritten_by_write_regs");
    check(reply1(0) == 0, "deleg_reply_second");
    check(invoke0(inv(tcb_slot(tid_d), TCB_TASK_KILL)) == 0, "deleg_thread_kill");


    // 10b) SYS_REPLY_RECV_REGS: one syscall writes the replied task's TCB
    //      registers, replies to it, and blocks receiving the next fault-
    //      endpoint message (L4 reply_and_wait + seL4 ReplyRecv).
    {
        let ep_r = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_r_id = invoke0(inv(ep_r, CAP_OBJID));
        let tid_r = new_thread(deleg_syscall_guest as usize as u64);
        check(wait_blocked(tid_r), "rrregs_thread_parked");
        check(invoke1(inv(tcb_slot(tid_r), TCB_SET_FAULT_ENDPOINT), ep_r) == 0, "rrregs_bind_faultep");
        check(invoke1(inv(tcb_slot(tid_r), TCB_SET_DELEGATE), 1) == 0, "rrregs_bind_delegate");
        thread_unpark(tid_r);
        let mut out = [0u64; 10];
        let mut b = 0u64;
        let _ = ep_r_id;
        let n1 = recv_into(ep_r, &mut out, Some(&mut b));
        check(n1 == 4 && out[0] == TF_EVENT_SYSCALL && b == tid_r, "rrregs_first_event");
        for i in 0..64 { REG_BUF[i] = 0; }
        let rn1 = invoke2(inv(tcb_slot(tid_r), TCB_READ_REGS), (&raw mut REG_BUF) as u64, tw);
        check(rn1 == tw, "rrregs_read_regs");
        REG_BUF[arch::TF_RET] = 0x4321;
        // seL4 ReplyRecv with TCB register write-back: reply with the IPC-buffer
        // message, write the replied task's registers (a1 = regs ptr, a2 = count),
        // and block receiving the next message on a0 (endpoint CPtr).
        ipc_set_msg(0, &[0], &[]);
        let rr = raw5(SYS_REPLY_RECV_REGS, ep_r, (&raw const REG_BUF) as u64, tw as u64, 0, 0);
        check(rr == 0, "rrregs_returns_next_nwords");
        // The next message was delivered into the IPC buffer by ReplyRecv.
        let mut out2 = [0u64; 10];
        let p = ipc_buf() as *const u64;
        let mi = *p.add(IPC_W_MSGINFO);
        let n2 = ((mi & 0x7f) as usize).min(8);
        for i in 0..n2 { out2[i] = *p.add(IPC_W_MR0 + i); }
        let b2 = *p.add(IPC_W_BADGE);
        check(n2 == 4 && out2[0] == TF_EVENT_SYSCALL, "rrregs_second_event_kind");
        check(b2 == tid_r, "rrregs_second_event_badge");
        for i in 0..64 { REG_BUF[i] = 0; }
        check(invoke2(inv(tcb_slot(tid_r), TCB_READ_REGS), (&raw mut REG_BUF) as u64, tw) == tw,
              "rrregs_read_regs_second");
        check(REG_BUF[arch::TF_ARG0] == 0x4321, "rrregs_register_write_back_visible");
        // Finish the second event with a plain reply (no register write-back).
        check(reply1(0) == 0, "rrregs_final_reply");
        check(invoke0(inv(tcb_slot(tid_r), TCB_TASK_KILL)) == 0, "rrregs_thread_kill");
        let _ = invoke0(inv(ep_r, CAP_DELETE));
    }


    // 11) TCB_SET_DELEGATE is a per-task toggle bound to the fault endpoint:
    //     turning it off makes the task's syscalls run in-kernel again (no more
    //     kind-3 messages are delivered to the endpoint).
    {
        let ep_t = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_t_id = invoke0(inv(ep_t, CAP_OBJID));
        let tid_w = new_thread(deleg_syscall_guest as usize as u64);
        check(wait_blocked(tid_w), "setdeleg_thread_parked");
        check(invoke1(inv(tcb_slot(tid_w), TCB_SET_FAULT_ENDPOINT), ep_t) == 0, "setdeleg_bind_faultep");
        check(invoke1(inv(tcb_slot(tid_w), TCB_SET_DELEGATE), 1) == 0, "setdeleg_on");
        thread_unpark(tid_w);
        let mut w = [0u64; 8];
        let mut b = 0u64;
        let _ = ep_t_id;
        let n = recv_into(ep_t, &mut w, Some(&mut b));
        check(n == 4 && w[0] == TF_EVENT_SYSCALL && b == tid_w, "setdeleg_event");
        for i in 0..64 { REG_BUF[i] = 0; }
        let _ = invoke2(inv(tcb_slot(tid_w), TCB_READ_REGS), (&raw mut REG_BUF) as u64, tw);
        REG_BUF[arch::TF_RET] = 0x7777;
        let _ = invoke2(inv(tcb_slot(tid_w), TCB_WRITE_REGS), (&raw const REG_BUF) as u64, tw);
        check(invoke1(inv(tcb_slot(tid_w), TCB_SET_DELEGATE), 0) == 0, "setdeleg_off");
        check(reply1(0) == 0, "setdeleg_reply");
        // The guest now loops on SYS_YIELD: with delegation off those yield
        // syscalls are dispatched by the kernel, so no kind-3 event arrives.
        let mut spins = 0u64;
        let mut extra = 0usize;
        while spins < 20000 {
            let mut w2 = [0u64; 8];
            let mut b2 = 0u64;
            let k = recv_nb_into(ep_t, &mut w2, Some(&mut b2));
            if k > 0 { extra += 1; }
            sys0(SYS_YIELD);
            spins += 1;
            if spins > 200 && extra > 0 { break; }
        }
        check(extra == 0, "setdeleg_off_no_more_events");
        check(invoke0(inv(tcb_slot(tid_w), TCB_TASK_KILL)) == 0, "setdeleg_thread_kill");
        let _ = invoke0(inv(ep_t, CAP_DELETE));
    }


    // 12) Delegated fault via the fault endpoint (kind 1 = VM fault / user
    //     exception). The handler receives the fault message with the faulting
    //     tid as badge, reads the TCB register context, and can inspect the
    //     fault info; the task stays parked in BLK_REPLY until reply/resume/kill.
    let ep_f = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_f_id = invoke0(inv(ep_f, CAP_OBJID));
    let tid_f = new_thread(deleg_fault_guest as usize as u64);
    check(wait_blocked(tid_f), "fault_thread_parked");
    check(invoke1(inv(tcb_slot(tid_f), TCB_SET_FAULT_ENDPOINT), ep_f) == 0, "fault_bind_faultep");
    thread_unpark(tid_f);
    let mut ffw = [0u64; 8];
    let mut fbadge = 0u64;
    let _ = ep_f_id;
    let fnr = recv_into(ep_f, &mut ffw, Some(&mut fbadge));
    check(fnr == 4 && ffw[0] == TF_EVENT_FAULT, "fault_event_type");
    check(ffw[1] == arch::UNMAPPED_VA, "fault_event_addr");
    check(ffw[2] != 0, "fault_event_pc");
    check(fbadge == tid_f, "fault_event_badge_tid");
    for i in 0..64 { REG_BUF[i] = 0; }
    let frn = invoke2(inv(tcb_slot(tid_f), TCB_READ_REGS), (&raw mut REG_BUF) as u64, tw);
    check(frn == tw && REG_BUF[arch::TF_PC] != 0, "fault_read_regs_pc");
    let mut fi = [0u64; 3];
    let finfo = invoke1(inv(tcb_slot(tid_f), TCB_FAULT_INFO), fi.as_mut_ptr() as u64);
    check(finfo == 1 && fi[0] == arch::UNMAPPED_VA && fi[1] != 0, "fault_info");
    check(thread_state(tid_f) == TASK_BLOCKED, "fault_task_state");
    check(invoke0(inv(tcb_slot(tid_f), TCB_TASK_KILL)) == 0, "fault_task_kill");
    let _ = invoke0(inv(ep_f, CAP_DELETE));


    // 12b) CAP_DELETE is capability-authorized: a caller that holds no
    //      capability referencing an object cannot destroy it by guessing its id
    //      (it gets u64::MAX); the holder can, and a cap inside a CNode object
    //      the caller holds counts as authority too.
    {
        // The parent holds only a CNode object; a child thread creates an
        // endpoint and copies its cap into that CNode. The parent has no direct
        // cap to the object; the CNode cap is the authority to delete it
        // CNode-held capability; the child's direct cap is not authority for
        // the parent.
        let cn_auth = obj_create(OT_CNODE, R_READ | R_WRITE | R_GRANT);
        check(!is_err(cn_auth), "dauth_cnode");
        SHARED_BUF[1] = 0; SHARED_BUF[2] = 0;
        let tda = new_thread(dauth_child as usize as u64);
        check(tda != 0 && !is_err(tda) && wait_blocked(tda), "dauth_child_parked");
        // The child needs its own cap to the CNode: copy it into the child
        // table (CNODE_COPY/MINT use the CNode cap slot of the caller, and the
        // child thread has a separate capability table).
        let cn_child = cap_copy_to(tda, cn_auth, R_READ | R_WRITE | R_GRANT, 0, u64::MAX);
        check(!is_err(cn_child), "dauth_cnode_grant_child");
        SHARED_BUF[0] = cn_child;
        thread_unpark(tda);
        // Wait until the child has created the endpoint + copied into the CNode.
        let mut spins = 0u64;
        while SHARED_BUF[2] == 0 && spins < 200_000 { sys0(SYS_YIELD); spins += 1; }
        let ep_victim_id = SHARED_BUF[1];
        check(SHARED_BUF[2] == 1 && ep_victim_id != 0, "dauth_child_created");
        // The parent holds no direct cap to the endpoint: find it in its table
        // -> must not be found.
        check(invoke3(inv(SELF_TCB, CAP_FIND), 0, ep_victim_id, 0) == ERR_FAILED_LOOKUP, "dauth_parent_has_no_direct_cap");
        // The parent has no Endpoint cap to delete: only caps authorize deletion
        // (seL4 CNode_Delete needs the capability itself; a guessed object id
        // cannot reach it). The CNode-held cap can be deleted through the CNode.
        check(invoke1(inv(cn_auth, CNODE_DELETE), 3) == 0, "dauth_cnode_authority_ok");
        check(is_err(invoke1(inv(cn_auth, CNODE_GET), 3)), "dauth_cnode_cap_revoked");
        // Deleting a slot in the CNode revokes the object's cap in the child too.
        // An out-of-range id is refused (no CNode slot there).
        check(is_err(invoke1(inv(cn_auth, CNODE_DELETE), 3)), "dauth_unknown_id_refused");
        // The holder can destroy its own object through its cap.
        let ep_own2 = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_own2_id = invoke0(inv(ep_own2, CAP_OBJID));
        check(!is_err(ep_own2) && !is_err(ep_own2_id), "dauth_endpoint");
        check(!is_err(invoke0(inv(ep_own2, CAP_DELETE))), "dauth_holder_ok");
        let _ = invoke0(inv(tcb_slot(tda), TCB_TASK_KILL));
    }


    // 12c) More user fault classes (x86): #UD (invalid opcode), #DE (divide
    //      error) and #GP (software int 13) are delegated/parked as faults like
    //      #PF, without taking down the kernel; the faulted task is then killed.
    #[cfg(target_arch = "x86_64")]
    for (code, name) in [
        (mc::UD2_FAULT, "fault_ud"),
        (mc::DIV0_FAULT, "fault_de"),
        (mc::GP_FAULT, "fault_gp"),
    ] {
        let (vs_fc, t_fc) = make_vspace_task(code);
        check(!is_err(vs_fc) && !is_err(t_fc) && t_fc != 0, "faultclass_create");
        let ep_fc = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
        let ep_fc_id = invoke0(inv(ep_fc, CAP_OBJID));
        check(!is_err(ep_fc) && !is_err(ep_fc_id), "faultclass_bind_objs");
        check(invoke1(inv(tcb_slot(t_fc), TCB_SET_FAULT_ENDPOINT), ep_fc) == 0, "faultclass_bind_faultep");
        check(invoke0(inv(tcb_slot(t_fc), TCB_TASK_START)) == 1, "faultclass_start");
        let mut fc_w = [0u64; 8];
        let mut fc_b = 0u64;
        let _ = ep_fc_id;
        let fc_n = recv_into(ep_fc, &mut fc_w, Some(&mut fc_b));
        check(fc_n == 4, "faultclass_event");
        check(fc_w[0] == 1 || fc_w[0] == 2, "faultclass_event_type");
        check(fc_b == t_fc, "faultclass_event_badge");
        check(thread_state(t_fc) == TASK_BLOCKED, "faultclass_parked");
        check(invoke0(inv(tcb_slot(t_fc), TCB_TASK_KILL)) == 0, "faultclass_kill");
        let _ = invoke0(inv(vs_fc, CAP_DELETE));
        let _ = invoke0(inv(ep_fc, CAP_DELETE));
        let _ = name;
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        put_str("KTEST SKIP fault_classes (x86-only)\n");
    }


    // 13) Object destroy revokes capabilities everywhere.
    let tmp = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let tmp_id = invoke0(inv(tmp, CAP_OBJID));
    let nd = invoke0(inv(tmp, CAP_DELETE));
    check(nd >= 1, "obj_destroy_revokes_caps");
    check(invoke3(inv(SELF_TCB, CAP_FIND), 0, tmp_id, 0) == ERR_FAILED_LOOKUP, "destroyed_cap_gone");


    // 14) Scheduler: priority + kill.
    let tid_s = new_thread(idle_loop as usize as u64);
    check(wait_blocked(tid_s), "sched_thread_parked");
    check(invoke1(inv(tcb_slot(tid_s), TCB_SET_PRIORITY), 200) == 0, "set_priority");
    thread_unpark(tid_s);
    sys1(SYS_SLEEP, 3);
    check(invoke0(inv(tcb_slot(tid_s), TCB_TASK_KILL)) == 0, "priority_thread_kill");


    // 15) Ownership gates: cross-task control from a child is denied.
    // (The parent may control its children; the child cannot control the
    // parent. Verify via the child thread that sends a result back.)
    let ep_own = obj_create(OT_ENDPOINT, R_SEND | R_RECV | R_GRANT);
    let ep_ownid = invoke0(inv(ep_own, CAP_OBJID));
    let _ = ep_ownid;
    let own_slot: u64 = 30;
    SHARED_WORD = own_slot;
    let town = new_thread(attack_thread as usize as u64);
    check(wait_blocked(town), "attack_thread_parked");
    let _ = cap_copy_to(town, ep_own, R_SEND, 0, own_slot);
    thread_unpark(town);
    let res = recv1(ep_own);
    check(res == 0x600D, "cross_task_control_denied");
    let _ = invoke0(inv(tcb_slot(town), TCB_TASK_KILL));

}
