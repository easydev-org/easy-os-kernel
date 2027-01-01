//! ktest: easyos extension fastpaths (P0-1 syscall delegate, P0-2 fastpath
//! send/recv/yield, P1-2 timer notification).

use crate::*;

pub(crate) const TCB_FLAG_SYSCALL_DELEGATE: u64 = 1 << 16;
pub(crate) const SYS_EXT_NTFN_TIMEOUT: i64 = -1000;

#[cfg(target_arch = "x86_64")]
const N_SYSCALL_MSG: usize = 18;
#[cfg(target_arch = "aarch64")]
const N_SYSCALL_MSG: usize = 12;
#[cfg(target_arch = "riscv64")]
const N_SYSCALL_MSG: usize = 10;

/// Scratch VA region private to the extension tests (16 MiB, well above the
/// arch::DATA_VA area used by the other suites; inside USER_TOP on all archs).
#[inline]
fn ext_va_base() -> u64 { arch::DATA_VA + 0x80_0000 }

pub(crate) unsafe fn run() {
    syscall_delegate();
    timer_notification();
    fastpath_send_recv();
}

// ---------------------------------------------------------------------------
// P0-1: a TCB with TCB_FLAG_SYSCALL_DELEGATE delivers its syscall instruction
// as a seL4 UnknownSyscall fault (label 2, N_SYSCALL_MSG+1 words, last word =
// syscall number) to its fault endpoint; a label-0 reply restarts it.
// ---------------------------------------------------------------------------

static mut EXT_FEP_SLOT: u64 = 0;
static mut EXT_REP_SLOT: u64 = 0;
static mut EXT_H_BUF: u64 = 0;
static mut EXT_H_LABEL: u64 = 0;
static mut EXT_H_LEN: u64 = 0;
static mut EXT_H_SCNO: u64 = 0;
static mut EXT_H_DONE: u64 = 0;
static mut EXT_F_DONE: u64 = 0;

#[no_mangle]
pub extern "C" fn ext_fault_handler(_arg: u64) -> ! {
    unsafe {
        let buf = core::ptr::read_volatile(&raw const EXT_H_BUF) as *mut u64;
        let ep = core::ptr::read_volatile(&raw const EXT_FEP_SLOT);
        let rep = core::ptr::read_volatile(&raw const EXT_REP_SLOT);
        let o = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        let n = mi_length(o.info) as usize;
        let mut words = [0u64; 24];
        let mut i = 0usize;
        while i < 4 { words[i] = o.mr[i]; i += 1; }
        let mut k = 4usize;
        while k < n && k < 24 { words[k] = *buf.add(IPC_W_MSG + k); k += 1; }
        core::ptr::write_volatile(&raw mut EXT_H_LABEL, mi_label(o.info));
        core::ptr::write_volatile(&raw mut EXT_H_LEN, n as u64);
        core::ptr::write_volatile(&raw mut EXT_H_SCNO, words[N_SYSCALL_MSG]);
        // Reply label 0: the fault reply writes the register context back
        // (seL4 handleFaultReply). Overwrite two message registers so the
        // child can verify the write-back reached its registers. Per arch the
        // SYSCALL_MSG_CTX -> message-register mapping differs:
        //   x86_64: msg[7]=R8 (MR1), msg[9]=R10 (MR0)
        //   aarch64: SYSCALL_MSG_CTX[2]=x2 (MR0), [3]=x3 (MR1)
        //   riscv64: SYSCALL_MSG_CTX[5]=a2 (MR0), [6]=a3 (MR1)
        #[cfg(target_arch = "x86_64")]
        { words[7] = 0xF00D; words[9] = 0xFEED; }
        #[cfg(target_arch = "aarch64")]
        { words[2] = 0xFEED; words[3] = 0xF00D; }
        #[cfg(target_arch = "riscv64")]
        { words[5] = 0xFEED; words[6] = 0xF00D; }
        let m = (N_SYSCALL_MSG + 1).min(24);
        let mrs = [words[0], words[1], words[2], words[3]];
        let mut w = 4usize;
        while w < m { *buf.add(IPC_W_MSG + w) = words[w]; w += 1; }
        let _ = syscall_raw(SYS_SEND, rep, mi_new(0, 0, 0, m as u64), mrs, 0, 0);
        core::ptr::write_volatile(&raw mut EXT_H_DONE, 1);
        loop { sys_yield(); }
    }
}

#[no_mangle]
pub extern "C" fn ext_delegated_child(_arg: u64) -> ! {
    unsafe {
        // Delegated syscall: 0x1234 is not a seL4 syscall number; the thread
        // must get an UnknownSyscall fault carrying the whole register context.
        let o = syscall_raw(0x1234, 0x11, 0x22, [0x33, 0x44, 0x55, 0x66], 0, 0);
        // The fault reply wrote the registers back (see the arch mapping in
        // the handler): x86_64 MR0=R10(0xFEED) MR1=R8(0xF00D);
        // aarch64 MR1=X1(0xF00D) MR2=X2(0xFEED); riscv64 MR0=a2(0xFEED) MR1=a3(0xF00D).
        #[cfg(target_arch = "x86_64")]
        let ok = o.mr[0] == 0xFEED && o.mr[1] == 0xF00D;
        #[cfg(target_arch = "aarch64")]
        let ok = o.mr[0] == 0xFEED && o.mr[1] == 0xF00D;
        #[cfg(target_arch = "riscv64")]
        let ok = o.mr[0] == 0xFEED && o.mr[1] == 0xF00D;
        if ok {
            core::ptr::write_volatile(&raw mut EXT_F_DONE, 1);
        }
        loop { sys_yield(); }
    }
}

unsafe fn syscall_delegate() {
    let ut = boot_untyped();
    let fep = make_endpoint();
    check(!is_err(fep), "ext_sd_ep_create");
    let rep = retype(ut, OT_REPLY, 5, 1);
    check(!is_err(rep), "ext_sd_reply_create");
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[2100, ROOT_DEPTH, fep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
    check(r == 0, "ext_sd_mint_ep");
    mark_slot(2100);
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[2101, ROOT_DEPTH, rep, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
    check(r == 0, "ext_sd_mint_reply");
    mark_slot(2101);
    EXT_FEP_SLOT = 2100;
    EXT_REP_SLOT = 2101;
    EXT_H_DONE = 0;
    EXT_F_DONE = 0;

    let h = new_thread(ext_fault_handler as *const () as usize as u64);
    check(!is_err(h), "ext_sd_handler_create");
    // Handler's own IPC buffer VA (new_thread allocated index THREAD_STACK_NEXT-1).
    let idx_h = (THREAD_STACK_NEXT - 1) & 7;
    EXT_H_BUF = IPC_BUF_VA + ((idx_h as u64) + 1) * 0x1000;
    let c = new_thread(ext_delegated_child as *const () as usize as u64);
    check(!is_err(c), "ext_sd_child_create");
    // Fault endpoint for the delegated child.
    let r = invoke_caps(c, INV_TCBSETSPACE, &[0, 0], &[2100, SELF_CNODE, SELF_VSPACE]);
    check(r == 0, "ext_sd_setspace");
    // The extension flag (bit 16) makes every syscall an UnknownSyscall fault.
    let r = invoke_caps(c, INV_TCBSETFLAGS, &[0, TCB_FLAG_SYSCALL_DELEGATE], &[]);
    check(r == 0, "ext_sd_setflags");
    check(thread_resume(h) == 0, "ext_sd_resume_handler");
    check(thread_resume(c) == 0, "ext_sd_resume_child");
    let mut spins = 0u64;
    while (core::ptr::read_volatile(&raw const EXT_F_DONE) == 0
        || core::ptr::read_volatile(&raw const EXT_H_DONE) == 0) && spins < 200_000
    { sys_yield(); spins += 1; }
    check(core::ptr::read_volatile(&raw const EXT_H_LABEL) == 2, "ext_sd_fault_label_unknown_syscall");
    check(core::ptr::read_volatile(&raw const EXT_H_LEN) == (N_SYSCALL_MSG + 1) as u64, "ext_sd_fault_len_regs");
    check(core::ptr::read_volatile(&raw const EXT_H_SCNO) == 0x1234, "ext_sd_fault_scno");
    check(core::ptr::read_volatile(&raw const EXT_F_DONE) == 1, "ext_sd_child_restarted");
    // Clearing the flag restores normal seL4 dispatch on the same TCB.
    let r = invoke_caps(c, INV_TCBSETFLAGS, &[TCB_FLAG_SYSCALL_DELEGATE, 0], &[]);
    check(r == 0, "ext_sd_clearflags");
    let _ = thread_suspend(c);
    let _ = thread_suspend(h);
    let _ = cap_delete(c);
    let _ = cap_delete(h);
}

// ---------------------------------------------------------------------------
// P1-2: extension syscall -1000 arms a Notification timer.
// ---------------------------------------------------------------------------

unsafe fn timer_notification() {
    let nf = make_notification();
    check(!is_err(nf), "ext_tn_ntfn_create");
    if is_err(nf) { return; }
    // Badged notification cap (minted with badge 0xBEEF): the timer signal must
    // carry the arming cap's badge, exactly like a direct Send on that cap.
    let nf_b = cap_mint(nf, R_SEND | R_RECV, 0xBEEF);
    check(!is_err(nf_b), "ext_tn_badge_mint");
    let nf_zero = cap_mint(nf, R_SEND | R_RECV, 0);
    check(!is_err(nf_zero), "ext_tn_zero_mint");
    // Invalid cap type is rejected.
    let r = syscall_raw(SYS_EXT_NTFN_TIMEOUT, SELF_TCB, 0, [1000, 0, 0, 0], 0, 0);
    check(r.mr[0] == SE_INVALID_CAPABILITY, "ext_tn_bad_cap");
    // Arm for 20 ms on the badged cap, then Wait: the timer signals badge 0xBEEF.
    let t0 = arch_now_ns();
    let r = syscall_raw(SYS_EXT_NTFN_TIMEOUT, nf_b, 0, [20_000, 0, 0, 0], 0, 0);
    check(r.mr[0] == 0, "ext_tn_arm_ok");
    let o = syscall_raw(SYS_WAIT, nf, 0, [0; 4], 0, 0);
    let t1 = arch_now_ns();
    check(o.cap == 0xBEEF, "ext_tn_badge_is_cap_badge");
    check(t1.wrapping_sub(t0) >= 10_000_000, "ext_tn_waited_at_least_10ms");
    check(t1.wrapping_sub(t0) < 2_000_000_000, "ext_tn_not_too_late");
    // A cap with badge 0 delivers badge 0 (no hard-coded badge 1).
    let r = syscall_raw(SYS_EXT_NTFN_TIMEOUT, nf_zero, 0, [10_000, 0, 0, 0], 0, 0);
    check(r.mr[0] == 0, "ext_tn_arm_zero_badge_ok");
    let o = syscall_raw(SYS_WAIT, nf, 0, [0; 4], 0, 0);
    check(o.cap == 0, "ext_tn_zero_badge_delivered");
    // Cancel semantics: arm then cancel with 0; a non-blocking wait sees no signal.
    let r = syscall_raw(SYS_EXT_NTFN_TIMEOUT, nf_b, 0, [50_000, 0, 0, 0], 0, 0);
    check(r.mr[0] == 0, "ext_tn_arm2_ok");
    let r = syscall_raw(SYS_EXT_NTFN_TIMEOUT, nf_b, 0, [0, 0, 0, 0], 0, 0);
    check(r.mr[0] == 0, "ext_tn_cancel_ok");
    let o = syscall_raw(SYS_NB_WAIT, nf, 0, [0; 4], 0, 0);
    check(o.cap == 0, "ext_tn_cancelled_no_signal");
    // Out-of-range read of the timer state: per-Notification, no global table,
    // so re-arming the same notification several times never exhausts a pool.
    let mut i = 0;
    while i < 40 {
        let r = syscall_raw(SYS_EXT_NTFN_TIMEOUT, nf_b, 0, [1_000_000, 0, 0, 0], 0, 0);
        if r.mr[0] != 0 { break; }
        i += 1;
    }
    check(i == 40, "ext_tn_rearm_no_exhaustion");
    let _ = syscall_raw(SYS_EXT_NTFN_TIMEOUT, nf_b, 0, [0, 0, 0, 0], 0, 0);
}

// ---------------------------------------------------------------------------
// P0-2: high-priority sender behaves like the generic path (fastpath_send
// path or slow path, either way the message must arrive); Yield fastpath
// is exercised by every sys_yield() in this suite.
// ---------------------------------------------------------------------------

static mut EXT_SP_EP: u64 = 0;
static mut EXT_SP_GOT: u64 = 0;
static mut EXT_SP_SENDER_DONE: u64 = 0;

static mut EXT_SP_REPLY: u64 = 0;
static mut EXT_SP_ACK_EP: u64 = 0;

#[no_mangle]
pub extern "C" fn ext_send_target(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const EXT_SP_EP);
        let ack = core::ptr::read_volatile(&raw const EXT_SP_ACK_EP);
        // Blocking Recv with a Reply object in the reply register: a plain
        // Send (fastpath_send or slow send_ipc) must discard that pending
        // reply object when it wakes us, so the reply object is free for the
        // next Recv and the badge/message are delivered.
        let rep = core::ptr::read_volatile(&raw const EXT_SP_REPLY);
        let o = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        core::ptr::write_volatile(&raw mut EXT_SP_GOT, o.mr[0]);
        let _ = send_msg(ack, 0, &[1], &[]);
        // Second blocking Recv with the same reply object: succeeds only if
        // the first wake discarded the pending reply (otherwise the reply
        // object would still be linked to this TCB and cancelIPC would fire).
        let o2 = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        core::ptr::write_volatile(&raw mut EXT_SP_GOT2, o2.mr[0]);
        let _ = send_msg(ack, 0, &[2], &[]);
        loop { sys_yield(); }
    }
}
static mut EXT_SP_GOT2: u64 = 0;

unsafe fn fastpath_send_recv() {
    let ep = make_endpoint();
    check(!is_err(ep), "ext_asp_ep_create");
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[2110, ROOT_DEPTH, ep, ROOT_DEPTH, R_SEND | R_RECV, 0], &[SELF_CNODE]);
    check(r == 0, "ext_asp_mint");
    mark_slot(2110);
    EXT_SP_EP = 2110;
    EXT_SP_GOT = 0;
    // Low-priority receiver blocked in Wait.
    let recv = new_thread(ext_send_target as *const () as usize as u64);
    check(!is_err(recv), "ext_asp_recv_create");
    let r = invoke_caps(recv, INV_TCBSETPRIORITY, &[100], &[SELF_TCB]);
    check(r == 0, "ext_asp_recv_prio");
    // Give it a reply object at slot 2111 so its blocking Recv (SYS_WAIT has
    // no reply phase, so pass the reply via SYS_RECV instead) — use a plain
    // Send path where the receiver waited with SYS_WAIT (no reply object) to
    // exercise fastpath_send's pending_reply_obj clear, then a second round
    // where the receiver waited with SYS_RECV + a reply object cap.
    let robj = retype(boot_untyped(), OT_REPLY, 5, 1);
    check(!is_err(robj), "ext_asp_reply_create");
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[2111, ROOT_DEPTH, robj, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
    check(r == 0, "ext_asp_mint_reply");
    mark_slot(2111);
    EXT_SP_REPLY = 2111;
    EXT_SP_GOT = 0;
    EXT_SP_GOT2 = 0;
    let ack = make_endpoint();
    check(!is_err(ack), "ext_asp_ack_create");
    let r = invoke_caps(SELF_CNODE, INV_CNODEMINT,
        &[2112, ROOT_DEPTH, ack, ROOT_DEPTH, R_SEND | R_RECV, 0], &[SELF_CNODE]);
    check(r == 0, "ext_asp_mint_ack");
    mark_slot(2112);
    EXT_SP_ACK_EP = 2112;
    check(thread_resume(recv) == 0, "ext_asp_resume_recv");
    sys_yield();
    // Root task (prio 255) sends: sender strictly outranks the receiver.
    let _ = send_msg(2110, 0, &[0xABCD_1234], &[]);
    // Block on the ack endpoint so the lower-priority receiver gets to run.
    let _ = recv_msg(2112);
    check(core::ptr::read_volatile(&raw const EXT_SP_GOT) == 0xABCD_1234, "ext_asp_send_delivered");
    // The receiver loops back into a second blocking Recv with the same reply
    // object; send a second message to prove the reply object was discarded.
    let _ = send_msg(2110, 0, &[0x5678_9ABC], &[]);
    let _ = recv_msg(2112);
    check(core::ptr::read_volatile(&raw const EXT_SP_GOT2) == 0x5678_9ABC, "ext_asp_second_recv_after_reply_discard");
    let _ = thread_suspend(recv);
    let _ = cap_delete(recv);
    let _ = core::ptr::read_volatile(&raw const EXT_SP_SENDER_DONE);
}
