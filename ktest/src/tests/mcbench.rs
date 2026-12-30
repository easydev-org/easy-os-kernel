//! Multi-core IPC microbenchmark (easyos side of `bench/run_bench.sh`).
//!
//! Same metric as seL4's patched SMP benchmark (`bench/sel4smp`):
//! N independent same-core Call+ReplyRecv pairs, pair k pinned to AP core k+1
//! (core 0 / BSP is the monitor). Per-pair cycles/op = TSC cycles elapsed for
//! N_ITERS calls divided by N_ITERS (one Call+ReplyRecv round-trip per op).
//!
//! Compiled as a standalone root task with `--cfg mcbench` (see
//! `bench/run_bench.sh`); not part of the regular ktest run.

use crate::*;

const N_ITERS: u64 = 20_000;
const MAX_PAIRS: usize = 3;
/// Spin budget for the monitor before declaring a core unavailable.
const MON_TIMEOUT: u64 = 30_000_000_000;

static mut MCB_EP: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut MCB_REPLY: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut MCB_DONE: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut MCB_CYCLES: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut MCB_GO: u64 = 0;
static mut MCB_READY: [u64; MAX_PAIRS] = [0; MAX_PAIRS];
static mut MCB_NOP_CYCLES: u64 = 0;
/// Completion endpoint used in UP mode (BI_NUM_NODES == 1): the client sends
/// here after its final call so the monitor can block instead of spinning on
/// the same single core.
static mut MCB_DONE_EP: u64 = 0;
/// 1 when the kernel is a UP build (BI_NUM_NODES == 1). Stored in a static so
/// a client thread running in a different VSpace (no BootInfo page mapped)
/// can read it from the shared image page.
static mut MCB_UP_MODE: u64 = 0;

// ---- sel4bench-caliber one-way IPC halves --------------------------------
// Exact same pairing as sel4bench apps/ipc/src/main.c + libsel4benchsupport:
//   seL4_Call      = server timed ReplyRecv end   - client timed Call start
//   seL4_ReplyRecv = client timed Call end        - server timed ReplyRecv start
// i.e. the Call send-half and the ReplyRecv reply-half; their sum is one full
// Call+ReplyRecv round trip. 16 warmup + 16 timed samples, overhead measured
// with the no-op wrapper and subtracted (sel4bench process_result).
const SAMPLE_N: usize = 16;
static mut MCB_S_READY: u64 = 0;
static mut MCB_S_GO: u64 = 0;
static mut MCB_S_DONE: [u64; 2] = [0; 2];
static mut MCB_S_C_START: [u64; SAMPLE_N] = [0; SAMPLE_N];
static mut MCB_S_C_END: [u64; SAMPLE_N] = [0; SAMPLE_N];
static mut MCB_S_R_START: [u64; SAMPLE_N] = [0; SAMPLE_N];
static mut MCB_S_R_END: [u64; SAMPLE_N] = [0; SAMPLE_N];
static mut MCB_S_NOP_SUM: u64 = 0;
// Notification signal benchmark (seL4 `SIGNAL_FASTPATH` fastpath_signal):
// the client signals a notification with no waiter (Idle -> Active) and then
// keeps signalling it while Active (badge OR path). Cycle count per Send
// syscall, measured in a single thread so no scheduling is involved.
static mut MCB_NTFN: u64 = 0;
static mut MCB_NTFN_DONE: u64 = 0;
static mut MCB_NTFN_SUM: u64 = 0;
static mut MCB_NTFN_N: u64 = 0;
// Scheduler benchmark (sel4bench scheduler module counterpart): thread yield
// and signal-to-high-priority-thread on the single core.
static mut MCB_SCHED_EP: u64 = 0;
static mut MCB_SCHED_HB: u64 = 0;
static mut MCB_SCHED_DEP: u64 = 0;
static mut MCB_SCHED_N: u64 = 0;
static mut MCB_SCHED_DONE: u64 = 0;
static mut MCB_SCHED_ROUND: u64 = 0;
static mut MCB_SCHED_YIELD_SUM: u64 = 0;
static mut MCB_SCHED_SIG_SUM: u64 = 0;
static mut MCB_SCHED_SIG2_SUM: u64 = 0;
static mut MCB_SCHED_HI_MID: u64 = 0;
static mut MCB_SCHED_HI_END: u64 = 0;
// Fault benchmark (sel4bench fault module counterpart): faulter thread does
// SYS_CALL on a null cap (CapFault) in a loop; a handler thread receives the
// fault IPC and replies.
static mut MCB_FAULT_EP: u64 = 0;
static mut MCB_FAULT_DEP: u64 = 0;
static mut MCB_FAULT_REP: u64 = 0;
static mut MCB_FAULT_N: u64 = 0;
static mut MCB_FAULT_READY: u64 = 0;
static mut MCB_FAULT_DONE: u64 = 0;
static mut MCB_FAULT_SUM: u64 = 0;
static mut MCB_FAULT_HS: u64 = 0;
static mut MCB_FAULT_HE: u64 = 0;
static mut MCB_FAULT_HS_SUM: u64 = 0;
static mut MCB_FAULT_HE_SUM: u64 = 0;
static mut MCB_SCHED_LOW_EP: u64 = 0;
static mut MCB_SCHED_DONE_EP: u64 = 0;
static mut MCB_SCHED_LOW_RDY: u64 = 0;
static mut MCB_SCHED_LOW_ACK: u64 = 0;
static mut MCB_SCHED_LO_END: u64 = 0;
static mut MCB_SCHED_SIGLOW_SUM: u64 = 0;
static mut MCB_SCHED_NLOW: u64 = 0;

#[inline]
unsafe fn ts_before() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32; let hi: u32;
        core::arch::asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nostack));
        ((hi as u64) << 32) | lo as u64
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        arch_counter()
    }
}
#[inline]
unsafe fn ts_after() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let lo: u32; let hi: u32; let aux: u32;
        core::arch::asm!("rdtscp", out("eax") lo, out("edx") hi, out("ecx") aux, options(nostack));
        let _ = aux;
        core::arch::asm!("lfence", options(nostack));
        ((hi as u64) << 32) | lo as u64
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        arch_counter()
    }
}

#[no_mangle]
pub extern "C" fn mcbench_single_srv(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const MCB_EP[0]);
        let rep = core::ptr::read_volatile(&raw const MCB_REPLY[0]);
        core::ptr::write_volatile(&raw mut MCB_S_READY, 1);
        // Initial Recv pairs with the client's initial Call.
        let _ = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        for _ in 0..SAMPLE_N {
            let _ = syscall_raw(SYS_REPLY_RECV, ep, mi_new(0, 0, 0, 0), [0; 4], rep, 0);
        }
        for k in 0..SAMPLE_N {
            let t0 = ts_before();
            let _ = syscall_raw(SYS_REPLY_RECV, ep, mi_new(0, 0, 0, 0), [0; 4], rep, 0);
            let t1 = ts_after();
            core::ptr::write_volatile(&raw mut MCB_S_R_START[k], t0);
            core::ptr::write_volatile(&raw mut MCB_S_R_END[k], t1);
        }
        core::ptr::write_volatile(&raw mut MCB_S_DONE[1], 1);
        loop {
            let _ = syscall_raw(SYS_REPLY_RECV, ep, mi_new(0, 0, 0, 0), [0; 4], rep, 0);
        }
    }
}

/// Notification signalling client: Send on a notification cap MCB_NTFN_N
/// times (first Send takes Idle -> Active; the rest take the Active badge-OR
/// path), timing each Send with the cycle counter.
/// Scheduler benchmark low-priority thread: measures N yields to a same-prio
/// peer (none here on UP: yield returns immediately), then N signal->wait
/// round trips to the high-priority thread.
#[no_mangle]
pub extern "C" fn mcbench_sched_lo(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const MCB_SCHED_EP);
        let hb = core::ptr::read_volatile(&raw const MCB_SCHED_HB);
        let n = core::ptr::read_volatile(&raw const MCB_SCHED_N);
        // 1) seL4_Yield round trip with a second same-priority runnable thread
        //    is not available on a 1-vCPU UP kernel; time the syscall itself.
        let mut ysum = 0u64;
        for i in 0..n {
            let t0 = ts_before();
            let _ = syscall_raw(SYS_YIELD, 0, 0, [0; 4], 0, 0);
            let t1 = ts_after();
            if i >= 16 { ysum = ysum.wrapping_add(t1.wrapping_sub(t0)); }
        }
        core::ptr::write_volatile(&raw mut MCB_SCHED_YIELD_SUM, ysum);
        // 2) signal high-prio thread (prio 200): it wakes, records a timestamp
        //    and signals back on hb.
        let mut ssum = 0u64;
        let mut ssum2 = 0u64;
        for i in 0..n {
            let t0 = ts_before();
            let _ = syscall_raw(SYS_SEND, ep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let _ = syscall_raw(SYS_WAIT, hb, 0, [0; 4], 0, 0);
            let t1 = ts_after();
            let hi_delta = core::ptr::read_volatile(&raw const MCB_SCHED_HI_MID);
            if i >= 16 {
                ssum = ssum.wrapping_add(t1.wrapping_sub(t0));
                ssum2 = ssum2.wrapping_add(hi_delta);
            }
        }
        core::ptr::write_volatile(&raw mut MCB_SCHED_SIG_SUM, ssum);
        core::ptr::write_volatile(&raw mut MCB_SCHED_SIG2_SUM, ssum2);
        // 3) signal to a low-prio thread: sel4bench "signal to low prio
        //    thread" = high-prio Notification signal followed by a Wait on a
        //    low-prio Notification; the low thread wakes, stamps the cycle
        //    counter and acknowledges. (Notification Send -> fastpath_signal.)
        let rdy = core::ptr::read_volatile(&raw const MCB_SCHED_LOW_RDY);
        let _ = syscall_raw(SYS_SEND, rdy, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        let low_ep = core::ptr::read_volatile(&raw const MCB_SCHED_LOW_EP);
        let low_ack = core::ptr::read_volatile(&raw const MCB_SCHED_LOW_ACK);
        let nlow = core::ptr::read_volatile(&raw const MCB_SCHED_NLOW);
        for _ in 0..nlow {
            let _ = syscall_raw(SYS_WAIT, low_ep, 0, [0; 4], 0, 0);
            core::ptr::write_volatile(&raw mut MCB_SCHED_LO_END, ts_after());
            let _ = syscall_raw(SYS_SEND, low_ack, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        }
        core::ptr::write_volatile(&raw mut MCB_SCHED_DONE, 1);
        let dep = core::ptr::read_volatile(&raw const MCB_SCHED_DONE_EP);
        let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

#[no_mangle]
pub extern "C" fn mcbench_sched_hi(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const MCB_SCHED_EP);
        let hb = core::ptr::read_volatile(&raw const MCB_SCHED_HB);
        let n = core::ptr::read_volatile(&raw const MCB_SCHED_N);
        for _ in 0..n {
            let _ = syscall_raw(SYS_WAIT, ep, 0, [0; 4], 0, 0);
            let t0 = ts_before();
            let _ = syscall_raw(SYS_SEND, hb, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let t1 = ts_after();
            // Store the duration delta (the low thread may run the moment our
            // Send wakes it, so separate mid/end words would race).
            core::ptr::write_volatile(&raw mut MCB_SCHED_HI_MID, t1.wrapping_sub(t0));
        }
        // 3) signal the low-prio thread (blocked in Wait): wait for the
        //    low thread's ready message, then time the Send syscall only.
        {
                let rdy = core::ptr::read_volatile(&raw const MCB_SCHED_LOW_RDY);
            let _ = syscall_raw(SYS_WAIT, rdy, 0, [0; 4], 0, 0);
            }
        let low_ep = core::ptr::read_volatile(&raw const MCB_SCHED_LOW_EP);
        let low_ack = core::ptr::read_volatile(&raw const MCB_SCHED_LOW_ACK);
        let nlow = core::ptr::read_volatile(&raw const MCB_SCHED_NLOW);
        let mut sl = 0u64;
        for i in 0..nlow {
            let _ = syscall_raw(SYS_SEND, low_ep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let t0 = ts_before();
            let _ = syscall_raw(SYS_WAIT, low_ack, 0, [0; 4], 0, 0);
            let lo_end = core::ptr::read_volatile(&raw const MCB_SCHED_LO_END);
            if i >= 16 { sl = sl.wrapping_add(lo_end.wrapping_sub(t0)); }
        }
        core::ptr::write_volatile(&raw mut MCB_SCHED_SIGLOW_SUM, sl);
        // Park (blocking) at high priority so the low thread can finish and
        // signal the monitor.
        let _ = syscall_raw(SYS_WAIT, ep, 0, [0; 4], 0, 0);
        core::ptr::write_volatile(&raw mut MCB_SCHED_DONE, 1);
        loop { core::hint::spin_loop(); }
    }
}

/// Fault handler thread: receive the faulter's CapFault IPC and reply.
#[no_mangle]
pub extern "C" fn mcbench_fault_handler(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const MCB_FAULT_EP);
        let rep = core::ptr::read_volatile(&raw const MCB_FAULT_REP);
        let n = core::ptr::read_volatile(&raw const MCB_FAULT_N);
        core::ptr::write_volatile(&raw mut MCB_FAULT_READY, 1);
        for _ in 0..n {
            let _ = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
            let t0 = ts_before();
            let _ = syscall_raw(SYS_SEND, rep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let t1 = ts_after();
            let hs = core::ptr::read_volatile(&raw const MCB_FAULT_HS);
            core::ptr::write_volatile(&raw mut MCB_FAULT_HE, t1);
            if hs != 0 {
                core::ptr::write_volatile(&raw mut MCB_FAULT_HS_SUM,
                    core::ptr::read_volatile(&raw const MCB_FAULT_HS_SUM).wrapping_add(0));
            }
        }
        let hs = core::ptr::read_volatile(&raw const MCB_FAULT_HS);
        let he = core::ptr::read_volatile(&raw const MCB_FAULT_HE);
        core::ptr::write_volatile(&raw mut MCB_FAULT_HE_SUM, he);
        core::ptr::write_volatile(&raw mut MCB_FAULT_DONE, 1);
        loop { core::hint::spin_loop(); }
    }
}

/// Faulter thread: loop SYS_CALL on a null slot (CapFault -> fault IPC to the
/// handler, which replies and resumes us here).
#[no_mangle]
pub extern "C" fn mcbench_faulter(_arg: u64) -> ! {
    unsafe {
        let n = core::ptr::read_volatile(&raw const MCB_FAULT_N);
        // wait for the handler to block in Recv
        while core::ptr::read_volatile(&raw const MCB_FAULT_READY) == 0 {
            core::hint::spin_loop();
        }
        let mut sum = 0u64;
        for i in 0..n {
            let t0 = ts_before();
            // A CPtr past the root CNode radix fails capability lookup with a
            // CapFault (seL4 lookupSlot -> missing capability), which is sent to
            // the thread's fault handler.
            let _ = syscall_raw(SYS_CALL, 1u64 << 20, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let t1 = ts_after();
            // The final iteration is excluded (the monitor's wake-up on the
            // fault-complete send lands there and can take a scheduling tick).
            if i >= 16 && i + 1 < n { sum = sum.wrapping_add(t1.wrapping_sub(t0)); }
        }
        core::ptr::write_volatile(&raw mut MCB_FAULT_SUM, sum);
        core::ptr::write_volatile(&raw mut MCB_FAULT_DONE, 1);
        let dep = core::ptr::read_volatile(&raw const MCB_FAULT_DEP);
        let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

#[no_mangle]
pub extern "C" fn mcbench_ntfn_send(_arg: u64) -> ! {
    unsafe {
        let nf = core::ptr::read_volatile(&raw const MCB_NTFN);
        let n = core::ptr::read_volatile(&raw const MCB_NTFN_N);
        let mut sum = 0u64;
        for i in 0..n {
            let t0 = ts_before();
            let _ = syscall_raw(SYS_SEND, nf, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let t1 = ts_after();
            if i >= 16 { sum = sum.wrapping_add(t1.wrapping_sub(t0)); }
        }
        core::ptr::write_volatile(&raw mut MCB_NTFN_SUM, sum);
        core::ptr::write_volatile(&raw mut MCB_NTFN_DONE, 1);
        loop { core::hint::spin_loop(); }
    }
}

#[no_mangle]
pub extern "C" fn mcbench_single_cli(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const MCB_EP[0]);
        while core::ptr::read_volatile(&raw const MCB_S_GO) == 0 { core::hint::spin_loop(); }
        let mut nsum = 0u64;
        for _ in 0..SAMPLE_N {
            let t0 = ts_before();
            let _ = mcb_nop_call(ep);
            let t1 = ts_after();
            nsum = nsum.wrapping_add(t1.wrapping_sub(t0));
        }
        core::ptr::write_volatile(&raw mut MCB_S_NOP_SUM, nsum);
        // Initial Call pairs with the server's initial Recv.
        mcb_call(ep);
        for _ in 0..SAMPLE_N { mcb_call(ep); }
        for k in 0..SAMPLE_N {
            let t0 = ts_before();
            mcb_call(ep);
            let t1 = ts_after();
            core::ptr::write_volatile(&raw mut MCB_S_C_START[k], t0);
            core::ptr::write_volatile(&raw mut MCB_S_C_END[k], t1);
        }
        core::ptr::write_volatile(&raw mut MCB_S_DONE[0], 1);
        // One more Call lets the server's final timed ReplyRecv return, and
        // the server's next ReplyRecv replies to it.
        mcb_call(ep);
        // UP (single core): wake the monitor, which is blocked in Wait on
        // MCB_DONE_EP instead of competing with the pair via sys_yield.
        if core::ptr::read_volatile(&raw const MCB_UP_MODE) != 0 {
            let dep = core::ptr::read_volatile(&raw const MCB_DONE_EP);
            let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        }
        loop { core::hint::spin_loop(); }
    }
}

/// Print `v` in decimal.
unsafe fn put_dec(mut v: u64) {
    let mut buf = [0u8; 20];
    let mut n = 0usize;
    if v == 0 { buf[0] = b'0'; n = 1; }
    while v > 0 { buf[n] = b'0' + (v % 10) as u8; n += 1; v /= 10; }
    while n > 0 { n -= 1; put_str(core::str::from_utf8_unchecked(&buf[n..n + 1])); }
}

#[inline]
unsafe fn mcb_call(ep: u64) {
    let _ = syscall_raw(SYS_CALL, ep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
}

/// Same wrapper as `mcb_call` (same registers/clobbers) with the `syscall`
/// instruction replaced by a 2-byte no-op (sel4bench `DO_NOP_CALL`), used to
/// measure and subtract the userspace wrapper overhead from the IPC result.
#[inline]
unsafe fn mcb_nop_call(ep: u64) -> u64 {
    let mut out_cap = ep;
    let mut out_info = mi_new(0, 0, 0, 0);
    let mut m0 = 0u64; let mut m1 = 0u64; let mut m2 = 0u64; let mut m3 = 0u64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "xchg ax, ax",
        inlateout("rdi") out_cap,
        inlateout("rsi") out_info,
        in("rdx") SYS_CALL,
        inlateout("r10") m0,
        inlateout("r8") m1,
        inlateout("r9") m2,
        inlateout("r15") m3,
        in("r12") 0u64,
        in("r13") 0u64,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "nop",
        inlateout("x0") out_cap,
        inlateout("x1") out_info,
        inlateout("x2") m0,
        inlateout("x3") m1,
        inlateout("x4") m2,
        inlateout("x5") m3,
        in("x6") 0u64,
        in("x7") SYS_CALL,
        in("x8") 0u64,
        options(nostack),
    );
    let _ = (m0, m1, m2, m3);
    out_info
}

unsafe fn mcb_server(idx: usize) -> ! {
    let ep = core::ptr::read_volatile(&raw const MCB_EP[idx]);
    let rep = core::ptr::read_volatile(&raw const MCB_REPLY[idx]);
    // Signal that this server has started, then block in Wait for the first
    // Call; the reply object is only linked to a caller by that Call.
    core::ptr::write_volatile(&raw mut MCB_READY[idx], 1);
    let _ = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
    loop {
        let _ = syscall_raw(SYS_REPLY_RECV, ep, mi_new(0, 0, 0, 0), [0; 4], rep, 0);
    }
}

unsafe fn mcb_client(idx: usize) -> ! {
    let ep = core::ptr::read_volatile(&raw const MCB_EP[idx]);
    // Start barrier: wait until the monitor flips MCB_GO, then ping.
    while core::ptr::read_volatile(&raw const MCB_GO) == 0 {
        core::hint::spin_loop();
    }
    // sel4bench-style overhead: same wrapper with the syscall replaced by a
    // 2-byte no-op (only reported once, by pair 0).
    if idx == 0 {
        let n0 = arch_counter();
        for _ in 0..N_ITERS { let _ = mcb_nop_call(ep); }
        let n1 = arch_counter();
        core::ptr::write_volatile(&raw mut MCB_NOP_CYCLES, (n1 - n0) / N_ITERS);
    }
    let t0 = arch_counter();
    for _ in 0..N_ITERS {
        mcb_call(ep);
    }
    let t1 = arch_counter();
    core::ptr::write_volatile(&raw mut MCB_CYCLES[idx], (t1 - t0) / N_ITERS);
    core::ptr::write_volatile(&raw mut MCB_DONE[idx], 1);
    // Finished clients must not issue syscalls: a sys_yield loop would
    // compete with the server on the same core while other pairs measure.
    loop { core::hint::spin_loop(); }
}

macro_rules! mcb_threads {
    ($srv:ident, $cli:ident, $i:expr) => {
        #[no_mangle]
        pub extern "C" fn $srv(_arg: u64) -> ! { unsafe { mcb_server($i) } }
        #[no_mangle]
        pub extern "C" fn $cli(_arg: u64) -> ! { unsafe { mcb_client($i) } }
    };
}
mcb_threads!(mcbench_srv0, mcbench_cli0, 0);
mcb_threads!(mcbench_srv1, mcbench_cli1, 1);
mcb_threads!(mcbench_srv2, mcbench_cli2, 2);

/// Create a thread (TCB+SC+IPC buffer), bind it to a round-robin SC on `core`.
/// `slot` selects the stack and IPC-buffer VA (0..7, one per live thread).
/// Uses the caller's VSpace (same-vspace pairs, as before).
unsafe fn make_pinned_thread(entry: u64, core: u64, slot: usize) -> u64 {
    make_pinned_thread_in(entry, core, slot, SELF_VSPACE, None)
}

/// Same as `make_pinned_thread`, but the thread runs in `vspace` (a root cap
/// from `make_vspace()`). The IPC buffer Frame is mapped into that VSpace at
/// `buf_va`; `ipb` is the Frame cap (needed so the TCB's embedded tcbBuffer
/// slot can hold it). For the same-vspace case pass `SELF_VSPACE` and `None`.
unsafe fn make_pinned_thread_in(entry: u64, core: u64, slot: usize,
                                vspace: u64, ipb_in: Option<u64>) -> u64 {
    let ut = boot_untyped();
    let tcb = retype(ut, OT_TCB, 0, 1);
    if is_err(tcb) { return tcb; }
    let sc = retype(ut, OT_SCHED_CONTEXT, 7, 1);
    if is_err(sc) { return sc; }
    let ipb = match ipb_in { Some(f) => f, None => make_frame() };
    if is_err(ipb) { return ipb; }
    let buf_va = IPC_BUF_VA + ((slot as u64) + 1) * 0x1000;
    let r = map_frame(vspace, ipb, buf_va, R_READWRITE, 0);
    if is_err(r) { return r; }
    let r = invoke_caps(tcb, INV_TCBCONFIGURE,
        &[0, 0, buf_va], &[SELF_CNODE, vspace, ipb]);
    if is_err(r) { return r; }
    let r = invoke_caps(tcb, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, sc, 0]);
    if is_err(r) { return r; }
    // SchedControl cap per core: BI_SCHEDCONTROL + core. Round-robin
    // (budget == period) so the pair stays runnable without periodic refills.
    let sc_ctrl = bi(BI_SCHEDCONTROL) + core;
    let r = invoke_caps(sc_ctrl, INV_SCHEDCONTROLCONFIGUREFLAGS,
        &[100_000, 100_000, 0, 0, 0], &[sc]);
    if is_err(r) { return r; }
    let base = (&raw mut THREAD_STACKS) as u64 + (slot as u64) * 8192;
    let top = (base + 8192 - 16) & !15u64;
    write_thread_entry(tcb, entry, top);
    tcb
}

/// Calibrate the arch counter frequency against the 100 Hz clock page.
unsafe fn calibrate_hz() -> u64 {
    #[cfg(not(target_arch = "x86_64"))]
    {
        // TCG guests may not deliver the 100 Hz clock tick reliably before
        // interrupts are enabled for the root task; the misc/opbench rows use
        // the arch counter directly and do not need this calibration.
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
    let clock = arch::CLOCK_VA as *const u64;
    let ticks = |p: *const u64| core::ptr::read_volatile(p.add(1));
    let hz = core::ptr::read_volatile(clock.add(2));
    let hz = if hz != 0 { hz } else { 100 };
    let t0 = ticks(clock);
    let c0 = arch_counter();
    let mut t1 = t0;
    while t1.wrapping_sub(t0) < hz / 10 { // ~100 ms
        t1 = ticks(clock);
        core::hint::spin_loop();
    }
    let c1 = arch_counter();
    let dt = t1.wrapping_sub(t0);
    if dt == 0 { return 0; }
    (c1.wrapping_sub(c0)).saturating_mul(hz) / dt
    }
}

pub(crate) unsafe fn run() {
    put_str("MCBENCH_BEGIN\n");
    MCB_UP_MODE = if bi(BI_NUM_NODES) == 1 { 1 } else { 0 };
    let hz = calibrate_hz();
    put_str("MCBENCH cpus="); put_dec(bi(BI_NUM_NODES));
    put_str(" ctr_hz="); put_dec(hz);
    put_str("\n");

    // Single-core sel4bench-caliber measurement runs on the only core in a UP
    // kernel (BI_NUM_NODES == 1), else on AP core 1 (BSP is the monitor).
    let single_core: u64 = if bi(BI_NUM_NODES) > 1 { 1 } else { 0 };
    let srv_entries = [mcbench_srv0 as *const () as usize as u64,
                       mcbench_srv1 as *const () as usize as u64,
                       mcbench_srv2 as *const () as usize as u64];
    let cli_entries = [mcbench_cli0 as *const () as usize as u64,
                       mcbench_cli1 as *const () as usize as u64,
                       mcbench_cli2 as *const () as usize as u64];

    // The multi-pair / sel4bench-caliber IPC sections are calibrated for the
    // x86_64 root-task topology (pinned AP cores, x86 rdtsc samples). On the
    // TCG aarch64/riscv64 targets run only the architecture-neutral opbench
    // (`MCBENCH misc`) rows, which is what the opbench comparison uses.
    // On the TCG aarch64/riscv64 targets an UP build (`--cfg easyos_up`, the
    // same single-core configuration used for the x86_64 sel4bench-caliber
    // rows) runs the full IPC/sched/fault set too; the default SMP build runs
    // only the architecture-neutral opbench rows (the multi-pair section needs
    // AP cores pinned by the x86_64 root-task topology).
    #[cfg(all(not(target_arch = "x86_64"), not(easyos_up)))]
    {
        mcbench_misc();
        put_str("MCBENCH_END\n");
        return;
    }
    #[cfg(any(target_arch = "x86_64", easyos_up))]
    for np in 1..=MAX_PAIRS {
        // Multi-pair measurement needs cores 1..np; a UP build has only core 0.
        if bi(BI_NUM_NODES) <= 1 { break; }
        let mut ok = true;
        for i in 0..np {
            let ep = make_endpoint();
            let rep = retype(boot_untyped(), OT_REPLY, 5, 1);
            if is_err(ep) || is_err(rep) { ok = false; break; }
            MCB_EP[i] = ep;
            MCB_REPLY[i] = rep;
            MCB_DONE[i] = 0;
            MCB_READY[i] = 0;
            MCB_CYCLES[i] = 0;
        }
        if !ok { put_str("MCBENCH createfail\n"); break; }
        MCB_GO = 0;
        let mut tcbs = [0u64; 6];
        // Start servers first so they block in Wait, then clients (which spin
        // on MCB_GO without syscalls until the monitor releases them).
        for i in 0..np {
            let s = make_pinned_thread(srv_entries[i], (i as u64) + 1, 2 * i);
            if is_err(s) { ok = false; break; }
            // Match sel4bench's IPC benchmark params: client FPU enabled,
            // server fpuDisabled (so the server never takes FPU ownership).
            let r = invoke_caps(s, INV_TCBSETFLAGS, &[0, TCB_FLAG_FPU_DISABLED], &[]);
            if r != 0 { ok = false; break; }
            tcbs[2 * i] = s;
            let c = make_pinned_thread(cli_entries[i], (i as u64) + 1, 2 * i + 1);
            if is_err(c) { ok = false; break; }
            tcbs[2 * i + 1] = c;
        }
        if !ok { put_str("MCBENCH threadfail\n"); break; }
        for i in 0..2 * np {
            let r = thread_resume(tcbs[i]);
            if r != 0 { put_str("MCBENCH resumefail\n"); ok = false; }
        }
        if !ok { break; }
        // Wait until all servers have started, then release the clients.
        let t0 = arch_counter();
        let mut ready = false;
        while arch_counter().wrapping_sub(t0) < MON_TIMEOUT {
            let mut all = true;
            for i in 0..np {
                if core::ptr::read_volatile(&raw const MCB_READY[i]) == 0 { all = false; }
            }
            if all { ready = true; break; }
            sys_yield();
            core::hint::spin_loop();
        }
        if !ready { put_str("MCBENCH notready\n"); break; }
        // seL4 MCS IPC benchmark: the server is passive (no SC) so the client's
        // Call donates its SC to it; unbind each server's SC after it blocked
        // in Wait (sel4bench support.c: api_sc_unbind_object after ready).
        for i in 0..np {
            let s = tcbs[2 * i];
            let r = invoke_caps(s, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, CAP_NULL, 0]);
            if r != 0 { put_str("MCBENCH passivize\n"); ok = false; break; }
        }
        if !ok { break; }
        MCB_GO = 1;
        let t0 = arch_counter();
        let mut done = false;
        while arch_counter().wrapping_sub(t0) < MON_TIMEOUT {
            let mut all = true;
            for i in 0..np {
                if core::ptr::read_volatile(&raw const MCB_DONE[i]) == 0 { all = false; }
            }
            if all { done = true; break; }
            sys_yield();
            core::hint::spin_loop();
        }
        if !done {
            // Host contention can leave one core's client still spinning when
            // the monitor's budget expires; report whatever completed and move
            // on rather than aborting the whole run.
            let mut any = false;
            for i in 0..np {
                if core::ptr::read_volatile(&raw const MCB_DONE[i]) != 0 { any = true; }
            }
            put_str("MCBENCH notdone\n");
            if !any { break; }
        }
        for i in 0..np {
            if core::ptr::read_volatile(&raw const MCB_DONE[i]) == 0 { continue; }
            let cyc = core::ptr::read_volatile(&raw const MCB_CYCLES[i]);
            let nop = core::ptr::read_volatile(&raw const MCB_NOP_CYCLES);
            let adj = cyc.saturating_sub(nop);
            let ns = if hz != 0 { cyc.saturating_mul(1_000_000_000) / hz } else { 0 };
            let ns_adj = if hz != 0 { adj.saturating_mul(1_000_000_000) / hz } else { 0 };
            put_str("MCBENCH pairs="); put_dec(np as u64);
            put_str(" core="); put_dec((i + 1) as u64);
            put_str(" cycles/op="); put_dec(cyc);
            put_str(" adj_cycles/op="); put_dec(adj);
            put_str(" ns/op="); put_dec(ns);
            put_str(" adj_ns/op="); put_dec(ns_adj);
            put_str(" nop="); put_dec(nop);
            put_str("\n");
        }
        // Suspend all pair threads so they do not compete with the next run.
        for i in 0..2 * np {
            let _ = thread_suspend(tcbs[i]);
        }
        for _ in 0..1000 { core::hint::spin_loop(); }
    }
    // ---- sel4bench-caliber one-way IPC halves -----------------------------
    {
        let ep = make_endpoint();
        let rep = retype(boot_untyped(), OT_REPLY, 5, 1);
        let dep = make_endpoint();
        if !is_err(ep) && !is_err(rep) && !is_err(dep) {
            MCB_EP[0] = ep;
            MCB_REPLY[0] = rep;
            MCB_DONE_EP = dep;
            MCB_S_READY = 0; MCB_S_GO = 0;
            MCB_S_DONE[0] = 0; MCB_S_DONE[1] = 0;
            MCB_S_NOP_SUM = 0;
            let s = make_pinned_thread(mcbench_single_srv as *const () as usize as u64, single_core, 6);
            let c = make_pinned_thread(mcbench_single_cli as *const () as usize as u64, single_core, 7);
            if !is_err(s) && !is_err(c) {
                let _ = invoke_caps(s, INV_TCBSETFLAGS, &[0, TCB_FLAG_FPU_DISABLED], &[]);
                let _ = thread_resume(s);
                let _ = thread_resume(c);
                let t0 = arch_counter();
                while core::ptr::read_volatile(&raw const MCB_S_READY) == 0
                    && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                { sys_yield(); core::hint::spin_loop(); }
                let _ = invoke_caps(s, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, CAP_NULL, 0]);
                MCB_S_GO = 1;
                if bi(BI_NUM_NODES) == 1 {
                    // Single core: block until the client's final send, so the
                    // monitor does not compete with the measured pair.
                    let _ = recv_msg(dep);
                } else {
                    let t0 = arch_counter();
                    while (core::ptr::read_volatile(&raw const MCB_S_DONE[0]) == 0
                        || core::ptr::read_volatile(&raw const MCB_S_DONE[1]) == 0)
                        && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                    { sys_yield(); core::hint::spin_loop(); }
                }
                if core::ptr::read_volatile(&raw const MCB_S_DONE[0]) != 0
                    && core::ptr::read_volatile(&raw const MCB_S_DONE[1]) != 0
                {
                    let mut call_half = 0u64;
                    let mut rr_half = 0u64;
                    let mut call_rt = 0u64;
                    let mut rr_rt = 0u64;
                    for k in 0..SAMPLE_N {
                        let cs = core::ptr::read_volatile(&raw const MCB_S_C_START[k]);
                        let ce = core::ptr::read_volatile(&raw const MCB_S_C_END[k]);
                        let rs = core::ptr::read_volatile(&raw const MCB_S_R_START[k]);
                        let re = core::ptr::read_volatile(&raw const MCB_S_R_END[k]);
                        // Same-caliber numbers as sel4bench:
                        //   seL4_Call      = client Call start..end (round trip)
                        //   seL4_ReplyRecv = server ReplyRecv start..end (round trip)
                        call_rt = call_rt.wrapping_add(ce.wrapping_sub(cs));
                        rr_rt = rr_rt.wrapping_add(re.wrapping_sub(rs));
                        // Send/reply halves for decomposition.
                        call_half = call_half.wrapping_add(re.wrapping_sub(cs));
                        if k + 1 < SAMPLE_N {
                            let rs1 = core::ptr::read_volatile(&raw const MCB_S_R_START[k + 1]);
                            rr_half = rr_half.wrapping_add(ce.wrapping_sub(rs1));
                        }
                    }
                    let n = SAMPLE_N as u64;
                    let nop = core::ptr::read_volatile(&raw const MCB_S_NOP_SUM) / n;
                    let crt = (call_rt / n).saturating_sub(nop);
                    let rrt = (rr_rt / n).saturating_sub(nop);
                    let ch = (call_half / n).saturating_sub(nop);
                    let rh = (rr_half / (n - 1)).saturating_sub(nop);
                    put_str("MCBENCH sel4bench call_rt="); put_dec(crt);
                    put_str(" rr_rt="); put_dec(rrt);
                    put_str(" call_half="); put_dec(ch);
                    put_str(" rr_half="); put_dec(rh);
                    put_str(" overhead="); put_dec(nop);
                    put_str("\n");
                } else {
                    put_str("MCBENCH sel4bench timeout\n");
                }
                let _ = thread_suspend(s);
                let _ = thread_suspend(c);
            }
        }
    }
    // ---- sel4bench-caliber cross-VSpace pair (same_vspace=False) ----------
    // seL4 sel4bench measures the same Call/ReplyRecv pair with client and
    // server in different VSpaces (two page-table roots, CR3 switch per IPC
    // with PCID). easyos: give the client its own VSpace with the same image
    // mappings (the root task's image frames are exposed in BootInfo
    // userImageFrames) plus the IPC buffer and clock pages; the server stays
    // in the monitor's VSpace. Uses the single-core path (UP kernel) so the
    // numbers are comparable to the seL4-MCS single-core rows.
    {
        let ep = make_endpoint();
        let rep = retype(boot_untyped(), OT_REPLY, 5, 1);
        let dep = make_endpoint();
        if !is_err(ep) && !is_err(rep) && !is_err(dep) {
            MCB_EP[0] = ep;
            MCB_REPLY[0] = rep;
            MCB_DONE_EP = dep;
            MCB_S_READY = 0; MCB_S_GO = 0;
            MCB_S_DONE[0] = 0; MCB_S_DONE[1] = 0;
            MCB_S_NOP_SUM = 0;
            // The client runs in its own VSpace: build one and map the image
            // frames (BootInfo userImageFrames, one Frame cap per page) at the
            // same VAs they occupy in the root task, plus the shared clock
            // page. The server stays in SELF_VSPACE.
            let vs_cli = make_vspace();
            let mut vs_ok = !is_err(vs_cli);

            if vs_ok {
                let (uif_s, uif_e) = (bi(BI_USER_IMAGE_FRAMES), bi(BI_USER_IMAGE_FRAMES + 1));
                // The image VA base is the ELF link address (0x80_0000_0000 on
                // x86_64, 0x20_0000_0000 on riscv64). Map each image frame at
                // the VA of its page; the kernel exposes the caps in order.
                #[cfg(target_arch = "x86_64")]
                let img_base: u64 = 0x80_0000_0000;
                #[cfg(target_arch = "aarch64")]
                let img_base: u64 = 0x80_0000_0000;
                #[cfg(target_arch = "riscv64")]
                let img_base: u64 = 0x20_0000_0000;
                let n = (uif_e - uif_s).min(4096);
                for p in 0..n {
                    let f = uif_s + p;
                    let r = map_frame(vs_cli, f, img_base + p * 0x1000, R_READWRITE, 0);
                    if r != 0 { vs_ok = false; break; }
                }
                // Clock page (read-only) at CLOCK_VA, like every VSpace.
                if vs_ok {
                    let clock_f = make_frame();
                    if !is_err(clock_f) {
                        let r = map_frame(vs_cli, clock_f, arch::CLOCK_VA, R_READ, 0);
                        if r != 0 { vs_ok = false; }
                    } else { vs_ok = false; }
                }
            }
            if vs_ok {
                // Server in the monitor VSpace, client in its own VSpace.
                let s = make_pinned_thread(mcbench_single_srv as *const () as usize as u64, single_core, 6);
                let ipb_c = make_frame();
                let c = if !is_err(ipb_c) {
                    make_pinned_thread_in(mcbench_single_cli as *const () as usize as u64, single_core, 7, vs_cli, Some(ipb_c))
                } else { ipb_c };
                if !is_err(s) && !is_err(c) {
                    let _ = invoke_caps(s, INV_TCBSETFLAGS, &[0, TCB_FLAG_FPU_DISABLED], &[]);
                    let _ = thread_resume(s);
                    let _ = thread_resume(c);
                    let t0 = arch_counter();
                    while core::ptr::read_volatile(&raw const MCB_S_READY) == 0
                        && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                    { sys_yield(); core::hint::spin_loop(); }
                    let _ = invoke_caps(s, INV_TCBSETSCHEDPARAMS, &[255, 255], &[SELF_TCB, CAP_NULL, 0]);
                    MCB_S_GO = 1;
                    if bi(BI_NUM_NODES) == 1 {
                        let _ = recv_msg(dep);
                    } else {
                        let t0 = arch_counter();
                        while (core::ptr::read_volatile(&raw const MCB_S_DONE[0]) == 0
                            || core::ptr::read_volatile(&raw const MCB_S_DONE[1]) == 0)
                            && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                        { sys_yield(); core::hint::spin_loop(); }
                    }
                    if core::ptr::read_volatile(&raw const MCB_S_DONE[0]) != 0
                        && core::ptr::read_volatile(&raw const MCB_S_DONE[1]) != 0
                    {
                        let mut call_rt = 0u64;
                        let mut rr_rt = 0u64;
                        for k in 0..SAMPLE_N {
                            let cs = core::ptr::read_volatile(&raw const MCB_S_C_START[k]);
                            let ce = core::ptr::read_volatile(&raw const MCB_S_C_END[k]);
                            let rs = core::ptr::read_volatile(&raw const MCB_S_R_START[k]);
                            let re = core::ptr::read_volatile(&raw const MCB_S_R_END[k]);
                            call_rt = call_rt.wrapping_add(ce.wrapping_sub(cs));
                            rr_rt = rr_rt.wrapping_add(re.wrapping_sub(rs));
                        }
                        let n = SAMPLE_N as u64;
                        let nop = core::ptr::read_volatile(&raw const MCB_S_NOP_SUM) / n;
                        let crt = (call_rt / n).saturating_sub(nop);
                        let rrt = (rr_rt / n).saturating_sub(nop);
                        put_str("MCBENCH sel4bench-cross call_rt="); put_dec(crt);
                        put_str(" rr_rt="); put_dec(rrt);
                        put_str(" overhead="); put_dec(nop);
                        put_str("\n");
                    } else {
                        put_str("MCBENCH sel4bench-cross timeout\n");
                    }
                    let _ = thread_suspend(s);
                    let _ = thread_suspend(c);
                }
            } else {
                put_str("MCBENCH sel4bench-cross setupfail\n");
            }
        }
    }
    // ---- notification signal fastpath (seL4 CONFIG_SIGNAL_FASTPATH) -------
    // Single thread on the single core: create a notification (with a send
    // right, no waiter), signal it N times with Send and report the mean
    // cycles per Send. The first Send takes Idle -> Active; the rest take the
    // Active badge-OR path. seL4-MCS sel4bench seL4_Send (notification Send,
    // same_vspace=False, slow path in upstream) is 5021 cycles; easyos's
    // pre-fastpath SysSend path was the generic invocation decoder.
    {
        let nf = make_notification();
        if !is_err(nf) && bi(BI_NUM_NODES) >= 1 {
            let nfb = cap_mint(nf, R_SEND, 0x5A);
            if !is_err(nfb) {
                MCB_NTFN = nfb;
                MCB_NTFN_N = 2000;
                MCB_NTFN_DONE = 0;
                MCB_NTFN_SUM = 0;
                let c = make_pinned_thread(mcbench_ntfn_send as *const () as usize as u64, single_core, 0);
                if !is_err(c) {
                    let _ = thread_resume(c);
                    let t0 = arch_counter();
                    while core::ptr::read_volatile(&raw const MCB_NTFN_DONE) == 0
                        && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                    { sys_yield(); core::hint::spin_loop(); }
                    if core::ptr::read_volatile(&raw const MCB_NTFN_DONE) != 0 {
                        let n = core::ptr::read_volatile(&raw const MCB_NTFN_N) - 16;
                        let avg = core::ptr::read_volatile(&raw const MCB_NTFN_SUM) / n;
                        put_str("MCBENCH ntfn-signal send_cycles="); put_dec(avg);
                        put_str("\n");
                    } else {
                        put_str("MCBENCH ntfn-signal timeout\n");
                    }
                    let _ = thread_suspend(c);
                } else {
                    put_str("MCBENCH ntfn-signal threadfail\n");
                }
            }
        }
    }

    // ---- scheduler: two threads on the single core ----
    // Sel4bench scheduler module: thread yield (two same-prio threads yield
    // to each other), signal to high/low prio thread, thread signal round
    // trip. easyos: two pinned threads on the single core; the low-prio
    // thread signals a high-prio thread and blocks in Wait; the high-prio
    // thread wakes, records the cycle counter and signals back.
    {
        // sel4bench scheduler uses Notification objects for the signal/consume
        // handshake (vka_alloc_notification) so the signal goes through the
        // notification fastpath (seL4 CONFIG_SIGNAL_FASTPATH).
        let ep = make_notification();
        let dep = make_endpoint();
        let hb = make_notification();
        if !is_err(ep) && !is_err(dep) && !is_err(hb) {
            MCB_SCHED_EP = ep;
            MCB_SCHED_HB = hb;
            MCB_SCHED_DEP = dep;
            MCB_SCHED_N = 200;
            MCB_SCHED_NLOW = 200;
            MCB_SCHED_LOW_EP = make_notification();
            MCB_SCHED_LOW_ACK = make_endpoint();
            MCB_SCHED_DONE_EP = dep;
            MCB_SCHED_LOW_RDY = make_endpoint();
            MCB_SCHED_DONE = 0;
            MCB_SCHED_ROUND = 0;
            MCB_SCHED_YIELD_SUM = 0;
            MCB_SCHED_SIG_SUM = 0;
            MCB_SCHED_SIG2_SUM = 0;
            // Low-prio thread (prio 100) runs yield loop; then signals the
            // high-prio thread (prio 200) and blocks in Wait while it records
            // the timestamp.
            let lo = make_pinned_thread(mcbench_sched_lo as *const () as usize as u64, single_core, 4);
            let hi = make_pinned_thread(mcbench_sched_hi as *const () as usize as u64, single_core, 5);
            if !is_err(lo) && !is_err(hi) {
                let _ = invoke_caps(lo, INV_TCBSETPRIORITY, &[100], &[SELF_TCB]);
                let _ = invoke_caps(hi, INV_TCBSETPRIORITY, &[200], &[SELF_TCB]);

                let _ = thread_resume(hi);
                let _ = thread_resume(lo);
                if bi(BI_NUM_NODES) == 1 {
                    // Monitor (prio 255) blocks so the lower-prio scheduler
                    // pair can run; the low-prio thread wakes us with a Send.
                    let _ = recv_msg(dep);
                } else {
                    let t0 = arch_counter();
                    while core::ptr::read_volatile(&raw const MCB_SCHED_DONE) == 0
                        && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                    { sys_yield(); core::hint::spin_loop(); }
                }
                if core::ptr::read_volatile(&raw const MCB_SCHED_DONE) != 0 {
                    let n = core::ptr::read_volatile(&raw const MCB_SCHED_N);
                    put_str("MCBENCH sched thread_yield=");
                    put_dec(core::ptr::read_volatile(&raw const MCB_SCHED_YIELD_SUM) / n);
                    put_str(" signal_high_prio=");
                    put_dec(core::ptr::read_volatile(&raw const MCB_SCHED_SIG_SUM) / n);
                    put_str(" signal_high_prio2=");
                    put_dec(core::ptr::read_volatile(&raw const MCB_SCHED_SIG2_SUM) / n);
                    put_str(" signal_low_prio=");
                    let nl = core::ptr::read_volatile(&raw const MCB_SCHED_NLOW) - 16;
                    put_dec(core::ptr::read_volatile(&raw const MCB_SCHED_SIGLOW_SUM) / nl);
                    put_str("\n");
                } else {
                    put_str("MCBENCH sched timeout\n");
                }
                let _ = thread_suspend(lo);
                let _ = thread_suspend(hi);
            } else {
                put_str("MCBENCH sched threadfail\n");
            }
        }
    }

    // ---- fault round trip: faulter CapFault -> handler -> reply ----
    {
        let fep = make_endpoint();
        let rep = retype(boot_untyped(), OT_REPLY, 5, 1);
        let dep = make_endpoint();
        if !is_err(fep) && !is_err(rep) && !is_err(dep) {
            MCB_FAULT_EP = fep;
            MCB_FAULT_DEP = dep;
            MCB_FAULT_REP = rep;
            MCB_FAULT_N = 200;
            MCB_FAULT_READY = 0;
            MCB_FAULT_DONE = 0;
            MCB_FAULT_SUM = 0;
            let h = make_pinned_thread(mcbench_fault_handler as *const () as usize as u64, single_core, 4);
            let f = make_pinned_thread(mcbench_faulter as *const () as usize as u64, single_core, 5);
            if !is_err(h) && !is_err(f) {
                // faulter's fault handler endpoint = fep (keeps its SC).
                let r = invoke_caps(f, INV_TCBSETSPACE, &[0, 0], &[fep, SELF_CNODE, SELF_VSPACE]);
                if r != 0 { put_str("MCBENCH fault setspace-fail\n"); }
                let _ = thread_resume(h);
                let _ = thread_resume(f);
                if bi(BI_NUM_NODES) == 1 {
                    let _ = recv_msg(dep);
                } else {
                    let t0 = arch_counter();
                    while core::ptr::read_volatile(&raw const MCB_FAULT_DONE) == 0
                        && arch_counter().wrapping_sub(t0) < MON_TIMEOUT
                    { sys_yield(); core::hint::spin_loop(); }
                }
                if core::ptr::read_volatile(&raw const MCB_FAULT_DONE) != 0 {
                    let n = core::ptr::read_volatile(&raw const MCB_FAULT_N) - 17;
                    put_str("MCBENCH fault round_trip=");
                    put_dec(core::ptr::read_volatile(&raw const MCB_FAULT_SUM) / n);
                    put_str("\n");
                } else {
                    put_str("MCBENCH fault timeout\n");
                }
                let _ = thread_suspend(h);
                let _ = thread_suspend(f);
            } else {
                put_str("MCBENCH fault threadfail\n");
            }
        }
    }

    // ---- sel4bench-aligned measurements (same algorithms as sel4bench) ----
    mcbench_aligned();
    // ---- misc kernel operations (object/cap lifecycle, VSpace teardown,
    // generic invocation / syscall paths) ---------------------------------
    mcbench_misc();
    put_str("MCBENCH_END\n");
}

// ===========================================================================
// Misc kernel-operation microbenchmarks
//
// Each measurement runs a tight loop of one operation in the root task (the
// same userland/ABI as the IPC benchmarks) and prints
//   MCBENCH misc <op>=<cycles> ...
// cycles per operation (warmup excluded). These are the easyos regression /
// A-B numbers for the paths that issue #39/#40 touched (object creation,
// finalise, VSpace teardown, invocation decode); they use the same
// cpuid/rdtsc/rdtscp sequence as sel4bench for consistency with the IPC rows.
// ===========================================================================

const MISC_WARM: u64 = 8;
const MISC_N: u64 = 64;

#[inline(always)]
unsafe fn timed_op<F: FnMut()>(n: u64, mut f: F) -> u64 {
    let mut i = 0u64;
    while i < MISC_WARM { f(); i += 1; }
    let mut sum = 0u64;
    i = 0;
    while i < n {
        let t0 = ts_before();
        f();
        let t1 = ts_after();
        sum = sum.wrapping_add(t1.wrapping_sub(t0));
        i += 1;
    }
    if n == 0 { 0 } else { sum / n }
}

/// One untimed call + delete of an object retyped at a fixed slot.
#[inline(always)]
unsafe fn misc_retype(ut: u64, ty: u64, bits: u64, slot: u64) -> u64 {
    let r = retype_at(ut, ty, bits, slot, 1);
    if is_err(r) { return r; }
    slot
}

unsafe fn mcbench_misc() {
    let ut = boot_untyped();
    let root_sz = 1u64 << (bi(BI_INIT_THREAD_CNODE_SIZE_BITS) as u32);
    // Use a scratch window of the root CNode (4096 slots) for the loops so the
    // harness slot allocator is not disturbed. Slots 3500..3600 are free in the
    // root task (ktest/mcbench never allocate that high).
    let base = (root_sz.saturating_sub(512)).min(3800);
    let s0 = base;
    // Dedicated 4 MiB parent untyped for all misc measurements, matching
    // seL4 opbench's dedicated `untyped` (vka_alloc_untyped(22)). The boot
    // untyped is ~1 GiB, so carving and deleting children directly from it
    // makes resetUntypedCap clear the whole accumulated used prefix on the
    // next retype (several MB, dominating a single measurement); seL4's
    // opbench never touches the boot untyped.
    let misc_slot = s0 + 400;
    let _ = retype_at(ut, OT_UNTYPED, 22, misc_slot, 1);
    let ut = misc_slot;
    // The revoke benchmark's child untyped must NOT be a child of `ut`:
    // seL4 decodeUntypedInvocation only resets (and zeroes) the untyped when
    // it has no children. If `ru` stays a live child of `ut`, every retype on
    // `ut` skips resetUntypedCap and `freeIndex` grows linearly across all
    // measurements until the 4 MiB is exhausted (later ops then take the
    // NotEnoughMemory / edge paths). Carve `ru` from the boot untyped instead.
    let ru_slot = s0 + 401;
    let _ = retype_at(boot_untyped(), OT_UNTYPED, 16, ru_slot, 1);
    let ru = ru_slot;

    // ---- 1. invocation decode: no-op TCB_ReadRegisters (generic invocation) ----
    let tcb = make_tcb();
    if !is_err(tcb) {
        let inv = timed_op(MISC_N, || {
            let _ = invoke_caps(tcb, INV_TCBREADREGISTERS, &[0, 1], &[]);
        });
        put_str("MCBENCH misc invoke_tcb_readregisters="); put_dec(inv);
        // vs a fastpath Call (empty message) for reference
        let _ = cap_delete(tcb);
        put_str("\n");
    }

    // ---- 2. object creation (retype) per type ----
    {
        // Endpoint (16 B), Notification (64 B), TCB (1 KiB), Reply (32 B),
        // Frame 4 KiB (one page), PageTable 4 KiB, CNode radix 4 (256 B).
        let ep = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_ENDPOINT, 4, s0); let _ = cap_delete(s0); });
        put_str("MCBENCH misc create_endpoint="); put_dec(ep);
        let nf = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_NOTIFICATION, 6, s0); let _ = cap_delete(s0); });
        put_str(" create_notification="); put_dec(nf);
        let rp = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_REPLY, 5, s0); let _ = cap_delete(s0); });
        put_str(" create_reply="); put_dec(rp);
        let tb = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_TCB, 0, s0); let _ = cap_delete(s0); });
        put_str(" create_tcb="); put_dec(tb);
        let fr = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_PAGE, 12, s0); let _ = cap_delete(s0); });
        put_str(" create_frame="); put_dec(fr);
        let pt = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_PAGE_TABLE, 12, s0); let _ = cap_delete(s0); });
        put_str(" create_pagetable="); put_dec(pt);
        let cn = timed_op(MISC_N, || { let _ = misc_retype(ut, OT_CAP_TABLE, 4, s0); let _ = cap_delete(s0); });
        put_str(" create_cnode="); put_dec(cn);
        put_str("\n");
    }

    // ---- 3. CNode operations on a 1024-slot CNode ----
    {
        let cn = retype_at(ut, OT_CAP_TABLE, 10, s0, 1);
        if !is_err(cn) {
            // pre-create a frame to copy/mint repeatedly
            let fslot = s0 + 1;
            let f = retype_at(ut, OT_PAGE, 12, fslot, 1);
            if !is_err(f) {
                // mint into a rotating set of 64 slots, delete after each
                let mint = timed_op(MISC_N, || {
                    let d = s0 + 8;
                    let _ = invoke_caps(cn, INV_CNODEMINT,
                        &[d - (s0 + 8), 10, fslot, ROOT_DEPTH, ALL_RIGHTS, 7], &[SELF_CNODE]);
                    let _ = invoke_caps(cn, INV_CNODEDELETE, &[d - (s0 + 8), 10], &[]);
                });
                put_str("MCBENCH misc cnode_mint_delete="); put_dec(mint);
                let copy = timed_op(MISC_N, || {
                    let _ = invoke_caps(cn, INV_CNODECOPY,
                        &[8, 10, fslot, ROOT_DEPTH], &[SELF_CNODE]);
                    let _ = invoke_caps(cn, INV_CNODEDELETE, &[8, 10], &[]);
                });
                put_str(" cnode_copy_delete="); put_dec(copy);
                // delete of a single (non-final) copy: keep 32 copies in the
                // CNode, delete + re-mint one at a time so each delete is non-final
                for i in 0..32u64 {
                    let _ = invoke_caps(cn, INV_CNODEMINT,
                        &[i, 10, fslot, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
                }
                let del = timed_op(MISC_N, || {
                    let _ = invoke_caps(cn, INV_CNODEDELETE, &[0, 10], &[]);
                    let _ = invoke_caps(cn, INV_CNODEMINT,
                        &[0, 10, fslot, ROOT_DEPTH, ALL_RIGHTS, 0], &[SELF_CNODE]);
                });
                put_str(" cnode_delete_nonfinal="); put_dec(del);
                // final delete of the frame copy (only one cap): create a
                // second frame and delete its only cap per iteration.
                let f2s = s0 + 2;
                let del_final = timed_op(MISC_N, || {
                    let _ = misc_retype(ut, OT_PAGE, 12, f2s);
                    let _ = cap_delete(f2s);
                });
                put_str(" delete_final_frame="); put_dec(del_final);
                // revoke an untyped child with one child object (endpoint).
                // The child untyped is carved once (untimed) so the measured
                // loop is exactly: retype endpoint from child, revoke child.
                // (Carving/deleting the child inside the loop would make the
                // parent untyped's resetUntypedCap clear a growing prefix on
                // every iteration, dominating the measurement.)
                let cus = s0 + 3;
                let _ = retype_at(ru, OT_UNTYPED, 16, cus, 1);
                let rev = timed_op(MISC_N, || {
                    let _ = invoke_caps(cus, INV_UNTYPEDRETYPE,
                        &[OT_ENDPOINT, 4, 0, 0, 0, 1], &[SELF_CNODE]);
                    let _ = invoke_caps(SELF_CNODE, INV_CNODEREVOKE, &[cus, ROOT_DEPTH], &[]);
                });
                put_str(" untyped_revoke_child="); put_dec(rev);
                let _ = cap_delete(cus);
            }
            let _ = cap_delete(fslot);
        }
        let _ = cap_delete(cn);
        put_str("\n");
    }

    // ---- 4. VSpace teardown: empty VSpace (retype + ASIDPoolAssign +
    //        delete), and mapped VSpace (64 pages, explicit PageTable objects
    //        required by seL4 Page_Map) ----
    {
        // empty VSpace create (+ ASID assign) + delete
        let vs_empty = timed_op(MISC_N, || {
            let vs = misc_retype(ut, OT_VSPACE, 12, s0);
            if !is_err(vs) {
                let _ = asid_pool_assign(s0);
                let _ = cap_delete(s0);
            }
        });
        put_str("MCBENCH misc vspace_empty_teardown="); put_dec(vs_empty);
        // mapped 64 x 4 KiB frames (fresh VSpace each iteration; frames are
        // pre-created once and re-mapped, so only mapping + teardown is timed)
        let mut frames = [0u64; 64];
        let mut nf = 0usize;
        for i in 0..64usize {
            let sl = s0 + 16 + i as u64;
            let r = retype_at(ut, OT_PAGE, 12, sl, 1);
            if is_err(r) { break; }
            frames[i] = sl; nf += 1;
        }
        if nf == 64 {
            // Pre-create the explicit page tables once: a page-table cap can be
            // mapped into only one VSpace at a time, so they are re-created per
            // iteration (untimed) and the teardown (cap_delete) is what times.
            let mut vs_mapped_sum = 0u64;
            for it in 0..MISC_N + MISC_WARM {
                let vs = misc_retype(ut, OT_VSPACE, 12, s0);
                if is_err(vs) { break; }
                let _ = asid_pool_assign(s0);
                let mut pt_slots = [0u64; 8];
                let mut npt = 0usize;
                #[cfg(target_arch = "x86_64")]
                {
                    let base = s0 + 200;
                    let pdpt = retype_at(ut, OT_X86_PDPT, 12, base, 1);
                    if !is_err(pdpt) {
                        let _ = invoke_caps(pdpt, al::X86_PDPT_MAP, &[arch::TEST_VA, 0], &[vs]);
                        pt_slots[0] = pdpt; npt = 1;
                    }
                    let pd = retype_at(ut, OT_PAGE_DIRECTORY, 12, base + 1, 1);
                    if !is_err(pd) {
                        let _ = invoke_caps(pd, al::X86_PAGE_DIRECTORY_MAP, &[arch::TEST_VA, 0], &[vs]);
                        pt_slots[1] = pd; npt = 2;
                    }
                    let pt = retype_at(ut, OT_PAGE_TABLE, 12, base + 2, 1);
                    if !is_err(pt) {
                        let _ = invoke_caps(pt, al::X86_PAGE_TABLE_MAP, &[arch::TEST_VA, 0], &[vs]);
                        pt_slots[2] = pt; npt = 3;
                    }
                }
                for i in 0..64usize {
                    let va = arch::TEST_VA + (i as u64) * 0x1000;
                    let _ = invoke_caps(frames[i], page_map_label(), &[va, R_READWRITE, 0], &[vs]);
                }
                let t0 = ts_before();
                let _ = cap_delete(s0);
                let t1 = ts_after();
                if it >= MISC_WARM { vs_mapped_sum = vs_mapped_sum.wrapping_add(t1.wrapping_sub(t0)); }
                for k in 0..npt { let _ = cap_delete(pt_slots[k]); }
                // put the frames back in the free list for the next iteration
                for i in 0..64usize {
                    let _ = invoke_caps(frames[i], page_map_label(), &[arch::TEST_VA + (i as u64) * 0x1000, R_READWRITE, 0], &[SELF_VSPACE]);
                }
            }
            let vs_mapped = if MISC_N == 0 { 0 } else { vs_mapped_sum / MISC_N };
            put_str(" vspace_map64_teardown="); put_dec(vs_mapped);
            // map + unmap single page with leaf tables pre-created
            let vs_map_only = {
                let vs = misc_retype(ut, OT_VSPACE, 12, s0 + 1);
                let mut t = 0u64;
                if !is_err(vs) {
                    let _ = asid_pool_assign(s0 + 1);
                    // create PDPT/PD/PT objects and map them (seL4 explicit
                    // page-table model); uses the rotating VA window.
                    let mut pt_slots = [0u64; 8];
                    let mut npt = 0usize;
                    #[cfg(target_arch = "x86_64")]
                    {
                        let base = s0 + 200;
                        let pdpt = retype_at(ut, OT_X86_PDPT, 12, base, 1);
                        if !is_err(pdpt) {
                            let _ = invoke_caps(pdpt, al::X86_PDPT_MAP, &[arch::TEST_VA, 0], &[vs]);
                            pt_slots[0] = pdpt; npt = 1;
                        }
                        let pd = retype_at(ut, OT_PAGE_DIRECTORY, 12, base + 1, 1);
                        if !is_err(pd) {
                            let _ = invoke_caps(pd, al::X86_PAGE_DIRECTORY_MAP, &[arch::TEST_VA, 0], &[vs]);
                            pt_slots[1] = pd; npt = 2;
                        }
                        let pt = retype_at(ut, OT_PAGE_TABLE, 12, base + 2, 1);
                        if !is_err(pt) {
                            let _ = invoke_caps(pt, al::X86_PAGE_TABLE_MAP, &[arch::TEST_VA, 0], &[vs]);
                            pt_slots[2] = pt; npt = 3;
                        }
                    }
                    for i in 0..64usize {
                        let va = arch::TEST_VA + (i as u64) * 0x1000;
                        let _ = invoke_caps(frames[i], page_map_label(), &[va, R_READWRITE, 0], &[vs]);
                    }
                    for i in 0..8usize {
                        let va = arch::TEST_VA + (i as u64) * 0x1000;
                        let _ = invoke_caps(frames[i], page_unmap_label(), &[va], &[vs]);
                    }
                    let mut sum = 0u64;
                    for i in 0..MISC_N {
                        let va = arch::TEST_VA + (((i as usize) & 63) as u64) * 0x1000;
                        let t0 = ts_before();
                        let _ = invoke_caps(frames[(i as usize) & 63], page_map_label(), &[va, R_READWRITE, 0], &[vs]);
                        let t1 = ts_after();
                        sum = sum.wrapping_add(t1.wrapping_sub(t0));
                        let _ = invoke_caps(frames[(i as usize) & 63], page_unmap_label(), &[va], &[vs]);
                    }
                    t = sum / MISC_N;
                    for k in 0..npt { let _ = cap_delete(pt_slots[k]); }
                    let _ = cap_delete(s0 + 1);
                }
                t
            };
            put_str(" page_map="); put_dec(vs_map_only);
        }
        for i in 0..nf { let _ = cap_delete(frames[i]); }
        put_str("\n");
    }

    // ---- 5. syscall round-trip: Yield (scheduler path) and NBWait on an idle
    //        notification (generic receive decode), plus NBSend on an idle
    //        endpoint? (NBSend to endpoint with no receiver = slow path error) --
    {
        let y = timed_op(MISC_N, || { let _ = syscall_raw(SYS_YIELD, 0, 0, [0; 4], 0, 0); });
        put_str("MCBENCH misc sys_yield="); put_dec(y);
        let nf = make_notification();
        if !is_err(nf) {
            let nw = timed_op(MISC_N, || { let _ = syscall_raw(SYS_NB_WAIT, nf, 0, [0; 4], 0, 0); });
            put_str(" nbwait_empty="); put_dec(nw);
            let _ = cap_delete(nf);
        }
        put_str("\n");
    }
    let _ = cap_delete(ru);
    let _ = cap_delete(misc_slot);
}


// ===========================================================================
// sel4bench-aligned measurements (x86_64 UP, same algorithms as sel4bench
// scheduler / signal / fault modules, using the unified lfence/rdtscp timer).
// Each row is the median of the per-run samples minus the module's own
// overhead (min of two consecutive READ_CCNTs), matching sel4bench's
// process_result(desc.overhead) flow.
// ===========================================================================

const AL_N: usize = 110;
const AL_IGN: usize = 10;

static mut AL_SIG_NTFN: u64 = 0;
static mut AL_SIG_ACK: u64 = 0;
static mut AL_SIG_DEP: u64 = 0;
static mut AL_SIG_STOP: u64 = 0;
static mut AL_SIG_END: u64 = 0;
static mut AL_SIG_N: u64 = 0;
static mut AL_SIG_RES: [u64; AL_N] = [0; AL_N];

#[inline(always)]
unsafe fn sel4_yield_sys() {
    core::arch::asm!(
        "syscall",
        in("rdx") SYS_YIELD,
        in("rdi") 0u64, in("rsi") 0u64,
        in("r10") 0u64, in("r8") 0u64, in("r9") 0u64, in("r15") 0u64,
        in("r12") 0u64, in("r13") 0u64,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
}

#[inline(always)]
unsafe fn nop_recv(ep: u64, reply: u64) {
    let mut cap = ep;
    let mut info = 0u64;
    core::arch::asm!(
        "xchg ax, ax",
        inlateout("rdi") cap,
        inlateout("rsi") info,
        in("rdx") SYS_RECV,
        in("r10") 0u64, in("r8") 0u64, in("r9") 0u64, in("r15") 0u64,
        in("r12") reply, in("r13") 0u64,
        lateout("rcx") _, lateout("r11") _,
        options(nostack),
    );
    let _ = (cap, info);
}

#[inline(always)]
unsafe fn ccnt_overhead_min() -> u64 {
    let mut ov = u64::MAX;
    for _ in 0..100 {
        let a = ts_before(); let b = ts_after();
        let d = b.wrapping_sub(a);
        if d < ov { ov = d; }
    }
    ov
}

/// Median of the samples [AL_IGN..AL_N] after subtracting `ov` (sel4bench
/// process_result uses the median of the per-run samples).
unsafe fn report_aligned(name: &str, vals: &mut [u64; AL_N], ov: u64) {
    let mut tmp = [0u64; AL_N];
    for i in AL_IGN..AL_N { tmp[i - AL_IGN] = vals[i].saturating_sub(ov); }
    let mut n = AL_N - AL_IGN;
    // insertion sort
    for i in 1..n {
        let v = tmp[i];
        let mut j = i;
        while j > 0 && tmp[j - 1] > v { tmp[j] = tmp[j - 1]; j -= 1; }
        tmp[j] = v;
    }
    let med = if n % 2 == 1 { tmp[n / 2] } else { (tmp[n / 2 - 1] + tmp[n / 2]) / 2 };
    put_str("MCBENCH aligned "); put_str(name); put_str("="); put_dec(med);
    put_str(" overhead="); put_dec(ov); put_str("\n");
}

// ---- signal module: signal to high prio thread ----
// waiter (prio MaxPrio-1) loops Wait(ntfn); stamp *end; then ack on the ack
// endpoint. signaller (prio MaxPrio-2): READ_CCNT(start); Send(ntfn); wait for
// the waiter to finish the round; res = *end - start.
#[no_mangle]
pub extern "C" fn mcbench_al_sig_hi_waiter(_arg: u64) -> ! {
    unsafe {
        let ntfn = core::ptr::read_volatile(&raw const AL_SIG_NTFN);
        let n = core::ptr::read_volatile(&raw const AL_SIG_N);
        for i in 0..n {
            let _ = syscall_raw(SYS_WAIT, ntfn, 0, [0; 4], 0, 0);
            core::ptr::write_volatile(&raw mut AL_SIG_END, ts_after());
        }
        // Park (blocking) at high priority so the lower-prio signaller can
        // finish its last Send and signal the monitor.
        let stop = core::ptr::read_volatile(&raw const AL_SIG_STOP);
        let _ = syscall_raw(SYS_WAIT, stop, 0, [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

#[no_mangle]
pub extern "C" fn mcbench_al_sig_hi_signaller(_arg: u64) -> ! {
    unsafe {
        let ntfn = core::ptr::read_volatile(&raw const AL_SIG_NTFN);
        let dep = core::ptr::read_volatile(&raw const AL_SIG_DEP);
        let n = core::ptr::read_volatile(&raw const AL_SIG_N);
        for i in 0..n {
            let t0 = ts_before();
            let _ = syscall_raw(SYS_SEND, ntfn, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let end = core::ptr::read_volatile(&raw const AL_SIG_END);
            core::ptr::write_volatile(&raw mut AL_SIG_RES[i as usize], end.wrapping_sub(t0));
        }
        let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

// ---- signal module: signal to low prio thread ----
// waiter (prio MaxPrio-1) blocked in Wait(ntfn); signaller (prio MaxPrio):
// READ_CCNT(start); Send(ntfn); READ_CCNT(end); res = end - start.
#[no_mangle]
pub extern "C" fn mcbench_al_sig_lo_waiter(_arg: u64) -> ! {
    unsafe {
        let ntfn = core::ptr::read_volatile(&raw const AL_SIG_NTFN);
        let n = core::ptr::read_volatile(&raw const AL_SIG_N);
        for _ in 0..n {
            let _ = syscall_raw(SYS_WAIT, ntfn, 0, [0; 4], 0, 0);
        }
        loop { core::hint::spin_loop(); }
    }
}

#[no_mangle]
pub extern "C" fn mcbench_al_sig_lo_signaller(_arg: u64) -> ! {
    unsafe {
        let ntfn = core::ptr::read_volatile(&raw const AL_SIG_NTFN);
        let dep = core::ptr::read_volatile(&raw const AL_SIG_DEP);
        let n = core::ptr::read_volatile(&raw const AL_SIG_N);
        // yield once so the low-prio waiter blocks on the notification
        let _ = syscall_raw(SYS_YIELD, 0, 0, [0; 4], 0, 0);
        for i in 0..n {
            let t0 = ts_before();
            let _ = syscall_raw(SYS_SEND, ntfn, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
            let t1 = ts_after();
            core::ptr::write_volatile(&raw mut AL_SIG_RES[i as usize], t1.wrapping_sub(t0));
        }
        let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

unsafe fn mcbench_signal_aligned() {
    let ntfn = make_notification();
    let ack = make_endpoint();
    let dep = make_endpoint();
    if is_err(ntfn) || is_err(ack) || is_err(dep) { return; }
    AL_SIG_NTFN = ntfn; AL_SIG_ACK = ack; AL_SIG_DEP = dep;
    AL_SIG_STOP = make_endpoint();
    AL_SIG_N = AL_N as u64;

    // signal to high prio thread: waiter prio 200, signaller prio 100
    {
        AL_SIG_END = 0;
        let w = make_pinned_thread(mcbench_al_sig_hi_waiter as *const () as usize as u64, 0, 4);
        let s = make_pinned_thread(mcbench_al_sig_hi_signaller as *const () as usize as u64, 0, 5);
        if !is_err(w) && !is_err(s) {
            let _ = invoke_caps(w, INV_TCBSETPRIORITY, &[200], &[SELF_TCB]);
            let _ = invoke_caps(s, INV_TCBSETPRIORITY, &[100], &[SELF_TCB]);
            let _ = thread_resume(w);
            let _ = thread_resume(s);
            let _ = recv_msg(dep);
            let ov = ccnt_overhead_min();
            let mut vals = [0u64; AL_N];
            for i in 0..AL_N { vals[i] = core::ptr::read_volatile(&raw const AL_SIG_RES[i]); }
            report_aligned("signal_high_prio", &mut vals, ov);
            let _ = thread_suspend(w); let _ = thread_suspend(s);
        }
    }
    // signal to low prio thread: waiter prio 199, signaller prio 200
    {
        let w = make_pinned_thread(mcbench_al_sig_lo_waiter as *const () as usize as u64, 0, 4);
        let s = make_pinned_thread(mcbench_al_sig_lo_signaller as *const () as usize as u64, 0, 5);
        if !is_err(w) && !is_err(s) {
            let _ = invoke_caps(w, INV_TCBSETPRIORITY, &[199], &[SELF_TCB]);
            let _ = invoke_caps(s, INV_TCBSETPRIORITY, &[200], &[SELF_TCB]);
            let _ = thread_resume(w);
            let _ = thread_resume(s);
            let _ = recv_msg(dep);
            let ov = ccnt_overhead_min();
            let mut vals = [0u64; AL_N];
            for i in 0..AL_N { vals[i] = core::ptr::read_volatile(&raw const AL_SIG_RES[i]); }
            report_aligned("signal_low_prio", &mut vals, ov);
            let _ = thread_suspend(w); let _ = thread_suspend(s);
        }
    }
    let _ = cap_delete(ntfn); let _ = cap_delete(ack); let _ = cap_delete(dep);
}

// ---- scheduler module: thread yield ----
static mut AL_YIELD_END: u64 = 0;
static mut AL_YIELD_N: u64 = 0;
static mut AL_YIELD_RES: [u64; AL_N] = [0; AL_N];
static mut AL_YIELD_DEP: u64 = 0;

#[no_mangle]
pub extern "C" fn mcbench_al_yielder(_arg: u64) -> ! {
    unsafe {
        let dep = core::ptr::read_volatile(&raw const AL_YIELD_DEP);
        let n = core::ptr::read_volatile(&raw const AL_YIELD_N);
        for _ in 0..n {
            core::ptr::write_volatile(&raw mut AL_YIELD_END, ts_after());
            sel4_yield_sys();
        }
        let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

unsafe fn mcbench_yield_aligned() {
    let dep = make_endpoint();
    if is_err(dep) { return; }
    AL_YIELD_DEP = dep;
    AL_YIELD_N = AL_N as u64;
    AL_YIELD_END = 0;
    // both at MaxPrio (255): the monitor yields, the yielder stamps *end and
    // yields back, the monitor measures *end - start (sel4bench benchmark_yield).
    let y = make_pinned_thread(mcbench_al_yielder as *const () as usize as u64, 0, 4);
    if !is_err(y) {
        let _ = invoke_caps(y, INV_TCBSETPRIORITY, &[255], &[SELF_TCB]);
        let _ = thread_resume(y);
        let mut vals = [0u64; AL_N];
        for i in 0..AL_N {
            let t0 = ts_before();
            sel4_yield_sys();
            let end = core::ptr::read_volatile(&raw const AL_YIELD_END);
            vals[i] = end.wrapping_sub(t0);
        }
        let _ = recv_msg(dep);
        let ov = ccnt_overhead_min();
        report_aligned("thread_yield", &mut vals, ov);
        let _ = thread_suspend(y);
    }
    let _ = cap_delete(dep);
}

// ---- fault module: fault round trip (UD exception -> handler ReplyRecv) ----
static mut AL_FLT_EP: u64 = 0;
static mut AL_FLT_REP: u64 = 0;
static mut AL_FLT_DEP: u64 = 0;
static mut AL_FLT_N: u64 = 0;
static mut AL_FLT_RES: [u64; AL_N] = [0; AL_N];

core::arch::global_asm!(
    ".section .text",
    ".global al_ud2_stub",
    "al_ud2_stub:",
    "ud2",
    "ret",
);
extern "C" { fn al_ud2_stub(); }

#[no_mangle]
pub extern "C" fn mcbench_al_fault_handler(_arg: u64) -> ! {
    unsafe {
        let ep = core::ptr::read_volatile(&raw const AL_FLT_EP);
        let rep = core::ptr::read_volatile(&raw const AL_FLT_REP);
        let n = core::ptr::read_volatile(&raw const AL_FLT_N);
        // first fault: plain Recv (links the reply)
        let _ = syscall_raw(SYS_RECV, ep, 0, [0; 4], rep, 0);
        // sel4bench fault handler: reply with FaultIP = ud2 + 2 (skip the UD2)
        let ip = al_ud2_stub as usize as u64 + 2;
        for _ in 0..(n + 2) {
            let _ = syscall_raw(SYS_REPLY_RECV, ep, mi_new(0, 0, 0, 1), [ip, 0, 0, 0], rep, 0);
        }
        loop { core::hint::spin_loop(); }
    }
}

#[no_mangle]
pub extern "C" fn mcbench_al_faulter(_arg: u64) -> ! {
    unsafe {
        let n = core::ptr::read_volatile(&raw const AL_FLT_N);
        let dep = core::ptr::read_volatile(&raw const AL_FLT_DEP);
        // sel4bench `fault()`: execute a fixed-address invalid instruction;
        // the handler replies with FaultIP = ud2 + 2 (the `ret`).
        for _ in 0..2 { al_ud2_stub(); }
        for i in 0..n as usize {
            let t0 = ts_before();
            al_ud2_stub();
            let t1 = ts_after();
            core::ptr::write_volatile(&raw mut AL_FLT_RES[i], t1.wrapping_sub(t0));
        }
        let _ = syscall_raw(SYS_SEND, dep, mi_new(0, 0, 0, 0), [0; 4], 0, 0);
        loop { core::hint::spin_loop(); }
    }
}

unsafe fn mcbench_fault_aligned() {
    let fep = make_endpoint();
    let rep = retype(boot_untyped(), OT_REPLY, 5, 1);
    let dep = make_endpoint();
    if is_err(fep) || is_err(rep) || is_err(dep) { return; }
    AL_FLT_EP = fep; AL_FLT_REP = rep; AL_FLT_DEP = dep;
    AL_FLT_N = AL_N as u64;
    let h = make_pinned_thread(mcbench_al_fault_handler as *const () as usize as u64, 0, 4);
    let f = make_pinned_thread(mcbench_al_faulter as *const () as usize as u64, 0, 5);
    if !is_err(h) && !is_err(f) {
        let _ = invoke_caps(f, INV_TCBSETSPACE, &[0, 0], &[fep, SELF_CNODE, SELF_VSPACE]);
        let _ = invoke_caps(f, INV_TCBSETPRIORITY, &[100], &[SELF_TCB]);
        let _ = invoke_caps(h, INV_TCBSETPRIORITY, &[200], &[SELF_TCB]);
        let _ = thread_resume(h);
        let _ = thread_resume(f);
        let _ = recv_msg(dep);
        // sel4bench fault round trip subtracts the min NOP replyrecv overhead
        let mut ov = u64::MAX;
        for _ in 0..100 {
            let a = ts_before();
            nop_recv(0, 0);
            let b = ts_after();
            let d = b.wrapping_sub(a);
            if d < ov { ov = d; }
        }
        let mut vals = [0u64; AL_N];
        for i in 0..AL_N { vals[i] = core::ptr::read_volatile(&raw const AL_FLT_RES[i]); }
        report_aligned("fault_round_trip", &mut vals, ov);
        let _ = thread_suspend(h); let _ = thread_suspend(f);
    }
    let _ = cap_delete(fep); let _ = cap_delete(rep); let _ = cap_delete(dep);
}

unsafe fn mcbench_aligned() {
    #[cfg(target_arch = "x86_64")]
    {
        mcbench_signal_aligned();
        mcbench_yield_aligned();
        mcbench_fault_aligned();
    }
}
