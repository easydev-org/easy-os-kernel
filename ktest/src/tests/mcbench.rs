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
unsafe fn make_pinned_thread(entry: u64, core: u64, slot: usize) -> u64 {
    let ut = boot_untyped();
    let tcb = retype(ut, OT_TCB, 0, 1);
    if is_err(tcb) { return tcb; }
    let sc = retype(ut, OT_SCHED_CONTEXT, 7, 1);
    if is_err(sc) { return sc; }
    let ipb = make_frame();
    if is_err(ipb) { return ipb; }
    let buf_va = IPC_BUF_VA + ((slot as u64) + 1) * 0x1000;
    let r = map_frame(SELF_VSPACE, ipb, buf_va, R_READWRITE, 0);
    if is_err(r) { return r; }
    let r = invoke_caps(tcb, INV_TCBCONFIGURE,
        &[0, 0, buf_va], &[SELF_CNODE, SELF_VSPACE, ipb]);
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

pub(crate) unsafe fn run() {
    put_str("MCBENCH_BEGIN\n");
    let hz = calibrate_hz();
    put_str("MCBENCH cpus="); put_dec(bi(BI_NUM_NODES));
    put_str(" ctr_hz="); put_dec(hz);
    put_str("\n");

    let srv_entries = [mcbench_srv0 as *const () as usize as u64,
                       mcbench_srv1 as *const () as usize as u64,
                       mcbench_srv2 as *const () as usize as u64];
    let cli_entries = [mcbench_cli0 as *const () as usize as u64,
                       mcbench_cli1 as *const () as usize as u64,
                       mcbench_cli2 as *const () as usize as u64];

    for np in 1..=MAX_PAIRS {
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
    put_str("MCBENCH_END\n");
}
