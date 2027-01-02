//! riscv64 SBI (Supervisor Binary Interface) client — timer and IPI calls.
//!
//! The kernel runs in S-mode (seL4 riscv model). The M-mode boot shim in
//! `entry.rs` installs a minimal SBI handler (ecall from S, mcause 9) that
//! implements the calls the kernel needs: EID 0x54494D45 `sbi_set_timer`,
//! EID 0x73504950 `sbi_send_ipi`, EID 0x10 `sbi_get_spec_version`. On real
//! hardware/OpenSBI the same ecalls are serviced by the platform firmware.
//! `timer.rs` and `smp.rs` use these calls unconditionally.

use core::sync::atomic::{AtomicBool, Ordering};

pub const EID_SET_TIMER: u64 = 0x5449_4D45; // "TIME"
pub const EID_SEND_IPI: u64 = 0x7350_4950;  // "sIPI"
pub const EID_GET_SPEC_VERSION: u64 = 0x10;

static SBI_OK: AtomicBool = AtomicBool::new(false);
/// Set while a probe ecall is in flight so the M-mode trap handler can turn
/// the ECALL-from-M trap into a clean "unsupported" result.
/// Probe guard read by the M-mode trap handler (single boot-time writer).
#[allow(dead_code)]
pub static PROBE_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Probe result slot (single boot-time writer).
#[allow(dead_code)]
pub static PROBE_RESULT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);

#[inline]
fn ecall(eid: u64, a0: u64, a1: u64, a2: u64) -> (u64, u64) {
    let (err, val): (u64, u64);
    unsafe {
        core::arch::asm!(
            "ecall",
            in("a7") eid, inout("a0") a0 => err, in("a1") a1, in("a2") a2, lateout("a1") val,
            options(nostack),
        );
    }
    (err, val)
}

/// Probe for SBI services. Returns true when SBI ecalls are serviced.
pub fn probe() -> bool {
    let (err, val) = ecall(EID_GET_SPEC_VERSION, 0, 0, 0);
    let ok = err == 0 && val != u64::MAX && val != 0;
    SBI_OK.store(ok, Ordering::SeqCst);
    ok
}

#[allow(dead_code)]
pub fn available() -> bool { SBI_OK.load(Ordering::SeqCst) }

/// Program the next timer deadline (absolute `stime_value`).
pub fn set_timer(stime_value: u64) -> bool {
    let (err, _) = ecall(EID_SET_TIMER, stime_value, 0, 0);
    err == 0
}

/// Send an IPI (hart mask, hart mask base) to other harts.
pub fn send_ipi(hart_mask: u64, hart_mask_base: u64) -> bool {
    let (err, _) = ecall(EID_SEND_IPI, hart_mask, hart_mask_base, 0);
    err == 0
}
