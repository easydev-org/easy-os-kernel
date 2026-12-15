//! aarch64 timer (ARM Generic Timer, CNTP) — same API as x86 timer.rs.

pub const IRQ_TIMER: u8 = 0x20;
const CNTFRQ: u64 = 62_500_000;

pub fn init(hz: u32) {
    let period = if hz > 0 { CNTFRQ / hz as u64 } else { CNTFRQ / 100 };
    unsafe {
        core::arch::asm!("msr cntp_ctl_el0, {}", in(reg) 1u64, options(nomem, nostack));
        core::arch::asm!("msr cntp_tval_el0, {}", in(reg) period, options(nomem, nostack));
    }
}
pub fn eoi() {}
pub fn mask_all() { unsafe { core::arch::asm!("msr daifset, #0x2", options(nomem, nostack)) } }
pub fn unmask_timer() {}
pub fn enable_interrupts() { crate::arch::aarch64::cpu::enable_interrupts() }
pub fn disable_interrupts() { crate::arch::aarch64::cpu::disable_interrupts() }
