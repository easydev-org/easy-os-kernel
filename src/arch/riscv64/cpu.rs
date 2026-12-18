//! riscv64 cpu control — M-mode interrupt masking (mstatus.MIE) + capability
//! flags as statics. Same API as x86/aarch64 cpu.rs.

pub fn enable_interrupts() { unsafe { core::arch::asm!("csrsi mstatus, 8", options(nomem, nostack)) } }
pub fn disable_interrupts() { unsafe { core::arch::asm!("csrci mstatus, 8", options(nomem, nostack)) } }
pub fn interrupts_enabled() -> bool {
    let s: u64;
    unsafe { core::arch::asm!("csrr {}, mstatus", out(reg) s, options(nomem, nostack)) };
    (s & (1 << 3)) != 0
}
pub fn enable_fpu() {
    // mstatus.FS (bits 13:14) = 11 (Dirty): FP/SIMD enabled for M and U mode.
    // The kernel saves/restores the full FP context on every task switch, so
    // FS never needs to be turned off or tracked lazily.
    unsafe { core::arch::asm!("csrs mstatus, {}", in(reg) (3u64 << 13), options(nomem, nostack)) }
}
pub fn lapic_id() -> u8 { 0 }
pub static PCID_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static INVPCID_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static SYSCALL_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn has_pge() -> bool { false }
pub fn has_pcid() -> bool { false }
pub fn has_invpcid() -> bool { false }
pub fn has_syscall() -> bool { false }
pub unsafe fn init_syscall_msrs(_entry: u64) {}
pub fn cpu_identity() -> ([u8; 12], u32) {
    let mv: u64; let ma: u64;
    unsafe { core::arch::asm!("csrr {}, mvendorid", out(reg) mv, options(nomem, nostack)); }
    unsafe { core::arch::asm!("csrr {}, marchid", out(reg) ma, options(nomem, nostack)); }
    let mut v = [0u8; 12];
    v[0] = (mv & 0xff) as u8; v[1] = ((mv >> 8) & 0xff) as u8;
    v[2] = (ma & 0xff) as u8; v[3] = ((ma >> 8) & 0xff) as u8;
    (v, 0)
}
