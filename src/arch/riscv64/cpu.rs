//! riscv64 cpu control — S-mode interrupt masking (sstatus.SIE) + capability
//! flags as statics. Same API as x86/aarch64 cpu.rs.
//! seL4 riscv runs the kernel in S-mode; `sstatus` is the supervisor status CSR.

pub fn enable_interrupts() { unsafe { core::arch::asm!("csrsi sstatus, 2", options(nomem, nostack)) } }
pub fn disable_interrupts() { unsafe { core::arch::asm!("csrci sstatus, 2", options(nomem, nostack)) } }
pub fn interrupts_enabled() -> bool {
    let s: u64;
    unsafe { core::arch::asm!("csrr {}, sstatus", out(reg) s, options(nomem, nostack)) };
    (s & 2) != 0
}
pub fn enable_fpu() {
    // sstatus.FS (bits 13:14) = 11 (Dirty): FP/SIMD enabled for S and U mode.
    // The kernel saves/restores the full FP context on every task switch, so
    // FS never needs to be turned off or tracked lazily.
    unsafe { core::arch::asm!("csrs sstatus, {}", in(reg) (3u64 << 13), options(nomem, nostack)) }
}
pub static PCID_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static SYSCALL_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn has_pge() -> bool { false }
pub fn has_pcid() -> bool { false }
pub fn has_invpcid() -> bool { false }
pub fn has_syscall() -> bool { false }
pub unsafe fn init_syscall_msrs(_entry: u64) {}
pub fn cpu_identity() -> ([u8; 12], u32) {
    // The machine CSRs mvendorid/marchid are not readable from S-mode; return
    // the architecture tag ("riscv64") and a zero signature.
    let mut v = [0u8; 12];
    v[0] = b'r'; v[1] = b'i'; v[2] = b's'; v[3] = b'c'; v[4] = b'v'; v[5] = b'6'; v[6] = b'4';
    (v, 0)
}
