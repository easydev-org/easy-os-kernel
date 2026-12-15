//! aarch64 cpu control — DAIF interrupt masking + capability flags as statics.

pub fn enable_interrupts() { unsafe { core::arch::asm!("msr daifclr, #0xf", options(nomem, nostack)) } }
pub fn disable_interrupts() { unsafe { core::arch::asm!("msr daifset, #0xf", options(nomem, nostack)) } }
pub fn interrupts_enabled() -> bool {
    let d: u64;
    unsafe { core::arch::asm!("mrs {}, daif", out(reg) d, options(nomem, nostack)) };
    // IRQ masked if DAIF.I (bit7) set
    (d & (1 << 7)) == 0
}

pub fn enable_fpu() {
    // CPACR_EL1.FPEN = 0b11 (EL1+EL0 may use FP/SIMD)
    unsafe { core::arch::asm!("msr cpacr_el1, {v}", "isb", v = in(reg) (3u64 << 20), options(nomem, nostack)) }
}

pub fn lapic_id() -> u8 { 0 }

// aarch64 has no PCID/INVPCID/SYSCALL-MSR/fpu-idle features; report absent.
pub static PCID_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static INVPCID_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub static SYSCALL_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn has_pge() -> bool { false }
pub fn has_pcid() -> bool { false }
pub fn has_invpcid() -> bool { false }
pub fn has_syscall() -> bool { false } // aarch64 uses SVC, not the x86 syscall MSR fastpath
pub unsafe fn init_syscall_msrs(_entry: u64) {}
pub fn cpu_identity() -> ([u8; 12], u32) {
    let midr: u64;
    unsafe { core::arch::asm!("mrs {}, midr_el1", out(reg) midr, options(nomem, nostack)); }
    let mut v = [0u8; 12];
    v[0] = (midr & 0xff) as u8;
    v[1] = ((midr >> 8) & 0xff) as u8;
    v[2] = ((midr >> 16) & 0xff) as u8;
    (v, 0)
}
