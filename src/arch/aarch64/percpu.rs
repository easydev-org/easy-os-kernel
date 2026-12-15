//! aarch64 per-CPU helpers (minimal; single-core).
pub const MAX_CPUS: usize = 8;
pub static APIC_OF_CORE: [core::sync::atomic::AtomicU8; MAX_CPUS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; MAX_CPUS];
pub fn assign_core(_core: usize, _apic: u8) {}
pub fn lapic_id() -> u8 { 0 }
pub fn core_index() -> usize { crate::arch::aarch64::smp::this_cpu() }
pub fn bump_work(_core: usize) {}
pub fn bump_tick(_core: usize) {}
