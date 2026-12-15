//! Per-CPU identity and local state for SMP.
//!
//! Each CPU is assigned a compact core index (0 = BSP, 1.. = APs). A core finds
//! its own index by reading its LAPIC ID register (identity-mapped, reliable on
//! every core) and looking it up in the APIC-id -> core-index table the BSP fills
//! while bringing APs up.

use core::sync::atomic::{AtomicU8, Ordering};

use crate::smp::MAX_CPUS;

/// APIC id of core `i`, or 0xff if unassigned.
pub static APIC_OF_CORE: [AtomicU8; MAX_CPUS] = [
    AtomicU8::new(0xff), AtomicU8::new(0xff), AtomicU8::new(0xff), AtomicU8::new(0xff),
    AtomicU8::new(0xff), AtomicU8::new(0xff), AtomicU8::new(0xff), AtomicU8::new(0xff),
];

/// Publish that `apic_id` is core `core`.
pub fn assign_core(core: usize, apic_id: u8) {
    APIC_OF_CORE[core & (MAX_CPUS - 1)].store(apic_id, Ordering::SeqCst);
}

/// Read this CPU's LAPIC ID via CPUID (same source the BSP used in assign_core,
/// so the mapping is consistent).
#[inline]
pub fn lapic_id() -> u8 {
    crate::cpu::lapic_id()
}

/// This CPU's core index. Reads its own LAPIC ID and maps it through the table.
#[inline]
pub fn core_index() -> usize {
    let id = lapic_id();
    for i in 0..MAX_CPUS {
        if APIC_OF_CORE[i].load(Ordering::Relaxed) == id {
            return i;
        }
    }
    0
}

/// Simple per-core cell accessor used by `smp::this_cpu` (which just needs the
/// core index). Kept as a no-op holder for the Cell API used there.
pub struct CoreCell;
impl CoreCell {
    pub fn get(&self) -> u8 {
        core_index() as u8
    }
}
pub static CORE_INDEX: CoreCell = CoreCell;

/// Bump this core's work counter (proof of execution).
#[inline]
pub fn bump_work(core: usize) {
    crate::smp::bump_core_work(core);
}

/// Bump this core's tick counter (called from the timer ISR on each core).
#[inline]
pub fn bump_tick(core: usize) {
    crate::smp::TICKS[core & (crate::smp::MAX_CPUS - 1)].0
        .fetch_add(1, Ordering::Relaxed);
}
