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

/// Simple per-core cell accessor used by `smp::this_cpu` (which just needs the
/// core index). Kept as a no-op holder for the Cell API used there.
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

/// Per-core cached user CR3 value (seL4 x64KSCurrentUserCR3): lets the
/// context-switch path skip redundant CR3 writes when the address space has
/// not changed.
#[allow(dead_code)]
pub static CUR_USER_CR3: [core::sync::atomic::AtomicU64; MAX_CPUS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];

/// Per-core cached user FS_BASE (seL4 x86KSCurrentFSBase).
#[allow(dead_code)]
pub static CUR_USER_FS_BASE: [core::sync::atomic::AtomicU64; MAX_CPUS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];

/// Per-core cached user GS_BASE (seL4 x86KSCurrentGSBase): the cached value is
/// the user GS base, stored in IA32_KERNEL_GS_BASE while the kernel runs.
#[allow(dead_code)]
pub static CUR_USER_GS_BASE: [core::sync::atomic::AtomicU64; MAX_CPUS] = [
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0), core::sync::atomic::AtomicU64::new(0),
];
