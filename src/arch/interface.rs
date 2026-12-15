//! Architecture interface the microkernel core depends on.
//!
//! Modelled on seL4's `include/arch/<arch>/arch/kernel/*.h`: the core
//! (object/cap/ipc/sched/elf/pmm/heap/sync) calls ONLY these operations; each
//! `arch/<target>` supplies an implementation using its own instructions.
//!
//! This starts small on purpose (seL4 adds primitives only as the core needs
//! them). It covers the arch-neutral operations the core already uses; x86-only
//! machinery (PVH start_info, LAPIC vectors, GS base, IDT/GDT setup) stays inside
//! `arch/x86_64` and is NOT part of this interface.

/// Architecture operations + address-space layout the core needs.
pub trait Arch {
    // ---- interrupts (critical sections) -----------------------------------
    fn enable_interrupts();
    fn disable_interrupts();
    fn interrupts_enabled() -> bool;

    // ---- current CPU identity ---------------------------------------------
    fn this_cpu() -> usize;

    // ---- page-granular address-space primitives ---------------------------
    const PAGE: u64;
    fn map_page(space: u64, vaddr: u64, paddr: u64, flags: u64);
    fn unmap_frame(space: u64, frame: u64) -> usize;
    fn new_kernel_space() -> u64;
    fn read_space() -> u64;
    fn free_user_space(space: u64);

    // ---- user address-space layout (arch fact) ----------------------------
    fn region_va_base() -> u64;
    fn shared_va_base() -> u64;
    fn shared_va_stride() -> u64;

    // ---- device windows ----------------------------------------------------
    fn slot_window(i: u64) -> Option<(u64, u64)>;
}

#[cfg(target_arch = "x86_64")]
pub use crate::arch::x86_64::X86_64;

/// Return the concrete type for the current architecture.
#[cfg(target_arch = "x86_64")]
pub fn imp() -> impl Arch {
    X86_64
}
