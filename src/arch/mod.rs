//! Architecture abstraction point.
//!
//! ARCHITECTURE STRATEGY
//! =====================
//! The core (object/cap/ipc/elf/pmm/heap/sync/sched) is architecture independent.
//! Everything CPU-specific lives under `arch/<target>/`. The core reaches the CPU
//! ONLY through the flat functions re-exported here (`crate::arch::map_page`,
//! ...), which forward to the selected arch's `Impl` type. This mirrors seL4's
//! `include/arch/<arch>/arch/kernel/*.h` boundary.

pub(crate) mod interface;
#[allow(unused_imports)]
pub use interface::Arch;

// Re-export the arch-neutral permission bits and the forwarders at `crate::arch::`.
pub use interface::map;
#[allow(unused_imports)]
pub use interface::{
    free_user_space, map_page,
    idle_halt, new_kernel_space, page_size, read_space, region_va_base, shared_va_base, shared_va_stride, frame_va_base_2m, frame_va_base_1g,
    tlb_flush_all, unmap_frame, probe_paddr, pt_table_at, attach_table,
    counter, counter_hz,
    unmap_va, protect_va, map_page_size, probe_mapped_size, send_tlb_shootdown, probe_user_paddr, unmap_frame_sized, split_huge,
};
#[allow(unused_imports)]
pub use interface::{UNIX_PC_IDX, UNIX_SYSCALL_LEN, TRAP_WORDS};

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;
#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;
