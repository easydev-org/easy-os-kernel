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
    free_user_space, map_page, map_page_existing, init_vspace_root, missing_leaf_bits, table_parent_missing_bits,
    idle_halt, new_kernel_space, page_size, read_space, load_kernel_cr3,
    tlb_flush_all, unmap_frame, probe_paddr, pt_table_at, slot_present_at, attach_table, detach_table, default_attrs, set_hw_tls_base, set_hw_extra_gp, save_user_gp_state, fpu_reset_current, fpu_enable_hw, fpu_disable_hw,
    counter, counter_hz, set_deadline_ticks, pa_to_va, va_to_pa, kimg_pa,
    unmap_va, protect_va, map_page_size, map_device_page, probe_mapped_size, send_tlb_shootdown, probe_user_paddr, unmap_frame_sized, split_huge, classify_fault, user_top, arch_halt, sanitise_register, sanitise_register_info, tls_base_valid,
    attach_table_auto, detach_table_auto, resolve_leaf,
    irq_trigger_arch, irq_trigger_core_arch, irq_ack_arch, stage2_map_attr, stage2_unmap,
    ept_unmap, ept_detach_table, ept_attach_table, ept_table_at, ept_map_attr,
    ioapic_decode_map_pin, ioapic_map_pin, ioapic_mask_pin,
};
#[allow(unused_imports)]
pub use interface::{UNIX_PC_IDX, UNIX_SYSCALL_LEN, TRAP_WORDS};

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;
#[cfg(target_arch = "aarch64")]
pub(crate) mod aarch64;
#[cfg(target_arch = "riscv64")]
pub(crate) mod riscv64;

/// Per-architecture invocation decoders (seL4 `src/arch/<arch>/object/*.c`):
/// the only place the core's syscall path knows about arch-specific labels.
#[cfg(target_arch = "x86_64")]
pub(crate) use x86_64::syscall as arch_syscall;
#[cfg(target_arch = "aarch64")]
pub(crate) use aarch64::syscall as arch_syscall;
#[cfg(target_arch = "riscv64")]
pub(crate) use riscv64::syscall as arch_syscall;
