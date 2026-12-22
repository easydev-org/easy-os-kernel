//! riscv64 architecture tree for the FULL microkernel.
pub(crate) mod serial;
pub(crate) mod cpu;
pub(crate) mod smp;
pub(crate) mod platform;
pub(crate) mod boot;
pub(crate) mod timer;
pub(crate) mod plic;
pub(crate) mod paging;
pub(crate) mod user;
pub(crate) mod percpu;
pub(crate) mod stubs;
pub mod vmm;
pub mod stage2;
pub mod iommu;
pub mod acpi;
pub mod sbi;

pub use stubs::{gdt, idt, ioapic, vmx, arch_asm};
pub(crate) mod impl_arch;
pub use impl_arch::Riscv64;

pub(crate) mod entry;
