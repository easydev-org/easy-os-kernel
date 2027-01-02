//! x86_64 architecture tree (the original kernel modules, moved here verbatim).

pub mod arch_asm;
pub mod boot;
pub mod acpi;
pub mod ioapic;
pub mod cpu;
pub mod paging;
pub mod percpu;
pub mod smp;
pub mod gdt;
pub mod idt;
pub mod timer;
pub mod serial;
pub mod user;
pub mod vmm;
pub mod ept;
pub mod iommu;
pub mod platform;

pub(crate) mod impl_arch;
pub use impl_arch::X86_64;

pub(crate) mod syscall;
