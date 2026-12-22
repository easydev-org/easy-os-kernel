//! aarch64 architecture tree for the FULL microkernel.
//! Provides the same public API surface as arch/x86_64 so the shared core crate
//! compiles and runs on aarch64. Real modules: serial(PL011), cpu(DAIF), smp,
//! platform(virtio-mmio from DTB), boot(for_each_ram from DTB), timer(Generic
//! Timer), paging(4-level), user(EL0), percpu. x86-only subsystems (gdt/idt/
//! ioapic/acpi/vmx/vmm/arch_asm) come from `stubs`.

pub(crate) mod serial;
pub(crate) mod cpu;
pub(crate) mod smp;
pub(crate) mod platform;
pub(crate) mod boot;
pub(crate) mod timer;
pub(crate) mod paging;
pub(crate) mod user;
pub(crate) mod percpu;
pub(crate) mod stubs;
pub mod vmm;
pub mod stage2;
pub mod iommu;
pub mod acpi;

pub use stubs::{gdt, idt, ioapic, vmx, arch_asm};
pub(crate) mod impl_arch;
pub use impl_arch::AArch64;

pub(crate) mod entry;
