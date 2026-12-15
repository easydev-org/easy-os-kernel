//! Architecture abstraction point.
//!
//! The microkernel core (object/cap/ipc/elf/pmm/heap/sync) is architecture
//! independent and never references this module. Everything that touches the CPU
//! — boot entry, privilege/context switch, page tables, interrupt controller,
//! timer, serial, per-CPU state — lives in a per-arch tree selected here.
//!
//! Layout:
//!   arch/x86_64/  — the full x86_64 microkernel modules (selected below). The x86
//!                   product kernel is built by ./build.sh and is what the servers
//!                   regressions boot.
//!   arch/aarch64/ — a STANDALONE bring-up kernel (src/arch/aarch64/main.rs, own
//!   arch/riscv64/   _start, own linker script) built by scripts/build-arch.sh. It
//!                   boots under QEMU virt, parses the device tree to find its UART,
//!                   and reports KERNEL_BOOT_OK. It is not yet part of the full
//!                   microkernel crate (that needs paging/GIC/timer/sched ports),
//!                   so it is a separate entry point, not a `mod` here.
//!
//! Growing a tree to a full kernel = porting the primitives the core calls
//! (paging, timer, context switch, IPI, serial) under the same item names.

pub(crate) mod interface;
pub use interface::Arch;

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;
