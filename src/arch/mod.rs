//! Architecture abstraction point.
//!
//! The microkernel core (object/cap/ipc/elf/pmm/heap/sync) is architecture
//! independent and never references this module. Everything that touches the CPU
//! — boot entry, privilege/context switch, page tables, interrupt controller,
//! timer, serial, per-CPU state — lives in a per-arch tree selected here.
//!
//! The arch modules are re-exported at the crate root (see main.rs) so the rest of
//! the kernel keeps calling `crate::cpu::…`, `crate::paging::…`, exactly as before.
//! Adding an arch = add a cfg-selected tree here + the matching root re-export.

#[cfg(target_arch = "x86_64")]
pub(crate) mod x86_64;
