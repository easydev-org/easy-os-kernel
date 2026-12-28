//! Architecture assembly, embedded in Rust via `global_asm!`.
//!
//! The boot path (16/32/64-bit entry), interrupt entry stubs, and the AP
//! trampoline are inherently assembly: they run before or outside the Rust
//! runtime and must control the stack/segments at the instruction level. Here
//! they are pulled into the crate with `include_str!` + `global_asm!` instead of
//! being assembled as separate `.S` object files — so the kernel is built from
//! Rust sources alone (no external `as` step, no `.S` in the tree).
//!
//! The assembler source is byte-for-byte the previous `.S` content; symbols and
//! sections are unchanged (`_start32`, `isr_*`, `__trampoline_start/end`, the
//! `.note.Xen` PVH note, etc.), so the linker script and `extern` decls keep
//! working.

/// 1 for a UP (single-core) kernel build (`--cfg easyos_up`), 0 for SMP.
/// Matches seL4's compile-time `ENABLE_SMP_SUPPORT` split: the UP kernel has no
/// `swapgs` and no `%gs`-based per-CPU state.
pub(crate) const EASYOS_UP: i32 = if cfg!(easyos_up) { 1 } else { 0 };

core::arch::global_asm!(include_str!("../../../asm/boot.S"));
core::arch::global_asm!(include_str!("../../../asm/interrupts.S"), EASYOS_UP = const EASYOS_UP);
core::arch::global_asm!(include_str!("../../../asm/trampoline.S"));