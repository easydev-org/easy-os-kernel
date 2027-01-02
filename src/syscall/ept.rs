//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;

/// x86 EPT page-table invocations (X86EPTPDPT/PD/PT Map/Unmap).
pub(super) fn decode_ept_invocation(a: &Args, cap: Cap, slot: cspace::SlotRef, length: u64) -> Result<(), u64> {
    crate::arch::arch_syscall::decode_ept_invocation(a, cap, slot, length)
}

pub(super) fn decode_iopagetable_invocation(
    a: &Args, io_id: u64, slot: cspace::SlotRef, length: u64,
) -> Result<(), u64> {
    crate::arch::arch_syscall::decode_iopagetable_invocation(a, io_id, slot, length)
}
