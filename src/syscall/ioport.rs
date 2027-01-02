//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;

pub(super) fn decode_ioport_control_invocation(a: &Args, length: u64) -> Result<(), u64> {
    crate::arch::arch_syscall::decode_ioport_control_invocation(a, length)
}

pub(super) fn decode_ioport_invocation(a: &Args, io_id: u64, cap: Cap, length: u64) -> Result<(), u64> {
    crate::arch::arch_syscall::decode_ioport_invocation(a, io_id, cap, length)
}
