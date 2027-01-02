//! seL4 invocation decoder (split from syscall.rs; mirrors src/object/*.c).
#![allow(dead_code)]

use super::*;

pub(super) fn decode_vcpu_invocation(a: &Args, vcpu_id: u64, length: u64, is_call: bool) -> Result<(), u64> {
    crate::arch::arch_syscall::decode_vcpu_invocation(a, vcpu_id, length, is_call)
}
