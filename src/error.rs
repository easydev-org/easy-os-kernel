//! seL4 syscall error / lookup-fault model.
//!
//! Mirrors `include/api/failures.h` + `libsel4/include/sel4/errors.h`:
//!   * `seL4_Error` is returned through the *label* field of the reply
//!     MessageInfo (see `replyFromKernel_error` in endpoint.rs).
//!   * details (invalid argument number, range bounds, memory left, lookup
//!     fault) are written to the reply MRs.
#![allow(dead_code)]

use crate::abi::*;
use crate::sync::SyncCell;

pub type Error = u64; // seL4_Error

pub const OK: Error = SE_NO_ERROR;

#[derive(Clone, Copy)]
pub struct SyscallError {
    pub ty: Error,
    pub invalid_argument_number: u64,
    pub invalid_cap_number: u64,
    pub range_error_min: u64,
    pub range_error_max: u64,
    pub memory_left: u64,
    pub failed_lookup_was_source: bool,
    pub revoke_first_cap: u64,
}

impl SyscallError {
    pub const fn none() -> Self {
        SyscallError {
            ty: SE_NO_ERROR,
            invalid_argument_number: 0,
            invalid_cap_number: 0,
            range_error_min: 0,
            range_error_max: 0,
            memory_left: 0,
            failed_lookup_was_source: false,
            revoke_first_cap: 0,
        }
    }
}

/// Lookup failure record (seL4 `current_lookup_fault`).
#[derive(Clone, Copy)]
pub struct LookupFault {
    pub ty: u64,          // seL4_LookupFailureType
    pub bits_left: u64,
    pub bits_found: u64,
    pub guard_found: u64,
    pub guard_size: u64,
}

impl LookupFault {
    pub const fn none() -> Self {
        LookupFault { ty: LUF_NO_FAILURE, bits_left: 0, bits_found: 0, guard_found: 0, guard_size: 0 }
    }
    pub const fn invalid_root() -> Self { LookupFault { ty: LUF_INVALID_ROOT, ..LookupFault::none() } }
    pub const fn missing_capability(bits_left: u64) -> Self {
        LookupFault { ty: LUF_MISSING_CAPABILITY, bits_left, ..LookupFault::none() }
    }
    pub const fn depth_mismatch(level_bits: u64, bits_left: u64) -> Self {
        LookupFault { ty: LUF_DEPTH_MISMATCH, bits_found: level_bits, bits_left, ..LookupFault::none() }
    }
    pub const fn guard_mismatch(guard_found: u64, bits_left: u64, guard_size: u64) -> Self {
        LookupFault { ty: LUF_GUARD_MISMATCH, guard_found, bits_left, guard_size, ..LookupFault::none() }
    }
}

/// Currently pending syscall error and lookup fault. Kernel entry code
/// serialises all syscall/invocation execution (global BKL), so a single
/// cell matches seL4's global `current_syscall_error`.
static CURRENT_ERROR: SyncCell<SyscallError> = SyncCell::new(SyscallError::none());
static CURRENT_LOOKUP_FAULT: SyncCell<LookupFault> = SyncCell::new(LookupFault::none());

#[inline]
pub fn reset() {
    unsafe {
        *CURRENT_ERROR.get() = SyscallError::none();
        *CURRENT_LOOKUP_FAULT.get() = LookupFault::none();
    }
}

#[inline]
pub fn set(err: SyscallError) {
    unsafe { *CURRENT_ERROR.get() = err; }
}

#[inline]
pub fn set_revoke_first(cap_number: u64) {
    unsafe {
        (*CURRENT_ERROR.get()).ty = SE_REVOKE_FIRST;
        (*CURRENT_ERROR.get()).revoke_first_cap = cap_number;
    }
}

pub fn set_type(ty: Error) {
    unsafe {
        (*CURRENT_ERROR.get()).ty = ty;
    }
}

#[inline]
pub fn set_lookup_fault(lf: LookupFault) {
    unsafe { *CURRENT_LOOKUP_FAULT.get() = lf; }
}

#[inline]
pub fn get() -> SyscallError {
    unsafe { *CURRENT_ERROR.get() }
}

#[inline]
pub fn get_lookup_fault() -> LookupFault {
    unsafe { *CURRENT_LOOKUP_FAULT.get() }
}

#[inline]
pub fn set_invalid_argument(n: u64) {
    let mut e = get();
    e.ty = SE_INVALID_ARGUMENT;
    e.invalid_argument_number = n;
    set(e);
}

#[inline]
pub fn set_invalid_capability(n: u64) {
    let mut e = get();
    e.ty = SE_INVALID_CAPABILITY;
    e.invalid_cap_number = n;
    set(e);
}

#[inline]
pub fn set_range_error(min: u64, max: u64) {
    let mut e = get();
    e.ty = SE_RANGE_ERROR;
    e.range_error_min = min;
    e.range_error_max = max;
    set(e);
}

#[inline]
pub fn set_failed_lookup(was_source: bool, lf: LookupFault) {
    let mut e = get();
    e.ty = SE_FAILED_LOOKUP;
    e.failed_lookup_was_source = was_source;
    set(e);
    set_lookup_fault(lf);
}

#[inline]
pub fn set_not_enough_memory(memory_left: u64) {
    let mut e = get();
    e.ty = SE_NOT_ENOUGH_MEMORY;
    e.memory_left = memory_left;
    set(e);
}

/// Macro-style helper: set error type and return it as the invocation result.
#[inline]
pub fn fail(ty: Error) -> Error {
    set_type(ty);
    ty
}

/// True if `v` is a non-zero seL4 error code (used by stateless helpers).
#[inline]
pub const fn is_err(v: u64) -> bool {
    v != 0 && v <= SE_NOT_ENOUGH_MEMORY
}
