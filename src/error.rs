//! Structured kernel error codes (ABI v2).
//!
//! A kernel operation that fails returns a tagged error word:
//!   bits 63..32 = `ERR_TAG` (0xE000_0000)
//!   bits 31..0  = error code (`EC_*`)
//!
//! Successful results are untagged. The codes follow the seL4 error model
//! (InvalidCapability, FailedLookup, RangeError, AlignmentError, OutOfMemory,
//! ...) plus the IPC liveness errors Timeout / PeerDied and the capability
//! protocol errors InvalidState / DeleteFirst.

#![allow(dead_code)] // complete ABI error table; some codes are only returned on other paths

pub const ERR_TAG: u64 = 0xE000_0000_0000_0000;
pub const ERR_TAG_MASK: u64 = 0xFFFF_FFFF_0000_0000;
pub const ERR_CODE_MASK: u64 = 0x0000_0000_FFFF_FFFF;

/// Plain error codes (also used where a u32 code is returned, e.g. easyrt).
pub const EC_NONE: u32 = 0;
pub const EC_INVALID_ARGUMENT: u32 = 1;
pub const EC_INVALID_CAPABILITY: u32 = 2;
pub const EC_MISSING_CAPABILITY: u32 = 3;
pub const EC_FAILED_LOOKUP: u32 = 4;
pub const EC_RANGE_ERROR: u32 = 5;
pub const EC_ALIGNMENT_ERROR: u32 = 6;
pub const EC_OUT_OF_MEMORY: u32 = 7;
pub const EC_TRUNCATED: u32 = 8;
pub const EC_NOT_SUPPORTED: u32 = 9;
pub const EC_REVOKED: u32 = 10;
pub const EC_TIMEOUT: u32 = 11;
pub const EC_PEER_DIED: u32 = 12;
pub const EC_INVALID_STATE: u32 = 13;
pub const EC_DELETE_FIRST: u32 = 14;

/// Tagged error return values (ABI).
pub const ERR_INVALID_ARGUMENT: u64 = ERR_TAG | EC_INVALID_ARGUMENT as u64;
pub const ERR_INVALID_CAPABILITY: u64 = ERR_TAG | EC_INVALID_CAPABILITY as u64;
pub const ERR_MISSING_CAPABILITY: u64 = ERR_TAG | EC_MISSING_CAPABILITY as u64;
pub const ERR_FAILED_LOOKUP: u64 = ERR_TAG | EC_FAILED_LOOKUP as u64;
pub const ERR_RANGE_ERROR: u64 = ERR_TAG | EC_RANGE_ERROR as u64;
pub const ERR_ALIGNMENT_ERROR: u64 = ERR_TAG | EC_ALIGNMENT_ERROR as u64;
pub const ERR_OUT_OF_MEMORY: u64 = ERR_TAG | EC_OUT_OF_MEMORY as u64;
pub const ERR_TRUNCATED: u64 = ERR_TAG | EC_TRUNCATED as u64;
pub const ERR_NOT_SUPPORTED: u64 = ERR_TAG | EC_NOT_SUPPORTED as u64;
pub const ERR_REVOKED: u64 = ERR_TAG | EC_REVOKED as u64;
pub const ERR_TIMEOUT: u64 = ERR_TAG | EC_TIMEOUT as u64;
pub const ERR_PEER_DIED: u64 = ERR_TAG | EC_PEER_DIED as u64;
pub const ERR_INVALID_STATE: u64 = ERR_TAG | EC_INVALID_STATE as u64;
pub const ERR_DELETE_FIRST: u64 = ERR_TAG | EC_DELETE_FIRST as u64;

/// True when `v` is a tagged kernel error.
#[inline]
pub const fn is_err(v: u64) -> bool {
    (v & ERR_TAG_MASK) == ERR_TAG
}

/// Plain error code of `v` (0 for a successful untagged value).
#[inline]
pub const fn err_code(v: u64) -> u32 {
    if is_err(v) { (v & ERR_CODE_MASK) as u32 } else { 0 }
}
