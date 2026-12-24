//! seL4_Error codes and Result alias.
//!
//! Mirrors `libsel4/include/sel4/errors.h` and the `sel4` Rust crate:
//! `Error` is a plain enum over the 10 non-zero `seL4_Error` codes. Kernel
//! invocation errors arrive through the reply `MessageInfo.label` and are
//! converted to `Err(Error)`; there is no tagged error word and no global
//! `last_error()` state.

use crate::abi::*;

pub type Result<T> = core::result::Result<T, Error>;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidArgument = SE_INVALID_ARGUMENT as u32,
    InvalidCapability = SE_INVALID_CAPABILITY as u32,
    IllegalOperation = SE_ILLEGAL_OPERATION as u32,
    RangeError = SE_RANGE_ERROR as u32,
    AlignmentError = SE_ALIGNMENT_ERROR as u32,
    FailedLookup = SE_FAILED_LOOKUP as u32,
    TruncatedMessage = SE_TRUNCATED_MESSAGE as u32,
    DeleteFirst = SE_DELETE_FIRST as u32,
    RevokeFirst = SE_REVOKE_FIRST as u32,
    NotEnoughMemory = SE_NOT_ENOUGH_MEMORY as u32,
}

impl Error {
    pub const fn into_sys(self) -> u64 { self as u64 }

    pub fn from_sys(err: u64) -> Option<Self> {
        Some(match err {
            SE_NO_ERROR => return None,
            SE_INVALID_ARGUMENT => Error::InvalidArgument,
            SE_INVALID_CAPABILITY => Error::InvalidCapability,
            SE_ILLEGAL_OPERATION => Error::IllegalOperation,
            SE_RANGE_ERROR => Error::RangeError,
            SE_ALIGNMENT_ERROR => Error::AlignmentError,
            SE_FAILED_LOOKUP => Error::FailedLookup,
            SE_TRUNCATED_MESSAGE => Error::TruncatedMessage,
            SE_DELETE_FIRST => Error::DeleteFirst,
            SE_REVOKE_FIRST => Error::RevokeFirst,
            SE_NOT_ENOUGH_MEMORY => Error::NotEnoughMemory,
            _ => return Some(Error::IllegalOperation),
        })
    }

    pub fn wrap(err: u64) -> Result<()> {
        match Self::from_sys(err) { None => Ok(()), Some(e) => Err(e) }
    }

    pub fn or<T>(err: u64, value: T) -> Result<T> {
        match Self::from_sys(err) { None => Ok(value), Some(e) => Err(e) }
    }
}

/// True when a raw seL4_Error code is non-zero.
#[inline]
pub const fn is_err(v: u64) -> bool { v != SE_NO_ERROR && v <= SE_NOT_ENOUGH_MEMORY }
