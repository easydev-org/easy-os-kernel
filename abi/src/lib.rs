//! Shared seL4 ABI definitions: the single source of truth used by both the
//! microkernel and user-space runtime (easyrt). Pure `no_std` constants and
//! pure functions; no architecture-specific code.

#![no_std]
#![allow(dead_code)]

include!("abi_consts.rs");
