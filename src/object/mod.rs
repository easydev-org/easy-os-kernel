//! First-class kernel objects and their lifecycle.
//!
//! Split into focused submodules; all items are re-exported here so
//! `crate::object::*` remains the single import surface.

mod table;
mod untyped;
mod vspace;
mod virt;
mod notify;
mod tcb;
mod region;
mod lifecycle;

pub(crate) use table::*;
pub(crate) use untyped::*;
pub(crate) use vspace::*;
pub(crate) use virt::*;
pub(crate) use notify::*;
pub(crate) use tcb::*;
pub(crate) use region::*;
pub(crate) use lifecycle::*;
