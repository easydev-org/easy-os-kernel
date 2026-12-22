//! Per-subsystem implementations of the `op()` dispatch arms.

pub(crate) mod cap;
pub(crate) mod frame;
pub(crate) mod ipc;
pub(crate) mod irq;
pub(crate) mod sched;
pub(crate) mod tcb;
pub(crate) mod untyped;
pub(crate) mod virt;
pub(crate) mod vspace;
