//! ktest suites split by subsystem.

pub(crate) mod a64guest;
pub(crate) mod audit;
pub(crate) mod align;
pub(crate) mod boot;
pub(crate) mod cap;
pub(crate) mod errno;
pub(crate) mod ext;
pub(crate) mod finalise;
pub(crate) mod iommu;
pub(crate) mod ipc;
pub(crate) mod mcbench;
pub(crate) mod mcs;
pub(crate) mod smp;
pub(crate) mod smpstress;
pub(crate) mod robust;
pub(crate) mod spawn;
pub(crate) mod stress;
pub(crate) mod tcb;
pub(crate) mod virt;
pub(crate) mod vmxguest;
pub(crate) mod vspace;
