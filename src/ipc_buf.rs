//! Physical access to a thread's seL4 IPC buffer.
//!
//! The kernel identity-maps all RAM, so the IPC buffer is addressed through the
//! physical frame the TCB's buffer capability refers to (`ipcbuf_phys`, which
//! already includes the within-frame offset of the buffer VA).

use crate::sched::Task;
use crate::abi::*;

#[inline]
pub fn read(t: &Task, idx: usize) -> u64 {
    if t.ipcbuf_phys == 0 || idx >= (IPC_BUF_BYTES / 8) { return 0; }
    unsafe { core::ptr::read_volatile((crate::arch::pa_to_va(t.ipcbuf_phys) + (idx as u64) * 8) as *const u64) }
}

#[inline]
pub fn write(t: &mut Task, idx: usize, v: u64) {
    if t.ipcbuf_phys == 0 || idx >= (IPC_BUF_BYTES / 8) { return; }
    unsafe { core::ptr::write_volatile((crate::arch::pa_to_va(t.ipcbuf_phys) + (idx as u64) * 8) as *mut u64, v) }
}

#[inline]
pub fn has(t: &Task) -> bool { t.ipcbuf_phys != 0 }
