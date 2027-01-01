//! P0-1: syscall delegation (easyos extension).
//!
//! A TCB with `TCB_FLAG_SYSCALL_DELEGATE` set (extension flag bit 16, outside
//! seL4's `TCB_FLAG_MASK`) does not execute seL4 syscalls: every `syscall`
//! instruction it executes is delivered to its fault endpoint as a seL4
//! `UnknownSyscall` fault (`FAULT_UNKNOWN_SYSCALL`, 18 registers in
//! `regs::SYSCALL_MSG_CTX` order on x86_64, 12 on aarch64, 10 on riscv64).
//!
//! A ring-3 ABI server (the Linux personality in unixulator) can therefore
//! read the entire register context from the fault IPC message and write the
//! result back with a single `ReplyRecv` (fault reply), instead of doing
//! `TCB_ReadRegisters` + `TCB_WriteRegisters` around every guest syscall.
//!
//! Semantics: the flag only changes *disposition* of the syscall instruction
//! for that thread; the fault delivery path, the message layout, and the
//! reply path are exactly seL4's `handleUnknownSyscall` / `handleFaultReply`.
//! Without the flag (and in `--cfg easyos_strict_sel4` builds) a thread's
//! syscalls are dispatched normally.

/// Extension TCB flag bit (outside seL4's `TCB_FLAG_MASK`). Re-exported from
/// the shared ABI so downstream lators use the same definition.
pub const TCB_FLAG_SYSCALL_DELEGATE: u64 = crate::abi::TCB_FLAG_SYSCALL_DELEGATE;

/// True when `tid`'s TCB has the delegate flag and the extension is enabled.
#[inline]
pub fn delegated(tid: usize) -> bool {
    if !super::ENABLED { return false; }
    if tid == 0 || tid >= crate::sched::task_count() { return false; }
    crate::sched::task_ref(tid).flags & TCB_FLAG_SYSCALL_DELEGATE != 0
}

/// Dispatch a delegated syscall: raise the seL4 UnknownSyscall fault with the
/// caller's full register context. Returns the (unchanged) syscall number so
/// the arch trap handler advances/returns as usual.
#[inline]
pub fn deliver(tid: usize, scno: u64) -> u64 {
    // Same path as seL4 handleUnknownSyscall: record the fault and send it to
    // the thread's fault endpoint (handle_fault). The message contents are
    // built by do_fault_transfer from regs::SYSCALL_MSG_CTX.
    let t = crate::sched::task_mut(tid);
    t.fault = crate::object::FaultInfo {
        ty: crate::abi::FAULT_UNKNOWN_SYSCALL,
        syscall_number: scno,
        ..crate::object::FaultInfo::null()
    };
    t.lookup_fault = crate::error::LookupFault::none();
    crate::syscall::handle_fault_pub(tid);
    scno
}
