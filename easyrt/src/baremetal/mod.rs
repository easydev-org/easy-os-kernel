//! Bare-metal seL4 syscall entry backends, one per CPU architecture.
//!
//! Register conventions (identical to seL4 / `sel4-sys`):
//!
//!   x86_64  : `syscall`  rdx=scno, rdi=cap/badge, rsi=msgInfo,
//!                         r10,r8,r9,r15 = MR0..MR3, r12=reply, r13=nbsendRecvDest
//!   aarch64 : `svc #0`   x7=scno, x0=cap/badge, x1=msgInfo,
//!                         x2..x5 = MR0..MR3, x6=reply, x8=nbsendRecvDest
//!   riscv64 : `ecall`    a7=scno, a0=cap/badge, a1=msgInfo,
//!                         a2..a5 = MR0..MR3, a6=reply, t0=nbsendRecvDest
//!
//! Message registers beyond MR3 live in the thread's IPC buffer.
//! Exactly one arch submodule is compiled.

#[cfg(all(not(target_os = "linux"), target_arch = "x86_64"))]
mod x86_64;
#[cfg(all(not(target_os = "linux"), target_arch = "aarch64"))]
mod aarch64;
#[cfg(all(not(target_os = "linux"), target_arch = "riscv64"))]
mod riscv64;

#[cfg(all(not(target_os = "linux"), target_arch = "x86_64"))]
pub use x86_64::syscall_raw;
#[cfg(all(not(target_os = "linux"), target_arch = "aarch64"))]
pub use aarch64::syscall_raw;
#[cfg(all(not(target_os = "linux"), target_arch = "riscv64"))]
pub use riscv64::syscall_raw;
