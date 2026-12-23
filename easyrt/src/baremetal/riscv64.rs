//! riscv64 seL4 syscall entry: `ecall`.
//! a7=scno, a0=cap/badge, a1=msgInfo, a2..a5=MR0..3, a6=reply, t0=nbsendRecvDest.

use crate::SysOut;

#[inline]
pub unsafe fn syscall_raw(
    scno: i64, cap: u64, info: u64, mr: [u64; 4], reply: u64, nbsend_dest: u64,
) -> SysOut {
    let mut a0 = cap;
    let mut a1 = info;
    let mut a2 = mr[0];
    let mut a3 = mr[1];
    let mut a4 = mr[2];
    let mut a5 = mr[3];
    core::arch::asm!(
        "ecall",
        inout("a0") a0,
        inout("a1") a1,
        inout("a2") a2,
        inout("a3") a3,
        inout("a4") a4,
        inout("a5") a5,
        in("a6") reply,
        in("a7") scno,
        in("t0") nbsend_dest,
        options(nostack),
    );
    SysOut { cap: a0, info: a1, mr: [a2, a3, a4, a5] }
}
